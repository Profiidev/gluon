//! Cron-triggered `workflow_dispatch`. The scheduler sleeps until the next
//! occurrence of any schedule; a config reload wakes it to recompute. Runs
//! missed while the broker was down are skipped.

use std::{sync::Arc, time::Duration, time::Instant};

use chrono::{DateTime, Utc};
use serde::Serialize;
use tracing::{info, warn};

use crate::{
  config::{RepoGlob, Schedule},
  github::{DispatchResult, GhError, GitHubApp, ListedRepo},
  state::AppState,
};

/// Pause before the second and third attempt.
pub const BACKOFF: [Duration; 2] = [Duration::from_secs(5), Duration::from_secs(30)];

/// Next occurrence strictly after `after`, or `None` if disabled or never.
pub fn next_occurrence(s: &Schedule, after: DateTime<Utc>) -> Option<DateTime<Utc>> {
  if !s.enabled {
    return None;
  }
  s.cron
    .find_next_occurrence(&after.with_timezone(&s.timezone), false)
    .ok()
    .map(|t| t.with_timezone(&Utc))
}

/// Earliest occurrence of any schedule after `after`.
pub fn next_due(schedules: &[Schedule], after: DateTime<Utc>) -> Option<DateTime<Utc>> {
  schedules
    .iter()
    .filter_map(|s| next_occurrence(s, after))
    .min()
}

/// Schedules with an occurrence in `(after, now]`; each fires once even if several were missed.
pub fn due(schedules: &[Schedule], after: DateTime<Utc>, now: DateTime<Utc>) -> Vec<&Schedule> {
  schedules
    .iter()
    .filter(|s| next_occurrence(s, after).is_some_and(|t| t <= now))
    .collect()
}

pub fn spawn_scheduler(state: Arc<AppState>) {
  tokio::spawn(async move {
    let mut after = Utc::now();
    loop {
      let runtime = state.runtime.load_full();
      let sleep = match next_due(&runtime.config.schedules, after) {
        Some(t) => (t - Utc::now()).to_std().unwrap_or_default(),
        // Nothing scheduled: wait for a reload.
        None => Duration::MAX,
      };
      tokio::select! {
        _ = tokio::time::sleep(sleep.min(Duration::from_secs(86400 * 365))) => {}
        _ = state.schedules_changed.notified() => continue,
      }
      let now = Utc::now();
      for s in due(&runtime.config.schedules, after, now) {
        let state = state.clone();
        let s = s.clone();
        tokio::spawn(async move {
          run_schedule(&state, &s, &BACKOFF).await;
        });
      }
      after = now;
    }
  });
}

/// Result of one run; also written as one audit line.
#[derive(Debug, Default, Serialize)]
pub struct RunSummary {
  pub dispatched: Vec<String>,
  pub skipped: Vec<RepoReason>,
  pub errors: Vec<RepoReason>,
}

#[derive(Debug, Serialize)]
pub struct RepoReason {
  pub repository: String,
  pub reason: String,
}

#[derive(Serialize)]
struct Audit<'a> {
  audit: bool,
  ts: String,
  action: &'static str,
  schedule: &'a str,
  workflow: &'a str,
  #[serde(rename = "ref")]
  git_ref: Option<&'a str>,
  app: &'a str,
  outcome: &'static str,
  #[serde(flatten)]
  summary: &'a RunSummary,
  latency_ms: u128,
}

/// Dispatch one run into every matching repository. Listing failures are
/// retried after each `backoff` pause and recorded as an error for `*`.
/// Emits one audit line and a metric.
pub async fn run_schedule(state: &AppState, s: &Schedule, backoff: &[Duration]) -> RunSummary {
  let start = Instant::now();
  let mut summary = RunSummary::default();
  let mut attempt = 0;
  let targets = loop {
    match targets(state, s, &mut summary).await {
      Err(e @ (GhError::Upstream(_) | GhError::RateLimited)) if attempt < backoff.len() => {
        warn!("schedule {}: listing failed: {e:?}", s.name);
        tokio::time::sleep(backoff[attempt]).await;
        attempt += 1;
        summary = RunSummary::default();
      }
      r => break r,
    }
  };
  match targets {
    Ok((app, targets)) => {
      for (installation, repos) in targets {
        let result = app
          .dispatch_many(
            installation,
            repos.clone(),
            &s.workflow,
            s.git_ref.as_deref(),
            &s.inputs,
            s.spread,
            backoff,
          )
          .await;
        match result {
          Ok(results) => {
            for (repository, r) in results {
              match r {
                DispatchResult::Dispatched => summary.dispatched.push(repository),
                DispatchResult::Skipped(reason) => {
                  summary.skipped.push(RepoReason { repository, reason })
                }
                DispatchResult::Failed(reason) => {
                  summary.errors.push(RepoReason { repository, reason })
                }
              }
            }
          }
          // Minting failed: nothing in this installation was dispatched.
          Err(e) => {
            let reason = reason(e);
            summary.errors.extend(repos.into_iter().map(|r| RepoReason {
              repository: r.full_name,
              reason: reason.clone(),
            }));
          }
        }
      }
    }
    Err(e) => summary.errors.push(RepoReason {
      repository: "*".into(),
      reason: reason(e),
    }),
  }
  let ok = summary.errors.is_empty();
  metrics::counter!(
    "broker_schedule_runs_total",
    "schedule" => s.name.clone(),
    "result" => if ok { "ok" } else { "error" }
  )
  .increment(1);
  let audit = Audit {
    audit: true,
    ts: Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
    action: "schedule",
    schedule: &s.name,
    workflow: &s.workflow,
    git_ref: s.git_ref.as_deref(),
    app: &s.app,
    outcome: if ok { "ok" } else { "error" },
    summary: &summary,
    latency_ms: start.elapsed().as_millis(),
  };
  if let Ok(line) = serde_json::to_string(&audit) {
    println!("{line}");
  }
  info!(
    "schedule {}: {} dispatched, {} skipped, {} failed",
    s.name,
    summary.dispatched.len(),
    summary.skipped.len(),
    summary.errors.len()
  );
  summary
}

fn reason(e: GhError) -> String {
  match e {
    GhError::NotInstalled(m) | GhError::Upstream(m) => m,
    GhError::RateLimited => "rate limited".into(),
  }
}

type Targets = (Arc<GitHubApp>, Vec<(u64, Vec<ListedRepo>)>);

/// Matching, non-archived, non-excluded repositories per installation of an
/// owner in `owner_ids`. Archived and excluded matches go to `skipped`.
async fn targets(
  state: &AppState,
  s: &Schedule,
  summary: &mut RunSummary,
) -> Result<Targets, GhError> {
  let app = state
    .runtime
    .load()
    .apps
    .get(&s.app)
    .cloned()
    .ok_or_else(|| GhError::NotInstalled(format!("unknown app {}", s.app)))?;
  let matches = |globs: &[RepoGlob], name: &str| globs.iter().any(|g| g.full.is_match(name));
  let mut out = Vec::new();
  for inst in app.installations().await? {
    if !s.owner_ids.contains(&inst.account_id)
      || !s
        .repositories
        .iter()
        .any(|g| g.owner.is_match(&inst.account_login))
    {
      continue;
    }
    let mut repos = Vec::new();
    for repo in app.installation_repos(inst.id).await? {
      if !matches(&s.repositories, &repo.full_name) {
        continue;
      }
      let skip = if matches(&s.exclude, &repo.full_name) {
        "excluded"
      } else if repo.archived {
        "archived"
      } else {
        repos.push(repo);
        continue;
      };
      summary.skipped.push(RepoReason {
        repository: repo.full_name,
        reason: skip.into(),
      });
    }
    if !repos.is_empty() {
      out.push((inst.id, repos));
    }
  }
  Ok((app, out))
}

#[cfg(test)]
mod test {
  use super::*;
  use crate::Config;

  fn schedules(extra: &str) -> Vec<Schedule> {
    let text = format!(
      r#"
[[apps]]
name = "main"
client_id = "Iv1"
keys = [{{ source = "env", name = "KEY" }}]
[defaults]
owner_ids = [1]
{extra}"#
    );
    Config::parse(&text).unwrap().schedules
  }

  fn at(s: &str) -> DateTime<Utc> {
    s.parse().unwrap()
  }

  #[test]
  fn next_occurrence_respects_timezone() {
    let s = schedules(
      "[[schedules]]\nname='a'\nrepositories=['o/r']\nworkflow='w.yml'\ncron='0 3 * * *'\n\
       [[schedules]]\nname='b'\nrepositories=['o/r']\nworkflow='w.yml'\ncron='0 3 * * *'\ntimezone='Europe/Berlin'",
    );
    let after = at("2026-12-08T00:00:00Z");
    assert_eq!(
      next_occurrence(&s[0], after),
      Some(at("2026-12-08T03:00:00Z"))
    );
    // 03:00 CET is 02:00 UTC.
    assert_eq!(
      next_occurrence(&s[1], after),
      Some(at("2026-12-08T02:00:00Z"))
    );
    assert_eq!(next_due(&s, after), Some(at("2026-12-08T02:00:00Z")));
    // Exclusive of `after`.
    assert_eq!(
      next_occurrence(&s[0], at("2026-12-08T03:00:00Z")),
      Some(at("2026-12-09T03:00:00Z"))
    );
  }

  #[test]
  fn due_and_disabled() {
    let s = schedules(
      "[[schedules]]\nname='a'\nrepositories=['o/r']\nworkflow='w.yml'\ncron='*/5 * * * *'\n\
       [[schedules]]\nname='b'\nrepositories=['o/r']\nworkflow='w.yml'\ncron='0 * * * *'\n\
       [[schedules]]\nname='off'\nrepositories=['o/r']\nworkflow='w.yml'\ncron='* * * * *'\nenabled=false",
    );
    let after = at("2026-12-08T10:00:00Z");
    assert_eq!(next_occurrence(&s[2], after), None);
    assert_eq!(next_due(&s, after), Some(at("2026-12-08T10:05:00Z")));
    let names = |v: Vec<&Schedule>| v.iter().map(|s| s.name.clone()).collect::<Vec<_>>();
    assert!(due(&s, after, at("2026-12-08T10:04:59Z")).is_empty());
    assert_eq!(names(due(&s, after, at("2026-12-08T10:05:00Z"))), ["a"]);
    // Several missed occurrences still fire each schedule once.
    assert_eq!(
      names(due(&s, after, at("2026-12-08T11:30:00Z"))),
      ["a", "b"]
    );
    assert_eq!(next_due(&[], after), None);
  }
}
