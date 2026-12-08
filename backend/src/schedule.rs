//! Cron-triggered `workflow_dispatch`. The scheduler sleeps until the next
//! occurrence of any schedule; a config reload wakes it to recompute. Runs
//! missed while the broker was down are skipped.

use std::{sync::Arc, time::Duration, time::Instant};

use chrono::{DateTime, Utc};
use serde::Serialize;
use tracing::{info, warn};

use crate::{config::Schedule, github::GhError, state::AppState};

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
          let _ = run_schedule(&state, &s, &BACKOFF).await;
        });
      }
      after = now;
    }
  });
}

#[derive(Serialize)]
struct Audit<'a> {
  audit: bool,
  ts: String,
  action: &'static str,
  schedule: &'a str,
  repository: &'a str,
  workflow: &'a str,
  #[serde(rename = "ref")]
  git_ref: Option<&'a str>,
  app: &'a str,
  outcome: &'static str,
  attempts: usize,
  #[serde(skip_serializing_if = "Option::is_none")]
  reason: Option<String>,
  #[serde(skip_serializing_if = "Option::is_none")]
  token_sha256: Option<String>,
  latency_ms: u128,
}

/// Dispatch one run, retrying transient failures after each `backoff` pause.
/// Emits one audit line and a metric.
pub async fn run_schedule(
  state: &AppState,
  s: &Schedule,
  backoff: &[Duration],
) -> Result<(), String> {
  let start = Instant::now();
  let mut attempts = 0;
  let result = loop {
    attempts += 1;
    match dispatch(state, s).await {
      Err(e @ (GhError::Upstream(_) | GhError::RateLimited)) if attempts <= backoff.len() => {
        warn!("schedule {}: attempt {attempts} failed: {e:?}", s.name);
        tokio::time::sleep(backoff[attempts - 1]).await;
      }
      r => {
        break r.map_err(|e| match e {
          GhError::NotInstalled(m) | GhError::Upstream(m) => m,
          GhError::RateLimited => "rate limited".into(),
        });
      }
    }
  };
  let ok = result.is_ok();
  metrics::counter!(
    "broker_schedule_runs_total",
    "schedule" => s.name.clone(),
    "result" => if ok { "ok" } else { "error" }
  )
  .increment(1);
  let (token_sha256, reason) = match &result {
    Ok(hash) => (Some(hash.clone()), None),
    Err(e) => (None, Some(e.clone())),
  };
  let audit = Audit {
    audit: true,
    ts: Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
    action: "schedule",
    schedule: &s.name,
    repository: &s.repository,
    workflow: &s.workflow,
    git_ref: s.git_ref.as_deref(),
    app: &s.app,
    outcome: if ok { "dispatched" } else { "error" },
    attempts,
    reason,
    token_sha256,
    latency_ms: start.elapsed().as_millis(),
  };
  if let Ok(line) = serde_json::to_string(&audit) {
    println!("{line}");
  }
  if ok {
    info!("schedule {}: dispatched {}", s.name, s.workflow);
  }
  result.map(|_| ())
}

async fn dispatch(state: &AppState, s: &Schedule) -> Result<String, GhError> {
  let app = state
    .runtime
    .load()
    .apps
    .get(&s.app)
    .cloned()
    .ok_or_else(|| GhError::NotInstalled(format!("unknown app {}", s.app)))?;
  let repo = app.resolve_repo(&s.repository).await?;
  if !s.owner_ids.contains(&repo.owner_id) {
    return Err(GhError::NotInstalled(format!(
      "owner {} of {} not in defaults.owner_ids",
      repo.owner_id, s.repository
    )));
  }
  app
    .dispatch_workflow(
      &repo,
      &s.repository,
      &s.workflow,
      s.git_ref.as_deref(),
      &s.inputs,
    )
    .await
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
      "[[schedules]]\nname='a'\nrepository='o/r'\nworkflow='w.yml'\ncron='0 3 * * *'\n\
       [[schedules]]\nname='b'\nrepository='o/r'\nworkflow='w.yml'\ncron='0 3 * * *'\ntimezone='Europe/Berlin'",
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
      "[[schedules]]\nname='a'\nrepository='o/r'\nworkflow='w.yml'\ncron='*/5 * * * *'\n\
       [[schedules]]\nname='b'\nrepository='o/r'\nworkflow='w.yml'\ncron='0 * * * *'\n\
       [[schedules]]\nname='off'\nrepository='o/r'\nworkflow='w.yml'\ncron='* * * * *'\nenabled=false",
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
