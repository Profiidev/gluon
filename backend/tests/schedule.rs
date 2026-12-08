//! Scheduled `workflow_dispatch` against a mocked GitHub API.

mod common;

use std::time::Duration;

use backend::{
  config::Schedule,
  schedule::{RunSummary, run_schedule},
};
use common::*;
use serde_json::{Value, json};
use wiremock::{
  Mock, Request, ResponseTemplate,
  matchers::{method, path, path_regex},
};

const NO_WAIT: [Duration; 2] = [Duration::ZERO, Duration::ZERO];

const SCHEDULES: &str = r#"
[[schedules]]
name = "nightly"
repositories = ["Profiidev/nix"]
workflow = "ci.yml"
ref = "release"
cron = "0 3 * * *"
inputs = { target = "prod", dry_run = false, count = 3 }

[[schedules]]
name = "renovate"
repositories = ["*/*"]
exclude = ["profiidev/OTHER"]
workflow = "renovate.yml"
cron = "0 3 * * *"
spread = "0s"

[[schedules]]
name = "none"
repositories = ["Nobody/*", "Profiidev/missing"]
workflow = "ci.yml"
cron = "0 3 * * *"
"#;

fn schedule(s: &TestServer, name: &str) -> Schedule {
  let runtime = s.app_state.runtime.load();
  runtime
    .config
    .schedules
    .iter()
    .find(|x| x.name == name)
    .unwrap()
    .clone()
}

async fn requests(s: &TestServer, m: &str, p: &str) -> Vec<Request> {
  s.mock
    .received_requests()
    .await
    .unwrap()
    .into_iter()
    .filter(|r| r.method.as_str() == m && r.url.path() == p)
    .collect()
}

async fn dispatches(s: &TestServer) -> Vec<Request> {
  s.mock
    .received_requests()
    .await
    .unwrap()
    .into_iter()
    .filter(|r| r.method.as_str() == "POST" && r.url.path().ends_with("/dispatches"))
    .collect()
}

fn dispatch_path(repo: &str, workflow: &str) -> String {
  format!("/repos/{repo}/actions/workflows/{workflow}/dispatches")
}

async fn mount_dispatch(s: &TestServer, p: &str, status: u16, message: &str, times: Option<u64>) {
  let mut m = Mock::given(method("POST"))
    .and(path(p))
    .respond_with(ResponseTemplate::new(status).set_body_json(json!({ "message": message })));
  if let Some(n) = times {
    m = m.up_to_n_times(n).with_priority(1);
  }
  m.mount(&s.mock).await;
}

/// Every other dispatch answers 204.
async fn mount_dispatch_ok(s: &TestServer) {
  Mock::given(method("POST"))
    .and(path_regex("/dispatches$"))
    .respond_with(ResponseTemplate::new(204))
    .with_priority(10)
    .mount(&s.mock)
    .await;
}

fn reasons(v: &[backend::schedule::RepoReason]) -> Vec<(String, String)> {
  v.iter()
    .map(|r| (r.repository.clone(), r.reason.clone()))
    .collect()
}

async fn run(s: &TestServer, name: &str) -> RunSummary {
  run_schedule(&s.app_state, &schedule(s, name), &NO_WAIT).await
}

#[tokio::test]
async fn single_repo_with_ref_and_inputs() {
  let s = TestServer::start_with(SCHEDULES).await;
  mount_dispatch_ok(&s).await;

  let sum = run(&s, "nightly").await;
  assert_eq!(sum.dispatched, ["Profiidev/nix"]);
  assert!(sum.errors.is_empty() && sum.skipped.is_empty());

  let calls = dispatches(&s).await;
  assert_eq!(calls.len(), 1);
  assert_eq!(
    calls[0].url.path(),
    dispatch_path("Profiidev/nix", "ci.yml")
  );
  let body: Value = serde_json::from_slice(&calls[0].body).unwrap();
  assert_eq!(
    body,
    json!({ "ref": "release", "inputs": { "target": "prod", "dry_run": false, "count": 3 } })
  );
  // One narrow token, revoked afterwards.
  let mint = s.mint_bodies().into_iter().last().unwrap();
  assert_eq!(mint["repository_ids"], json!([42]));
  assert_eq!(
    mint["permissions"],
    json!({ "actions": "write", "metadata": "read" })
  );
  let token = calls[0].headers["authorization"]
    .to_str()
    .unwrap()
    .to_string();
  assert!(
    requests(&s, "DELETE", "/installation/token")
      .await
      .iter()
      .any(|r| r.headers["authorization"].to_str().unwrap() == token)
  );
}

#[tokio::test]
async fn fan_out_over_globs() {
  let s = TestServer::start_with(SCHEDULES).await;
  let disabled = dispatch_path("Profiidev/foo", "renovate.yml");
  mount_dispatch(
    &s,
    &disabled,
    422,
    "Cannot trigger a 'workflow_dispatch' on a disabled workflow",
    None,
  )
  .await;
  mount_dispatch_ok(&s).await;

  let sum = run(&s, "renovate").await;
  assert_eq!(sum.dispatched, ["Profiidev/nix"]);
  assert!(sum.errors.is_empty(), "{sum:?}");
  let mut skipped = reasons(&sum.skipped);
  skipped.sort();
  assert_eq!(
    skipped,
    [
      ("Profiidev/foo".into(), "workflow disabled".into()),
      ("Profiidev/old".into(), "archived".into()),
      ("Profiidev/other".into(), "excluded".into()),
    ]
  );

  // Default branch from the listing; OtherOrg (owner not in owner_ids) never touched.
  let calls = dispatches(&s).await;
  let nix = calls
    .iter()
    .find(|r| r.url.path() == dispatch_path("Profiidev/nix", "renovate.yml"))
    .unwrap();
  let body: Value = serde_json::from_slice(&nix.body).unwrap();
  assert_eq!(body, json!({ "ref": "trunk", "inputs": {} }));
  assert!(
    !s.mock
      .received_requests()
      .await
      .unwrap()
      .iter()
      .any(|r| r.url.path().contains("OtherOrg") || r.url.path().contains("/556/"))
  );

  // One token for the installation, covering exactly the dispatch targets.
  let mint = s
    .mint_bodies()
    .into_iter()
    .find(|b| b["permissions"].get("actions").is_some())
    .unwrap();
  assert_eq!(mint["repository_ids"], json!([1, 42]));
  assert_eq!(
    s.mint_bodies()
      .iter()
      .filter(|b| b["permissions"].get("actions").is_some())
      .count(),
    1
  );
}

#[tokio::test]
async fn missing_workflow_is_skipped_and_no_trigger_is_an_error() {
  let s = TestServer::start_with(SCHEDULES).await;
  mount_dispatch(
    &s,
    &dispatch_path("Profiidev/foo", "renovate.yml"),
    404,
    "Not Found",
    None,
  )
  .await;
  mount_dispatch(
    &s,
    &dispatch_path("Profiidev/nix", "renovate.yml"),
    422,
    "Workflow does not have 'workflow_dispatch' trigger",
    None,
  )
  .await;

  let sum = run(&s, "renovate").await;
  assert!(sum.dispatched.is_empty());
  assert!(reasons(&sum.skipped).contains(&("Profiidev/foo".into(), "workflow not found".into())));
  let errors = reasons(&sum.errors);
  assert_eq!(errors.len(), 1);
  assert_eq!(errors[0].0, "Profiidev/nix");
  assert!(errors[0].1.contains("workflow_dispatch"), "{errors:?}");
  // 4xx is never retried.
  assert_eq!(dispatches(&s).await.len(), 2);
}

#[tokio::test]
async fn no_match_is_ok() {
  let s = TestServer::start_with(SCHEDULES).await;
  let sum = run(&s, "none").await;
  assert!(sum.dispatched.is_empty() && sum.skipped.is_empty() && sum.errors.is_empty());
  assert!(dispatches(&s).await.is_empty());
}

#[tokio::test]
async fn transient_failures_are_retried() {
  let s = TestServer::start_with(SCHEDULES).await;
  let p = dispatch_path("Profiidev/nix", "ci.yml");
  mount_dispatch(&s, &p, 502, "bad gateway", Some(1)).await;
  mount_dispatch(&s, &p, 429, "slow down", Some(1)).await;
  mount_dispatch_ok(&s).await;

  let sum = run(&s, "nightly").await;
  assert_eq!(sum.dispatched, ["Profiidev/nix"]);
  assert_eq!(dispatches(&s).await.len(), 3);
}

#[tokio::test]
async fn retries_give_up_after_three_attempts() {
  let s = TestServer::start_with(SCHEDULES).await;
  mount_dispatch(
    &s,
    &dispatch_path("Profiidev/nix", "ci.yml"),
    500,
    "boom",
    None,
  )
  .await;

  let sum = run(&s, "nightly").await;
  assert!(sum.errors[0].reason.contains("500"), "{sum:?}");
  assert_eq!(dispatches(&s).await.len(), 3);
}

#[tokio::test]
async fn client_errors_are_not_retried() {
  let s = TestServer::start_with(SCHEDULES).await;
  for status in [400, 403, 422] {
    let mut sched = schedule(&s, "nightly");
    sched.workflow = format!("w{status}.yml");
    mount_dispatch(
      &s,
      &dispatch_path("Profiidev/nix", &sched.workflow),
      status,
      "no",
      None,
    )
    .await;

    let sum = run_schedule(&s.app_state, &sched, &NO_WAIT).await;
    assert!(
      sum.errors[0].reason.contains(&status.to_string()),
      "{sum:?}"
    );
  }
  assert_eq!(dispatches(&s).await.len(), 3);
}

#[tokio::test]
async fn listing_failure_is_retried_then_reported() {
  let s = TestServer::start_with(SCHEDULES).await;
  Mock::given(method("GET"))
    .and(path("/app/installations"))
    .respond_with(ResponseTemplate::new(500).set_body_json(json!({ "message": "boom" })))
    .with_priority(1)
    .mount(&s.mock)
    .await;

  let sum = run(&s, "renovate").await;
  assert_eq!(sum.errors.len(), 1);
  assert_eq!(sum.errors[0].repository, "*");
  assert_eq!(requests(&s, "GET", "/app/installations").await.len(), 3);
  assert!(dispatches(&s).await.is_empty());
}

#[tokio::test]
async fn mint_failure_marks_every_repo_failed() {
  let s = TestServer::start_with(SCHEDULES).await;
  Mock::given(method("POST"))
    .and(path("/app/installations/555/access_tokens"))
    .and(wiremock::matchers::body_partial_json(
      json!({ "permissions": { "actions": "write" } }),
    ))
    .respond_with(ResponseTemplate::new(422).set_body_json(json!({ "message": "no actions" })))
    .with_priority(1)
    .mount(&s.mock)
    .await;

  let sum = run(&s, "renovate").await;
  let mut failed: Vec<_> = sum.errors.iter().map(|e| e.repository.as_str()).collect();
  failed.sort();
  assert_eq!(failed, ["Profiidev/foo", "Profiidev/nix"]);
  assert!(dispatches(&s).await.is_empty());
}

#[tokio::test]
async fn metrics_count_runs() {
  let s = TestServer::start_with(SCHEDULES).await;
  mount_dispatch(
    &s,
    &dispatch_path("Profiidev/nix", "ci.yml"),
    400,
    "no",
    Some(1),
  )
  .await;
  mount_dispatch_ok(&s).await;
  run(&s, "nightly").await;
  run(&s, "nightly").await;

  let text = s
    .client
    .get(format!("{}/api/metrics", s.url))
    .send()
    .await
    .unwrap()
    .text()
    .await
    .unwrap();
  assert!(
    text.contains(r#"schedule="nightly",result="ok"} 1"#),
    "{text}"
  );
  assert!(text.contains(r#"schedule="nightly",result="error"} 1"#));
}

/// End to end: a reload wakes the idle scheduler, which then fires on the next
/// minute boundary. Takes up to a minute.
#[tokio::test]
async fn scheduler_fires_after_reload() {
  let s = TestServer::start().await;
  mount_dispatch_ok(&s).await;
  let config = std::fs::read_to_string(s.config_path()).unwrap();
  std::fs::write(
    s.config_path(),
    format!(
      "{config}\n[[schedules]]\nname='every-minute'\nrepositories=['Profiidev/nix']\nworkflow='ci.yml'\ncron='* * * * *'"
    ),
  )
  .unwrap();
  s.app_state.reload().unwrap();

  for _ in 0..140 {
    if !dispatches(&s).await.is_empty() {
      return;
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
  }
  panic!("scheduled dispatch never happened");
}
