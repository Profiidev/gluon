//! Scheduled `workflow_dispatch` against a mocked GitHub API.

mod common;

use std::time::Duration;

use backend::{config::Schedule, schedule::run_schedule};
use common::*;
use serde_json::{Value, json};
use wiremock::{
  Mock, Request, ResponseTemplate,
  matchers::{method, path},
};

const NO_WAIT: [Duration; 2] = [Duration::ZERO, Duration::ZERO];

const SCHEDULES: &str = r#"
[[schedules]]
name = "nightly"
repository = "Profiidev/nix"
workflow = "ci.yml"
ref = "main"
cron = "0 3 * * *"
inputs = { target = "prod", dry_run = false, count = 3 }

[[schedules]]
name = "default-branch"
repository = "Profiidev/nix"
workflow = "1234"
cron = "0 3 * * *"
timezone = "Europe/Berlin"

[[schedules]]
name = "foreign"
repository = "OtherOrg/lib"
workflow = "ci.yml"
ref = "main"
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

async fn mount_dispatch(s: &TestServer, p: &str, status: u16, times: Option<u64>) {
  let mut m = Mock::given(method("POST"))
    .and(path(p))
    .respond_with(ResponseTemplate::new(status).set_body_json(json!({ "message": "x" })));
  if let Some(n) = times {
    m = m.up_to_n_times(n).with_priority(1);
  }
  m.mount(&s.mock).await;
}

const NIX_CI: &str = "/repos/Profiidev/nix/actions/workflows/ci.yml/dispatches";

#[tokio::test]
async fn dispatch_with_ref_and_inputs() {
  let s = TestServer::start_with(SCHEDULES).await;
  mount_dispatch(&s, NIX_CI, 204, None).await;

  run_schedule(&s.app_state, &schedule(&s, "nightly"), &NO_WAIT)
    .await
    .unwrap();

  let calls = requests(&s, "POST", NIX_CI).await;
  assert_eq!(calls.len(), 1);
  let body: Value = serde_json::from_slice(&calls[0].body).unwrap();
  assert_eq!(
    body,
    json!({ "ref": "main", "inputs": { "target": "prod", "dry_run": false, "count": 3 } })
  );
  // The dispatch token is narrow and gets revoked.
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
  let revoked = requests(&s, "DELETE", "/installation/token").await;
  assert!(
    revoked
      .iter()
      .any(|r| r.headers["authorization"].to_str().unwrap() == token)
  );
}

#[tokio::test]
async fn missing_ref_uses_default_branch() {
  let s = TestServer::start_with(SCHEDULES).await;
  Mock::given(method("GET"))
    .and(path("/repos/Profiidev/nix"))
    .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "default_branch": "trunk" })))
    .mount(&s.mock)
    .await;
  let p = "/repos/Profiidev/nix/actions/workflows/1234/dispatches";
  mount_dispatch(&s, p, 204, None).await;

  run_schedule(&s.app_state, &schedule(&s, "default-branch"), &NO_WAIT)
    .await
    .unwrap();

  let calls = requests(&s, "POST", p).await;
  let body: Value = serde_json::from_slice(&calls[0].body).unwrap();
  assert_eq!(body, json!({ "ref": "trunk", "inputs": {} }));
}

#[tokio::test]
async fn default_branch_lookup_failure_is_not_retried() {
  let s = TestServer::start_with(SCHEDULES).await;
  Mock::given(method("GET"))
    .and(path("/repos/Profiidev/nix"))
    .respond_with(ResponseTemplate::new(404).set_body_json(json!({ "message": "Not Found" })))
    .mount(&s.mock)
    .await;

  let err = run_schedule(&s.app_state, &schedule(&s, "default-branch"), &NO_WAIT)
    .await
    .unwrap_err();
  assert!(err.contains("404"), "{err}");
  assert_eq!(requests(&s, "GET", "/repos/Profiidev/nix").await.len(), 1);
}

#[tokio::test]
async fn foreign_owner_is_refused() {
  let s = TestServer::start_with(SCHEDULES).await;
  let p = "/repos/OtherOrg/lib/actions/workflows/ci.yml/dispatches";
  mount_dispatch(&s, p, 204, None).await;

  let err = run_schedule(&s.app_state, &schedule(&s, "foreign"), &NO_WAIT)
    .await
    .unwrap_err();
  assert!(err.contains("owner_ids"), "{err}");
  assert!(requests(&s, "POST", p).await.is_empty());
  assert!(
    s.mint_bodies()
      .iter()
      .all(|b| b["permissions"].get("actions").is_none())
  );
}

#[tokio::test]
async fn transient_failure_is_retried() {
  let s = TestServer::start_with(SCHEDULES).await;
  mount_dispatch(&s, NIX_CI, 502, Some(1)).await;
  mount_dispatch(&s, NIX_CI, 204, None).await;

  run_schedule(&s.app_state, &schedule(&s, "nightly"), &NO_WAIT)
    .await
    .unwrap();
  assert_eq!(requests(&s, "POST", NIX_CI).await.len(), 2);
}

#[tokio::test]
async fn retries_give_up_after_three_attempts() {
  let s = TestServer::start_with(SCHEDULES).await;
  mount_dispatch(&s, NIX_CI, 500, None).await;

  let err = run_schedule(&s.app_state, &schedule(&s, "nightly"), &NO_WAIT)
    .await
    .unwrap_err();
  assert!(err.contains("500"), "{err}");
  assert_eq!(requests(&s, "POST", NIX_CI).await.len(), 3);
}

#[tokio::test]
async fn rate_limit_is_retried() {
  let s = TestServer::start_with(SCHEDULES).await;
  mount_dispatch(&s, NIX_CI, 429, Some(1)).await;
  mount_dispatch(&s, NIX_CI, 204, None).await;

  run_schedule(&s.app_state, &schedule(&s, "nightly"), &NO_WAIT)
    .await
    .unwrap();
  assert_eq!(requests(&s, "POST", NIX_CI).await.len(), 2);
}

#[tokio::test]
async fn client_errors_are_not_retried() {
  let s = TestServer::start_with(SCHEDULES).await;
  for status in [400, 403, 404, 422] {
    let mut sched = schedule(&s, "nightly");
    sched.workflow = format!("w{status}.yml");
    let p = format!("/repos/Profiidev/nix/actions/workflows/w{status}.yml/dispatches");
    mount_dispatch(&s, &p, status, None).await;

    let err = run_schedule(&s.app_state, &sched, &NO_WAIT)
      .await
      .unwrap_err();
    assert!(err.contains(&status.to_string()), "{err}");
    assert_eq!(requests(&s, "POST", &p).await.len(), 1, "{status}");
  }
}

#[tokio::test]
async fn metrics_count_runs() {
  let s = TestServer::start_with(SCHEDULES).await;
  mount_dispatch(&s, NIX_CI, 204, None).await;
  run_schedule(&s.app_state, &schedule(&s, "nightly"), &NO_WAIT)
    .await
    .unwrap();
  let _ = run_schedule(&s.app_state, &schedule(&s, "foreign"), &NO_WAIT).await;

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
  assert!(text.contains(r#"schedule="foreign",result="error"} 1"#));
}

/// End to end: a reload wakes the idle scheduler, which then fires on the next
/// minute boundary. Takes up to a minute.
#[tokio::test]
async fn scheduler_fires_after_reload() {
  let s = TestServer::start().await;
  mount_dispatch(&s, NIX_CI, 204, None).await;
  let config = std::fs::read_to_string(s.config_path()).unwrap();
  std::fs::write(
    s.config_path(),
    format!(
      "{config}\n[[schedules]]\nname='every-minute'\nrepository='Profiidev/nix'\nworkflow='ci.yml'\nref='main'\ncron='* * * * *'"
    ),
  )
  .unwrap();
  s.app_state.reload().unwrap();

  for _ in 0..140 {
    if !requests(&s, "POST", NIX_CI).await.is_empty() {
      return;
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
  }
  panic!("scheduled dispatch never happened");
}
