// Copyright (C) 2026 mx20022-runtime contributors
// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use mx20022_config::RuntimeConfig;
use mx20022_runtime_core::transaction_manager::Outcome;
use mx20022_store::{Store, TransactionRecord};

use crate::app::{RuntimeApp, RuntimeBuildError};

const TEST_CONFIG: &str = r#"
[runtime]
name = "test-runtime"
instance_id = "local-01"

[store]
backend = "sqlite"
url = "sqlite::memory:"

[channels.http-in]
type = "http"
mode = "server"
bind = "127.0.0.1:0"

[[pipeline]]
name = "demo"
channel_in = "http-in"
message_types = ["pacs.008"]
participants = [
  { name = "message-logger", config = {} },
]
"#;

#[tokio::test]
async fn builds_runtime_from_valid_config() {
    let config = RuntimeConfig::parse(TEST_CONFIG).expect("config should parse");
    let app = RuntimeApp::from_config(&config)
        .await
        .expect("app should build");

    assert_eq!(app.pipeline_count().await, 1);
    assert!(app.accepts_message_type("demo", "pacs.008").await);
    assert!(!app.accepts_message_type("demo", "pacs.002").await);
}

#[tokio::test]
async fn processes_message_through_pipeline() {
    let config = RuntimeConfig::parse(TEST_CONFIG).expect("config should parse");
    let app = RuntimeApp::from_config(&config)
        .await
        .expect("app should build");

    let report = app
        .process("demo", "TX-42", "http-in", "pacs.008", "<Document/>")
        .await
        .expect("process should succeed");

    assert_eq!(report.outcome, Outcome::Committed);
}

const DUPLICATE_GUARD_CONFIG: &str = r#"
[runtime]
name = "test-runtime"
instance_id = "local-01"

[store]
backend = "sqlite"
url = "sqlite::memory:"

[channels.http-in]
type = "http"
mode = "server"
bind = "127.0.0.1:0"

[[pipeline]]
name = "duplicate-guard"
channel_in = "http-in"
message_types = ["pacs.008"]
participants = [
  { name = "error-response-builder", config = { overwrite_existing = true } },
  { name = "duplicate-checker", config = { keys = ["message_id"] } },
]
"#;

const OUTBOUND_CONFIG: &str = r#"
[runtime]
name = "test-runtime"
instance_id = "local-01"

[store]
backend = "sqlite"
url = "sqlite::memory:"

[channels.http-in]
type = "http"
mode = "server"
bind = "127.0.0.1:0"

[channels.http-out]
type = "http"
mode = "client"
endpoint = "http://127.0.0.1:9/outbox?token=REVIEW_MARKER"

[[pipeline]]
name = "outbound"
channel_in = "http-in"
channel_out = "http-out"
message_types = ["pacs.008"]
participants = [
  { name = "acknowledgement-builder", config = {} },
]
"#;

#[tokio::test]
async fn duplicate_checker_aborts_pipeline_when_message_id_exists() {
    let config = RuntimeConfig::parse(DUPLICATE_GUARD_CONFIG).expect("config should parse");
    let app = RuntimeApp::from_config(&config)
        .await
        .expect("app should build");

    let store: Arc<dyn Store> = app.store_handle();
    let mut key_fields = HashMap::new();
    key_fields.insert("message_id".to_string(), "MSG-DUP-1".to_string());
    store
        .begin_transaction(&TransactionRecord {
            tx_id: "TX-OLD".to_string(),
            pipeline: "duplicate-guard".to_string(),
            source_channel: "http-in".to_string(),
            message_type: "pacs.008".to_string(),
            raw_message: "<Document/>".to_string(),
            state: "COMMITTED".to_string(),
            received_at: SystemTime::now(),
            completed_at: Some(SystemTime::now()),
            key_fields,
        })
        .await
        .expect("seed tx should succeed");

    let xml = "<Document><FIToFICstmrCdtTrf><GrpHdr><MsgId>MSG-DUP-1</MsgId></GrpHdr></FIToFICstmrCdtTrf></Document>";
    let report = app
        .process("duplicate-guard", "TX-NEW", "http-in", "pacs.008", xml)
        .await
        .expect("process should return report");

    assert_eq!(report.outcome, Outcome::Aborted);
}

#[tokio::test]
async fn outbound_delivery_failure_marks_transaction_poison() {
    let config = RuntimeConfig::parse(OUTBOUND_CONFIG).expect("config should parse");
    let app = RuntimeApp::from_config(&config)
        .await
        .expect("app should build");
    let err = app
        .process("outbound", "TX-OUT-1", "http-in", "pacs.008", "<Document/>")
        .await
        .expect_err("outbound send should fail");
    assert!(
        err.to_string().contains("outbound delivery failed"),
        "unexpected error: {err}"
    );

    let record = app
        .store_handle()
        .find_by_id("TX-OUT-1")
        .await
        .expect("lookup")
        .expect("record");
    assert_eq!(record.state, "POISON");

    // The raw message must survive in the dead-letter store for replay.
    let letters = app
        .store_handle()
        .list_dead_letters(mx20022_store::DeadLetterQuery {
            pipeline: None,
            limit: Some(10),
        })
        .await
        .expect("list dead letters");
    assert_eq!(letters.len(), 1);
    assert_eq!(letters[0].tx_id, "TX-OUT-1");
    assert_eq!(letters[0].raw_message, "<Document/>");
    assert_eq!(letters[0].reason, "outbound delivery failed");
    assert!(!err.to_string().contains("REVIEW_MARKER"));
}

const RECOVERY_CONFIG: &str = r#"
[runtime]
name = "test-runtime"
instance_id = "local-01"

[store]
backend = "sqlite"
url = "sqlite::memory:"

[channels.http-in]
type = "http"
mode = "server"
bind = "127.0.0.1:0"

[[pipeline]]
name = "recovery"
channel_in = "http-in"
message_types = ["pacs.008"]
participants = [
  { name = "message-logger", config = {} },
]
"#;

#[tokio::test]
async fn replay_keeps_original_receipt_keys_and_audit_history() {
    let config = RuntimeConfig::parse(RECOVERY_CONFIG).unwrap();
    let app = RuntimeApp::from_config(&config).await.unwrap();
    let store = app.store_handle();
    let original = TransactionRecord {
        tx_id: "historical".into(),
        pipeline: "recovery".into(),
        source_channel: "http-in".into(),
        message_type: "pacs.008".into(),
        raw_message: "<Document/>".into(),
        state: "PREPARING".into(),
        received_at: SystemTime::UNIX_EPOCH + Duration::from_secs(100),
        completed_at: None,
        key_fields: HashMap::from([("message_id".into(), "original-message".into())]),
    };
    store.begin_transaction(&original).await.unwrap();
    store
        .append_context_entry(
            &original.tx_id,
            mx20022_store::ContextEntry {
                tx_id: original.tx_id.clone(),
                key: "route".into(),
                writer: "original".into(),
                written_at: original.received_at,
            },
        )
        .await
        .unwrap();
    store
        .poison_transaction(&original.tx_id, "failed delivery")
        .await
        .unwrap();
    store.replay_dead_letter("DL-historical").await.unwrap();
    let report = app.recover_incomplete_transactions(10).await.unwrap();
    assert_eq!(report.recovered, 1);
    let recovered = store.find_by_id(&original.tx_id).await.unwrap().unwrap();
    assert_eq!(recovered.state, "COMMITTED");
    assert_eq!(recovered.key_fields, original.key_fields);
    assert_eq!(recovered.received_at, original.received_at);
    let history = store.list_context_entries(&original.tx_id).await.unwrap();
    assert_eq!(history[0].writer, "original");
}

#[tokio::test]
async fn recovers_incomplete_transactions_from_store() {
    let config = RuntimeConfig::parse(RECOVERY_CONFIG).expect("config should parse");
    let app = RuntimeApp::from_config(&config)
        .await
        .expect("app should build");

    let store: Arc<dyn Store> = app.store_handle();
    store
        .begin_transaction(&TransactionRecord {
            tx_id: "TX-REC-1".to_string(),
            pipeline: "recovery".to_string(),
            source_channel: "http-in".to_string(),
            message_type: "pacs.008".to_string(),
            raw_message: "<Document/>".to_string(),
            state: "PREPARING".to_string(),
            received_at: SystemTime::now(),
            completed_at: None,
            key_fields: HashMap::new(),
        })
        .await
        .expect("seed tx should succeed");

    let report = app
        .recover_incomplete_transactions(10)
        .await
        .expect("recovery should run");
    assert_eq!(report.attempted, 1);
    assert_eq!(report.recovered, 1);
    assert_eq!(report.failed, 0);

    let updated = store
        .find_by_id("TX-REC-1")
        .await
        .expect("lookup should succeed")
        .expect("record should exist");
    assert_eq!(updated.state, "COMMITTED");
}

#[tokio::test]
async fn recovery_dead_letters_transactions_that_fail_replay() {
    // Permanent recovery failures (unknown pipeline) must leave the
    // recovery query set via dead-letter + Poison.
    let config = RuntimeConfig::parse(RECOVERY_CONFIG).expect("config should parse");
    let app = RuntimeApp::from_config(&config)
        .await
        .expect("app should build");

    let store: Arc<dyn Store> = app.store_handle();
    // Seed a tx whose pipeline does not exist in the config, so process()
    // returns UnknownPipeline and recovery fails deterministically.
    store
        .begin_transaction(&TransactionRecord {
            tx_id: "TX-REC-FAIL".to_string(),
            pipeline: "nonexistent-pipeline".to_string(),
            source_channel: "http-in".to_string(),
            message_type: "pacs.008".to_string(),
            raw_message: "<Document/>".to_string(),
            state: "PREPARING".to_string(),
            received_at: SystemTime::now(),
            completed_at: None,
            key_fields: HashMap::new(),
        })
        .await
        .expect("seed tx should succeed");

    let report = app
        .recover_incomplete_transactions(10)
        .await
        .expect("recovery should run");
    assert_eq!(report.attempted, 1);
    assert_eq!(report.recovered, 0);
    assert_eq!(report.failed, 1);
    assert_eq!(report.dead_lettered, 1);

    // The failed tx is now Poison (outside the recovery query states),
    // so a second recovery pass does not replay it.
    let second = app
        .recover_incomplete_transactions(10)
        .await
        .expect("recovery should run");
    assert_eq!(second.attempted, 0, "failed tx should not replay");

    let updated = store
        .find_by_id("TX-REC-FAIL")
        .await
        .expect("lookup should succeed")
        .expect("record should exist");
    assert_eq!(updated.state, "POISON");

    // The raw message is preserved in the dead-letter store for operator
    // replay once the root cause is fixed.
    use mx20022_store::DeadLetterQuery;
    let letters = store
        .list_dead_letters(DeadLetterQuery {
            pipeline: None,
            limit: Some(10),
        })
        .await
        .expect("list dead letters");
    assert_eq!(letters.len(), 1);
    assert_eq!(letters[0].tx_id, "TX-REC-FAIL");
    assert_eq!(letters[0].raw_message, "<Document/>");
}

#[test]
fn recovery_quarantine_skips_terminal_and_outbound_errors() {
    use super::{recovery_should_quarantine, RuntimeBuildError};

    let permanent = RuntimeBuildError::UnknownPipeline("missing".to_string());
    // Outbound failures are not quarantined *here* because process()
    // already marked the row POISON and saved its dead letter; recovery
    // must not double-quarantine or re-poison a terminal row.
    let outbound_failure = RuntimeBuildError::Outbound("downstream down".to_string());

    assert!(recovery_should_quarantine("PREPARING", &permanent));
    assert!(!recovery_should_quarantine("COMMITTED", &permanent));
    assert!(!recovery_should_quarantine("POISON", &permanent));
    assert!(!recovery_should_quarantine("PREPARING", &outbound_failure));
    assert!(!recovery_should_quarantine("COMMITTING", &outbound_failure));
}

#[tokio::test]
async fn recovery_with_unavailable_downstream_dead_letters_and_stops_replaying() {
    // Review probe: recovery replays into a pipeline whose outbound is
    // down. process() poisons the row AND saves a dead letter, so the
    // raw message survives and the row never replays again.
    let config = RuntimeConfig::parse(OUTBOUND_CONFIG).expect("config should parse");
    let app = RuntimeApp::from_config(&config)
        .await
        .expect("app should build");

    let store: Arc<dyn Store> = app.store_handle();
    store
        .begin_transaction(&TransactionRecord {
            tx_id: "TX-REC-OUT".to_string(),
            pipeline: "outbound".to_string(),
            source_channel: "http-in".to_string(),
            message_type: "pacs.008".to_string(),
            raw_message: "<Document/>".to_string(),
            state: "PREPARING".to_string(),
            received_at: SystemTime::now(),
            completed_at: None,
            key_fields: HashMap::new(),
        })
        .await
        .expect("seed tx should succeed");

    let report = app
        .recover_incomplete_transactions(10)
        .await
        .expect("recovery should run");
    assert_eq!(report.attempted, 1);
    assert_eq!(report.failed, 1);
    assert_eq!(report.dead_lettered, 1);

    let updated = store
        .find_by_id("TX-REC-OUT")
        .await
        .expect("lookup")
        .expect("record");
    assert_eq!(updated.state, "POISON");

    let letters = store
        .list_dead_letters(mx20022_store::DeadLetterQuery {
            pipeline: None,
            limit: Some(10),
        })
        .await
        .expect("list dead letters");
    assert_eq!(letters.len(), 1, "failed recovery must leave a dead letter");
    assert_eq!(letters[0].tx_id, "TX-REC-OUT");
    assert_eq!(letters[0].raw_message, "<Document/>");

    let second = app
        .recover_incomplete_transactions(10)
        .await
        .expect("recovery should run");
    assert_eq!(second.attempted, 0, "poisoned tx should not replay");
}

#[tokio::test]
async fn recovery_does_not_poison_already_committed_row() {
    let config = RuntimeConfig::parse(RECOVERY_CONFIG).expect("config should parse");
    let app = RuntimeApp::from_config(&config)
        .await
        .expect("app should build");

    let store: Arc<dyn Store> = app.store_handle();
    store
        .begin_transaction(&TransactionRecord {
            tx_id: "TX-REC-COMMITTED".to_string(),
            pipeline: "recovery".to_string(),
            source_channel: "http-in".to_string(),
            message_type: "pacs.008".to_string(),
            raw_message: "<Document/>".to_string(),
            state: "COMMITTED".to_string(),
            received_at: SystemTime::now(),
            completed_at: None,
            key_fields: HashMap::new(),
        })
        .await
        .expect("seed tx should succeed");

    let quarantined = app
        .maybe_quarantine_failed_recovery(
            "TX-REC-COMMITTED",
            &RuntimeBuildError::UnknownPipeline("missing".to_string()),
        )
        .await
        .expect("inspect committed transaction");
    assert!(!quarantined);

    let updated = store
        .find_by_id("TX-REC-COMMITTED")
        .await
        .expect("lookup should succeed")
        .expect("record should exist");
    assert_eq!(updated.state, "COMMITTED");
}

const RELOAD_CONFIG_BASE: &str = r#"
[runtime]
name = "test-runtime"
instance_id = "local-01"

[store]
backend = "sqlite"
url = "sqlite::memory:"

[channels.http-in]
type = "http"
mode = "server"
bind = "127.0.0.1:0"

[[pipeline]]
name = "reloadable"
channel_in = "http-in"
message_types = ["pacs.008"]
participants = [
  { name = "rate-limiter", config = { rate_per_second = 10, burst = 20, scope = "global" } },
  { name = "message-logger", config = { tag = "v1" } },
]
"#;

const RELOAD_CONFIG_UPDATED: &str = r#"
[runtime]
name = "test-runtime"
instance_id = "local-01"

[store]
backend = "sqlite"
url = "sqlite::memory:"

[channels.http-in]
type = "http"
mode = "server"
bind = "127.0.0.1:0"

[[pipeline]]
name = "reloadable"
channel_in = "http-in"
message_types = ["pacs.008"]
participants = [
  { name = "rate-limiter", config = { rate_per_second = 100, burst = 200, scope = "source_channel" } },
  { name = "message-logger", config = { tag = "v2" } },
]
"#;

const RELOAD_CONFIG_TOPOLOGY_CHANGE: &str = r#"
[runtime]
name = "test-runtime"
instance_id = "local-01"

[store]
backend = "sqlite"
url = "sqlite::memory:"

[channels.http-in]
type = "http"
mode = "server"
bind = "127.0.0.1:0"

[[pipeline]]
name = "reloadable"
channel_in = "http-in"
message_types = ["pacs.008"]
participants = [
  { name = "message-logger", config = { tag = "v2" } },
]
"#;

#[tokio::test]
async fn reloads_participant_configs_when_topology_is_unchanged() {
    let base = RuntimeConfig::parse(RELOAD_CONFIG_BASE).expect("base config should parse");
    let app = RuntimeApp::from_config(&base)
        .await
        .expect("app should build");
    let updated = RuntimeConfig::parse(RELOAD_CONFIG_UPDATED).expect("updated config should parse");

    let report = app
        .reload_participant_configs(&updated)
        .await
        .expect("reload should succeed");
    assert_eq!(report.pipelines_reloaded, 1);
    assert_eq!(report.participants_reloaded, 2);
}

#[tokio::test]
async fn rejects_reload_when_participant_topology_changes() {
    let base = RuntimeConfig::parse(RELOAD_CONFIG_BASE).expect("base config should parse");
    let app = RuntimeApp::from_config(&base)
        .await
        .expect("app should build");
    let changed =
        RuntimeConfig::parse(RELOAD_CONFIG_TOPOLOGY_CHANGE).expect("changed config should parse");

    let error = app
        .reload_participant_configs(&changed)
        .await
        .expect_err("reload should fail");
    assert!(
        error
            .to_string()
            .contains("participant order/topology changed"),
        "unexpected error: {error}"
    );
}

const TIMEOUT_CONFIG: &str = r#"
[runtime]
name = "test-runtime"
instance_id = "local-01"

[store]
backend = "sqlite"
url = "sqlite::memory:"

[channels.http-in]
type = "http"
mode = "server"
bind = "127.0.0.1:0"

[[pipeline]]
name = "timeout-pipeline"
channel_in = "http-in"
message_types = ["pacs.008"]
timeout_ms = 1
participants = [
  { name = "slow", config = { sleep_ms = 100 } },
]
"#;

#[tokio::test]
async fn recovery_counts_a_failed_commit_as_dead_lettered() {
    use mx20022_runtime_core::{
        context::Context,
        participant::{Action, Participant, ParticipantError},
        transaction_manager::TransactionManager,
    };

    struct FailingCommit;
    #[async_trait::async_trait]
    impl Participant for FailingCommit {
        fn name(&self) -> &str {
            "failing-commit"
        }
        async fn prepare(&self, _: &mut Context) -> Result<Action, ParticipantError> {
            Ok(Action::Prepared)
        }
        async fn commit(&self, _: &mut Context) -> Result<(), ParticipantError> {
            Err(ParticipantError::new("commit failed"))
        }
    }

    let config = RuntimeConfig::parse(RECOVERY_CONFIG).unwrap();
    let app = RuntimeApp::from_config(&config).await.unwrap();
    app.pipelines
        .write()
        .await
        .get_mut("recovery")
        .unwrap()
        .manager = Arc::new(TransactionManager::new(vec![Arc::new(FailingCommit)]));
    assert_dead_lettered_recovery(&app, "recovery", "pipeline outcome poison").await;
}

#[tokio::test]
async fn recovery_counts_a_timeout_as_dead_lettered() {
    let config = RuntimeConfig::parse(TIMEOUT_CONFIG).unwrap();
    let app = RuntimeApp::from_config(&config).await.unwrap();
    assert_dead_lettered_recovery(&app, "timeout-pipeline", "pipeline timeout after 1ms").await;
}

async fn assert_dead_lettered_recovery(app: &RuntimeApp, pipeline: &str, expected_reason: &str) {
    let store = app.store_handle();
    store
        .begin_transaction(&TransactionRecord {
            tx_id: "retry".into(),
            pipeline: pipeline.into(),
            source_channel: "http-in".into(),
            message_type: "pacs.008".into(),
            raw_message: "<Document/>".into(),
            state: "RECEIVED".into(),
            received_at: SystemTime::now(),
            completed_at: None,
            key_fields: HashMap::new(),
        })
        .await
        .unwrap();

    let report = app.recover_incomplete_transactions(10).await.unwrap();
    assert_eq!(
        report,
        super::RecoveryReport {
            attempted: 1,
            recovered: 0,
            failed: 1,
            dead_lettered: 1,
        }
    );
    let letters = store
        .list_dead_letters(mx20022_store::DeadLetterQuery {
            pipeline: None,
            limit: None,
        })
        .await
        .unwrap();
    assert_eq!(letters.len(), 1);
    assert_eq!(letters[0].reason, expected_reason);
    assert_eq!(letters[0].tx_id, "retry");
    assert_eq!(
        store.find_by_id("retry").await.unwrap().unwrap().state,
        "POISON"
    );
}

#[tokio::test]
async fn timeout_forces_poison_state() {
    let config = RuntimeConfig::parse(TIMEOUT_CONFIG).expect("config should parse");
    let app = RuntimeApp::from_config(&config)
        .await
        .expect("app should build");

    let err = app
        .process(
            "timeout-pipeline",
            "TX-TO-1",
            "http-in",
            "pacs.008",
            "<Document/>",
        )
        .await
        .expect_err("should timeout");

    assert!(
        err.to_string().contains("timed out"),
        "unexpected error: {err}"
    );

    let record = app
        .store_handle()
        .find_by_id("TX-TO-1")
        .await
        .expect("lookup")
        .expect("record");
    assert_eq!(record.state, "POISON");

    // Timeout-poisoned transactions keep their raw message for replay.
    let letters = app
        .store_handle()
        .list_dead_letters(mx20022_store::DeadLetterQuery {
            pipeline: None,
            limit: Some(10),
        })
        .await
        .expect("list dead letters");
    assert_eq!(letters.len(), 1);
    assert_eq!(letters[0].tx_id, "TX-TO-1");
    assert_eq!(letters[0].raw_message, "<Document/>");
    assert!(letters[0].reason.contains("timeout"));
}

const CORRELATION_MATCH_CONFIG: &str = r#"
[runtime]
name = "test-runtime"
instance_id = "local-01"

[store]
backend = "sqlite"
url = "sqlite::memory:"

[channels.http-in]
type = "http"
mode = "server"
bind = "127.0.0.1:0"

[[pipeline]]
name = "correlation-match"
channel_in = "http-in"
message_types = ["pacs.008"]
participants = [
  { name = "correlation-key-setter", config = { correlation_key = "MSG-CORR-1", expected_message_type = "pacs.002" } },
]
"#;

#[tokio::test]
async fn correlation_match_response_invoked_for_committed_transaction() {
    let config = RuntimeConfig::parse(CORRELATION_MATCH_CONFIG).expect("config should parse");
    let app = RuntimeApp::from_config(&config)
        .await
        .expect("app should build");

    // Seed the store with a pending expectation that our lookup key will match
    let store: Arc<dyn Store> = app.store_handle();
    store
        .save_expectation(&mx20022_store::Expectation {
            id: "EXP-MATCH-1".to_string(),
            correlation_key: "MSG-CORR-1".to_string(),
            expected_message_type: "pacs.002".to_string(),
            timeout_at: SystemTime::now() + Duration::from_secs(60),
        })
        .await
        .expect("seed expectation should succeed");

    let report = app
        .process(
            "correlation-match",
            "TX-CORR-1",
            "http-in",
            "pacs.008",
            "<Document/>",
        )
        .await
        .expect("process should succeed");

    assert_eq!(report.outcome, Outcome::Committed);

    // The expectation should have been matched (no longer pending)
    let pending = store
        .count_pending_expectations()
        .await
        .expect("count should succeed");
    assert_eq!(
        pending, 0,
        "expectation should have been matched and removed from pending"
    );
}

const CORRELATION_REGISTER_CONFIG: &str = r#"
[runtime]
name = "test-runtime"
instance_id = "local-01"

[store]
backend = "sqlite"
url = "sqlite::memory:"

[channels.http-in]
type = "http"
mode = "server"
bind = "127.0.0.1:0"

[[pipeline]]
name = "correlation-register"
channel_in = "http-in"
message_types = ["pacs.008"]
participants = [
  { name = "correlation-expectation-setter", config = { expectation_id = "EXP-REG-1", correlation_key = "MSG-CORR-2", expected_message_type = "pacs.002", timeout_ms = 60000 } },
]
"#;

#[tokio::test]
async fn correlation_register_invoked_for_committed_transaction() {
    let config = RuntimeConfig::parse(CORRELATION_REGISTER_CONFIG).expect("config should parse");
    let app = RuntimeApp::from_config(&config)
        .await
        .expect("app should build");

    let report = app
        .process(
            "correlation-register",
            "TX-CORR-2",
            "http-in",
            "pacs.008",
            "<Document/>",
        )
        .await
        .expect("process should succeed");

    assert_eq!(report.outcome, Outcome::Committed);

    // The expectation should have been registered in the store
    let store: Arc<dyn Store> = app.store_handle();
    let pending = store
        .load_pending_expectations()
        .await
        .expect("load should succeed");
    assert_eq!(pending.len(), 1, "expectation should have been registered");
    assert_eq!(pending[0].id, "EXP-REG-1");
    assert_eq!(pending[0].correlation_key, "MSG-CORR-2");
    assert_eq!(pending[0].expected_message_type, "pacs.002");
}

// ── Builder config tests: happy-path ───────────────────────────

macro_rules! builder_config {
    ($name:expr, $config:expr) => {
        format!(
            r#"
[runtime]
name = "test-runtime"
instance_id = "local-01"

[store]
backend = "sqlite"
url = "sqlite::memory:"

[channels.http-in]
type = "http"
mode = "server"
bind = "127.0.0.1:0"

[[pipeline]]
name = "test-pipeline"
channel_in = "http-in"
message_types = ["pacs.008"]
participants = [
  {{ name = "{}", config = {{ {} }} }},
]
"#,
            $name, $config
        )
    };
}

#[tokio::test]
async fn build_message_logger_extracts_tag() {
    let toml = builder_config!("message-logger", "tag = 'audit'");
    let config = RuntimeConfig::parse(&toml).expect("config should parse");
    let app = RuntimeApp::from_config(&config).await;
    assert!(app.is_ok(), "message-logger with tag should build");
}

#[tokio::test]
async fn build_business_rule_validator_extracts_scheme() {
    for scheme in &["fednow", "sepa", "cbpr"] {
        let toml = builder_config!("business-rule-validator", format!("scheme = '{}'", scheme));
        let config = RuntimeConfig::parse(&toml).expect("config should parse");
        let app = RuntimeApp::from_config(&config).await;
        assert!(
            app.is_ok(),
            "business-rule-validator with scheme '{}' should build",
            scheme
        );
    }
}

#[tokio::test]
async fn build_duplicate_checker_extracts_keys() {
    let toml = builder_config!(
        "duplicate-checker",
        "keys = ['message_id', 'end_to_end_id', 'uetr']"
    );
    let config = RuntimeConfig::parse(&toml).expect("config should parse");
    let app = RuntimeApp::from_config(&config).await;
    assert!(app.is_ok(), "duplicate-checker with keys should build");
}

#[tokio::test]
async fn build_routing_engine_extracts_rules() {
    let toml = builder_config!(
        "routing-engine",
        "default_route = 'eu-out', rules = [{destination = 'us-out', message_type = 'pacs.008'}]"
    );
    let config = RuntimeConfig::parse(&toml).expect("config should parse");
    let app = RuntimeApp::from_config(&config).await;
    assert!(app.is_ok(), "routing-engine with rules should build");
}

#[tokio::test]
async fn build_rate_limiter_extracts_scope() {
    for scope in &["global", "message_type", "source_channel"] {
        let toml = builder_config!(
            "rate-limiter",
            format!("rate_per_second = 50.0, burst = 100.0, scope = '{}'", scope)
        );
        let config = RuntimeConfig::parse(&toml).expect("config should parse");
        let app = RuntimeApp::from_config(&config).await;
        assert!(
            app.is_ok(),
            "rate-limiter with scope '{}' should build",
            scope
        );
    }
}

#[tokio::test]
async fn build_circuit_breaker_extracts_threshold() {
    let toml = builder_config!("circuit-breaker", "failure_threshold = 10, open_ms = 5000");
    let config = RuntimeConfig::parse(&toml).expect("config should parse");
    let app = RuntimeApp::from_config(&config).await;
    assert!(app.is_ok(), "circuit-breaker with threshold should build");
}

#[tokio::test]
async fn build_status_response_builder_extracts_auto_pacs002() {
    let toml = builder_config!("status-response-builder", "auto_pacs002 = false");
    let config = RuntimeConfig::parse(&toml).expect("config should parse");
    let app = RuntimeApp::from_config(&config).await;
    assert!(
        app.is_ok(),
        "status-response-builder with auto_pacs002 should build"
    );
}

#[tokio::test]
async fn build_acknowledgement_builder_extracts_overwrite() {
    let toml = builder_config!("acknowledgement-builder", "overwrite_existing = true");
    let config = RuntimeConfig::parse(&toml).expect("config should parse");
    let app = RuntimeApp::from_config(&config).await;
    assert!(
        app.is_ok(),
        "acknowledgement-builder with overwrite should build"
    );
}

#[tokio::test]
async fn build_error_response_builder_extracts_overwrite() {
    let toml = builder_config!("error-response-builder", "overwrite_existing = true");
    let config = RuntimeConfig::parse(&toml).expect("config should parse");
    let app = RuntimeApp::from_config(&config).await;
    assert!(
        app.is_ok(),
        "error-response-builder with overwrite should build"
    );
}

// ── Builder config tests: invalid config rejection ─────────────

#[tokio::test]
async fn build_business_rule_validator_rejects_unknown_scheme() {
    let toml = builder_config!("business-rule-validator", "scheme = 'unknown-scheme'");
    let config = RuntimeConfig::parse(&toml).expect("config should parse");
    let err = match RuntimeApp::from_config(&config).await {
        Ok(_) => panic!("unknown scheme should fail"),
        Err(e) => e,
    };
    assert!(
        err.to_string().contains("unknown-scheme"),
        "error should mention the bad scheme: {}",
        err
    );
}

#[tokio::test]
async fn build_duplicate_checker_rejects_unknown_key() {
    let toml = builder_config!("duplicate-checker", "keys = ['bogus_field']");
    let config = RuntimeConfig::parse(&toml).expect("config should parse");
    let err = match RuntimeApp::from_config(&config).await {
        Ok(_) => panic!("unknown key should fail"),
        Err(e) => e,
    };
    assert!(
        err.to_string().contains("bogus_field"),
        "error should mention the bad key: {}",
        err
    );
}

#[tokio::test]
async fn build_routing_engine_rejects_rule_without_destination() {
    let toml = builder_config!("routing-engine", "rules = [{message_type = 'pacs.008'}]");
    let config = RuntimeConfig::parse(&toml).expect("config should parse");
    let err = match RuntimeApp::from_config(&config).await {
        Ok(_) => panic!("rule without destination should fail"),
        Err(e) => e,
    };
    assert!(
        err.to_string().contains("destination"),
        "error should mention missing destination: {}",
        err
    );
}

#[tokio::test]
async fn build_rate_limiter_rejects_unknown_scope() {
    let toml = builder_config!("rate-limiter", "scope = 'per_participant'");
    let config = RuntimeConfig::parse(&toml).expect("config should parse");
    let err = match RuntimeApp::from_config(&config).await {
        Ok(_) => panic!("unknown scope should fail"),
        Err(e) => e,
    };
    assert!(
        err.to_string().contains("per_participant"),
        "error should mention the bad scope: {}",
        err
    );
}

// ── Builder config tests: graceful handling of invalid types ───

#[tokio::test]
async fn build_message_logger_handles_non_string_tag() {
    let toml = builder_config!("message-logger", "tag = 12345");
    let config = RuntimeConfig::parse(&toml).expect("config should parse");
    let app = RuntimeApp::from_config(&config).await;
    assert!(app.is_ok(), "message-logger should ignore non-string tag");
}

#[tokio::test]
async fn build_circuit_breaker_handles_non_integer_threshold() {
    let toml = builder_config!("circuit-breaker", "failure_threshold = 'not-a-number'");
    let config = RuntimeConfig::parse(&toml).expect("config should parse");
    let app = RuntimeApp::from_config(&config).await;
    assert!(
        app.is_ok(),
        "circuit-breaker should ignore non-integer threshold"
    );
}

#[tokio::test]
async fn build_status_response_builder_handles_non_bool_auto() {
    let toml = builder_config!("status-response-builder", "auto_pacs002 = 'yes'");
    let config = RuntimeConfig::parse(&toml).expect("config should parse");
    let app = RuntimeApp::from_config(&config).await;
    assert!(
        app.is_ok(),
        "status-response-builder should ignore non-bool auto_pacs002"
    );
}

#[tokio::test]
async fn build_acknowledgement_builder_handles_non_bool_overwrite() {
    let toml = builder_config!("acknowledgement-builder", "overwrite_existing = 'yes'");
    let config = RuntimeConfig::parse(&toml).expect("config should parse");
    let app = RuntimeApp::from_config(&config).await;
    assert!(
        app.is_ok(),
        "acknowledgement-builder should ignore non-bool overwrite"
    );
}

#[tokio::test]
async fn build_error_response_builder_handles_non_bool_overwrite() {
    let toml = builder_config!("error-response-builder", "overwrite_existing = 'yes'");
    let config = RuntimeConfig::parse(&toml).expect("config should parse");
    let app = RuntimeApp::from_config(&config).await;
    assert!(
        app.is_ok(),
        "error-response-builder should ignore non-bool overwrite"
    );
}

// ── T6: Negative Config Path Tests ───────────────────────────────────────

const UNSUPPORTED_STORE_BACKEND_CONFIG: &str = r#"
[runtime]
name = "test-runtime"
instance_id = "local-01"

[store]
backend = "mongodb"
url = "mongodb://localhost:27017/test"

[channels.http-in]
type = "http"
mode = "server"
bind = "127.0.0.1:0"

[[pipeline]]
name = "demo"
channel_in = "http-in"
message_types = ["pacs.008"]
participants = [
  { name = "message-logger", config = {} },
]
"#;

#[tokio::test]
async fn unsupported_store_backend_returns_error() {
    let config =
        RuntimeConfig::parse(UNSUPPORTED_STORE_BACKEND_CONFIG).expect("config should parse");
    match RuntimeApp::from_config(&config).await {
        Err(RuntimeBuildError::UnsupportedStoreBackend(backend)) => {
            assert_eq!(backend, "mongodb");
        }
        Err(other) => panic!("expected UnsupportedStoreBackend, got: {:?}", other),
        Ok(_) => panic!("should reject unsupported store backend"),
    }
}

const INCOMPATIBLE_OUTBOUND_CHANNEL_CONFIG: &str = r#"
[runtime]
name = "test-runtime"
instance_id = "local-01"

[store]
backend = "sqlite"
url = "sqlite::memory:"

[channels.http-in]
type = "http"
mode = "server"
bind = "127.0.0.1:0"

[[pipeline]]
name = "bad-outbound"
channel_in = "http-in"
channel_out = "http-in"
message_types = ["pacs.008"]
participants = [
  { name = "message-logger", config = {} },
]
"#;

#[tokio::test]
async fn incompatible_outbound_channel_returns_error() {
    // Config validation only checks that channel_out *exists* in the
    // channels map — it does not verify type/mode compatibility.
    // from_config catches the case when the referenced channel cannot
    // serve as an outbound (e.g., a server-mode channel).
    let config = RuntimeConfig::parse(INCOMPATIBLE_OUTBOUND_CHANNEL_CONFIG)
        .expect("config should parse (validation passes)");
    match RuntimeApp::from_config(&config).await {
        Err(RuntimeBuildError::Channel(msg)) => {
            assert!(
                msg.contains("unsupported outbound channel"),
                "error should describe unsupported outbound, got: {}",
                msg
            );
            assert!(
                msg.contains("http-in"),
                "error should mention the channel name, got: {}",
                msg
            );
        }
        Err(other) => panic!("expected Channel error, got: {:?}", other),
        Ok(_) => panic!("should reject server-mode channel as outbound"),
    }
}

const UNKNOWN_PARTICIPANT_CONFIG: &str = r#"
[runtime]
name = "test-runtime"
instance_id = "local-01"

[store]
backend = "sqlite"
url = "sqlite::memory:"

[channels.http-in]
type = "http"
mode = "server"
bind = "127.0.0.1:0"

[[pipeline]]
name = "demo"
channel_in = "http-in"
message_types = ["pacs.008"]
participants = [
  { name = "nonexistent-participant", config = {} },
]
"#;

#[tokio::test]
async fn unknown_participant_name_returns_error() {
    let config = RuntimeConfig::parse(UNKNOWN_PARTICIPANT_CONFIG).expect("config should parse");
    match RuntimeApp::from_config(&config).await {
        Err(RuntimeBuildError::UnknownParticipant(name)) => {
            assert_eq!(name, "nonexistent-participant");
        }
        Err(other) => panic!("expected UnknownParticipant, got: {:?}", other),
        Ok(_) => panic!("should reject unknown participant name"),
    }
}
