// Copyright (C) 2026 mx20022-runtime contributors
// SPDX-License-Identifier: AGPL-3.0-only

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[cfg(feature = "channel-amqp")]
use mx20022_channel_amqp::{AmqpInboundChannel, AmqpInboundConfig};
#[cfg(feature = "channel-file")]
use mx20022_channel_file::FileInboundChannel;
#[cfg(feature = "channel-grpc")]
use mx20022_channel_grpc::{GrpcInboundChannel, GrpcInboundConfig};
#[cfg(feature = "channel-http")]
use mx20022_channel_http::{HttpInboundChannel, HttpInboundConfig};
#[cfg(feature = "channel-kafka")]
use mx20022_channel_kafka::{KafkaInboundChannel, KafkaInboundConfig};
#[cfg(feature = "channel-nats")]
use mx20022_channel_nats::{NatsInboundChannel, NatsInboundConfig};
#[cfg(feature = "channel-tcp")]
use mx20022_channel_tcp::{
    TcpFraming, TcpInboundChannel, TcpInboundConfig, TCP_DEFAULT_IDLE_TIMEOUT,
};
#[cfg(any(feature = "channel-http", feature = "channel-grpc"))]
use mx20022_channels::auth::{InboundAuthConfig, InboundAuthMode};
use mx20022_channels::{InboundChannel, InboundMessage};
use mx20022_config::{ChannelSection, RuntimeConfig};
use secrecy::{ExposeSecret, SecretString};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;

use crate::app::RuntimeApp;

static TX_COUNTER: AtomicU64 = AtomicU64::new(1);
const INBOUND_CHANNEL_BUFFER: usize = 1024;

pub async fn run_pipelines(
    app: Arc<RuntimeApp>,
    config: RuntimeConfig,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> Result<(), EngineError> {
    run_with_drain_timeout(app, config, shutdown, Duration::from_secs(30)).await
}

async fn run_with_drain_timeout(
    app: Arc<RuntimeApp>,
    config: RuntimeConfig,
    shutdown: impl std::future::Future<Output = ()>,
    deadline: Duration,
) -> Result<(), EngineError> {
    let result = serve_pipelines(&app, &config, shutdown, deadline).await;
    // Every exit, including setup errors, comes through this one cleanup path.
    app.shutdown_outbound_channels().await;
    let flushed = app.store_handle().shutdown().await.map_err(|error| {
        tracing::error!(%error, "store shutdown failed");
        EngineError::StoreShutdown(error.to_string())
    });
    result.and(flushed)
}

async fn serve_pipelines(
    app: &Arc<RuntimeApp>,
    config: &RuntimeConfig,
    shutdown: impl std::future::Future<Output = ()>,
    deadline: Duration,
) -> Result<(), EngineError> {
    // Validate every listener before starting any task.
    let mut channels = Vec::new();
    for pipeline in &config.pipelines {
        let Some(channel_cfg) = config.channels.get(&pipeline.channel_in) else {
            continue;
        };
        let channel_name = pipeline.channel_in.clone();
        if pipeline.max_concurrent == Some(0) {
            return Err(EngineError::Concurrency(format!(
                "pipeline {} requires max_concurrent > 0",
                pipeline.name
            )));
        }

        let inbound: Arc<dyn InboundChannel> =
            match (channel_cfg.channel_type.as_str(), channel_cfg.mode.as_str()) {
                #[cfg(feature = "channel-http")]
                ("http", "server") => Arc::new(HttpInboundChannel::new(HttpInboundConfig {
                    name: channel_name.clone(),
                    bind: extract_bind(channel_cfg)?,
                    content_type: "application/xml".to_string(),
                    auth: extract_inbound_auth(channel_cfg)?,
                    cors_allowed_origins: extract_string_vec_or_single(
                        channel_cfg,
                        "cors_allowed_origins",
                    ),
                    tls_cert_path: extract_optional(channel_cfg, "tls_cert"),
                    tls_key_path: extract_optional(channel_cfg, "tls_key"),
                })),
                #[cfg(feature = "channel-file")]
                ("file", "watch") => Arc::new(FileInboundChannel::new(
                    channel_name.clone(),
                    extract_required(channel_cfg, "directory")?,
                    extract_optional(channel_cfg, "pattern").unwrap_or_else(|| "*.xml".to_string()),
                    Duration::from_millis(
                        extract_u64(channel_cfg, "poll_interval_ms").unwrap_or(1000),
                    ),
                    extract_optional(channel_cfg, "move_processed_to").map(Into::into),
                    extract_optional(channel_cfg, "move_failed_to").map(Into::into),
                )),
                #[cfg(feature = "channel-grpc")]
                ("grpc", "server") => Arc::new(GrpcInboundChannel::new(GrpcInboundConfig {
                    name: channel_name.clone(),
                    bind: extract_bind(channel_cfg)?,
                    auth: extract_inbound_auth(channel_cfg)?,
                    tls_cert_path: extract_optional(channel_cfg, "tls_cert"),
                    tls_key_path: extract_optional(channel_cfg, "tls_key"),
                })),
                #[cfg(feature = "channel-tcp")]
                ("tcp", "server") => Arc::new(TcpInboundChannel::new(TcpInboundConfig {
                    name: channel_name.clone(),
                    bind: extract_bind(channel_cfg)?,
                    framing: extract_tcp_framing(channel_cfg),
                    content_type: extract_optional(channel_cfg, "content_type")
                        .unwrap_or_else(|| "application/xml".to_string()),
                    auth_token: extract_optional(channel_cfg, "auth_token")
                        .map(|value| SecretString::new(value.into_boxed_str())),
                    tls_cert_path: extract_optional(channel_cfg, "tls_cert"),
                    tls_key_path: extract_optional(channel_cfg, "tls_key"),
                    idle_timeout: extract_u64(channel_cfg, "idle_timeout_ms")
                        .map(Duration::from_millis)
                        .unwrap_or(TCP_DEFAULT_IDLE_TIMEOUT),
                })),
                #[cfg(feature = "channel-nats")]
                ("nats", "subscriber") => Arc::new(NatsInboundChannel::new(NatsInboundConfig {
                    name: channel_name.clone(),
                    endpoint: extract_required(channel_cfg, "endpoint")
                        .or_else(|_| extract_required(channel_cfg, "url"))?,
                    subject: extract_required(channel_cfg, "subject")?,
                    queue_group: extract_optional(channel_cfg, "queue_group"),
                    content_type: extract_optional(channel_cfg, "content_type")
                        .unwrap_or_else(|| "application/xml".to_string()),
                })),
                #[cfg(feature = "channel-kafka")]
                ("kafka", "consumer") => Arc::new(KafkaInboundChannel::new(KafkaInboundConfig {
                    name: channel_name.clone(),
                    brokers: extract_string_list_or_single(channel_cfg, "brokers")
                        .or_else(|| extract_optional(channel_cfg, "bootstrap_servers"))
                        .ok_or_else(|| {
                            EngineError::Config(
                                "kafka channel requires `brokers` or `bootstrap_servers`"
                                    .to_string(),
                            )
                        })?,
                    topic: extract_required(channel_cfg, "topic")?,
                    group_id: extract_optional(channel_cfg, "group_id")
                        .unwrap_or_else(|| format!("mxruntime-{}", channel_name)),
                    content_type: extract_optional(channel_cfg, "content_type")
                        .unwrap_or_else(|| "application/xml".to_string()),
                    security_protocol: extract_optional(channel_cfg, "security_protocol"),
                    ssl_ca_location: extract_optional(channel_cfg, "ssl_ca_location")
                        .or_else(|| extract_optional(channel_cfg, "tls_ca_cert")),
                })),
                #[cfg(feature = "channel-amqp")]
                ("amqp", "consumer") => Arc::new(AmqpInboundChannel::new(AmqpInboundConfig {
                    name: channel_name.clone(),
                    url: extract_required(channel_cfg, "url")?,
                    queue: extract_required(channel_cfg, "queue")?,
                    consumer_tag: extract_optional(channel_cfg, "consumer_tag")
                        .unwrap_or_else(|| format!("mxruntime-{}", channel_name)),
                    content_type: extract_optional(channel_cfg, "content_type")
                        .unwrap_or_else(|| "application/xml".to_string()),
                })),
                _ => {
                    tracing::warn!(
                        pipeline = %pipeline.name,
                        channel = %pipeline.channel_in,
                        channel_type = %channel_cfg.channel_type,
                        mode = %channel_cfg.mode,
                        "skipping unsupported inbound channel"
                    );
                    continue;
                }
            };

        channels.push((pipeline, inbound));
    }
    if channels.is_empty() {
        return Err(EngineError::NoSupportedPipelines);
    }

    let mut tasks = JoinSet::new();
    let (force_stop, _) = watch::channel(());
    let tx_id_prefix = build_tx_id_prefix(&config.runtime.instance_id);
    for (pipeline, inbound) in &channels {
        let (tx, mut rx) = mpsc::channel::<InboundMessage>(INBOUND_CHANNEL_BUFFER);
        let inbound_channel = Arc::clone(inbound);
        let pipeline_name = pipeline.name.clone();
        let channel_name = pipeline.channel_in.clone();
        let mut stop = force_stop.subscribe();
        tasks.spawn(async move {
            tokio::select! {
                biased;
                _ = stop.changed() => Ok(()),
                result = inbound_channel.run(tx) => result.map_err(|error| EngineError::ChannelRun {
                    pipeline: pipeline_name, channel: channel_name, message: error.to_string(),
                }),
            }
        });

        let app_for_pipeline = Arc::clone(app);
        let pipeline_name = pipeline.name.clone();
        let source_channel = pipeline.channel_in.clone();
        let default_message_type = pipeline
            .message_types
            .first()
            .cloned()
            .unwrap_or_else(|| "unknown".to_owned());
        let max_concurrent = pipeline.max_concurrent.unwrap_or(1000);
        let tx_id_prefix = tx_id_prefix.clone();
        let mut stop = force_stop.subscribe();
        tasks.spawn(async move {
            let mut message_tasks = JoinSet::new();
            let mut receiving = true;
            while receiving || !message_tasks.is_empty() {
                tokio::select! {
                    biased;
                    _ = stop.changed() => {
                        rx.close();
                        message_tasks.shutdown().await;
                        break;
                    }
                    Some(result) = message_tasks.join_next() => log_message_task_result(result),
                    msg = rx.recv(), if receiving && message_tasks.len() < max_concurrent => {
                        let Some(msg) = msg else {
                            receiving = false;
                            continue;
                        };
                        let app = Arc::clone(&app_for_pipeline);
                        let pipeline = pipeline_name.clone();
                        let source_channel = source_channel.clone();
                        let message_type = infer_message_type(&msg, &default_message_type);
                        let raw = msg.raw;
                        let tx_id_prefix = tx_id_prefix.clone();

                        message_tasks.spawn(async move {
                            let tx_id = next_tx_id(&tx_id_prefix);

                            if let Err(error) = app
                                .process(&pipeline, tx_id.clone(), source_channel, message_type, raw)
                                .await
                            {
                                tracing::error!(
                                    tx_id = %tx_id,
                                    pipeline = %pipeline,
                                    error = %error,
                                    "pipeline processing failed"
                                );
                            }
                        });
                    }
                }
            }
            Ok(())
        });

        tracing::info!(
            pipeline = %pipeline.name,
            channel = %pipeline.channel_in,
            max_concurrent,
            "started inbound pipeline"
        );
    }

    let mut failure = tokio::select! {
        _ = shutdown => None,
        result = join_tasks(&mut tasks) => result.err(),
    };
    let drain = async {
        for (_, channel) in &channels {
            if let Err(error) = channel.shutdown().await {
                tracing::error!(channel = channel.name(), %error, "inbound shutdown failed");
                failure
                    .get_or_insert_with(|| EngineError::ChannelShutdown(channel.name().to_owned()));
            }
        }
        // Keep draining siblings after a failed channel or panicked task.
        while let Err(error) = join_tasks(&mut tasks).await {
            tracing::error!(%error, "pipeline task failed during drain");
            failure.get_or_insert(error);
        }
    };
    if tokio::time::timeout(deadline, drain).await.is_err() {
        // Let each receiver cancel AND join its message tasks before flushing.
        force_stop.send_replace(());
        while tasks.join_next().await.is_some() {}
        return Err(EngineError::DrainTimeout(deadline));
    }
    failure.map_or(Ok(()), Err)
}

async fn join_tasks(tasks: &mut JoinSet<Result<(), EngineError>>) -> Result<(), EngineError> {
    while let Some(task) = tasks.join_next().await {
        task.map_err(|error| EngineError::TaskJoin(error.to_string()))??;
    }
    Ok(())
}

/// Log a finished message task. A panic surfaces as a JoinError; we log and
/// continue rather than aborting the whole pipeline, so one bad message
/// doesn't prevent the others from completing.
fn log_message_task_result(result: Result<(), tokio::task::JoinError>) {
    if let Err(error) = result {
        if error.is_panic() {
            tracing::error!(error = %error, "message task panicked");
        } else {
            tracing::warn!(error = %error, "message task cancelled");
        }
    }
}

#[cfg(any(
    feature = "channel-http",
    feature = "channel-grpc",
    feature = "channel-tcp",
    feature = "channel-file",
    feature = "channel-nats",
    feature = "channel-kafka",
    feature = "channel-amqp"
))]
fn extract_bind(channel_cfg: &ChannelSection) -> Result<String, EngineError> {
    extract_required(channel_cfg, "bind")
}

#[cfg(any(
    feature = "channel-http",
    feature = "channel-grpc",
    feature = "channel-tcp",
    feature = "channel-file",
    feature = "channel-nats",
    feature = "channel-kafka",
    feature = "channel-amqp"
))]
fn extract_required(channel_cfg: &ChannelSection, key: &str) -> Result<String, EngineError> {
    channel_cfg
        .extra
        .get(key)
        .and_then(|v| v.as_str())
        .map(ToString::to_string)
        .ok_or_else(|| EngineError::Config(format!("channel requires `{key}`")))
}

#[cfg(any(
    feature = "channel-http",
    feature = "channel-grpc",
    feature = "channel-tcp",
    feature = "channel-file",
    feature = "channel-nats",
    feature = "channel-kafka",
    feature = "channel-amqp"
))]
fn extract_optional(channel_cfg: &ChannelSection, key: &str) -> Option<String> {
    channel_cfg
        .extra
        .get(key)
        .and_then(|v| v.as_str())
        .map(ToString::to_string)
}

#[cfg(feature = "channel-http")]
fn extract_string_vec_or_single(channel_cfg: &ChannelSection, key: &str) -> Vec<String> {
    let Some(value) = channel_cfg.extra.get(key) else {
        return Vec::new();
    };
    if let Some(single) = value.as_str() {
        return vec![single.to_string()];
    }
    value
        .as_array()
        .map(|values| {
            values
                .iter()
                .filter_map(|item| item.as_str().map(ToString::to_string))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default()
}

#[cfg(any(feature = "channel-tcp", feature = "channel-file"))]
fn extract_u64(channel_cfg: &ChannelSection, key: &str) -> Option<u64> {
    channel_cfg
        .extra
        .get(key)
        .and_then(|v| v.as_integer())
        .and_then(|v| u64::try_from(v).ok())
}

#[cfg(feature = "channel-kafka")]
fn extract_string_list_or_single(channel_cfg: &ChannelSection, key: &str) -> Option<String> {
    let value = channel_cfg.extra.get(key)?;
    if let Some(v) = value.as_str() {
        return Some(v.to_string());
    }
    if let Some(values) = value.as_array() {
        let items = values
            .iter()
            .filter_map(|v| v.as_str().map(ToString::to_string))
            .collect::<Vec<_>>();
        if items.is_empty() {
            None
        } else {
            Some(items.join(","))
        }
    } else {
        None
    }
}

#[cfg(feature = "channel-tcp")]
fn extract_tcp_framing(channel_cfg: &ChannelSection) -> TcpFraming {
    match extract_optional(channel_cfg, "framing").as_deref() {
        Some("delimiter") => {
            let delimiter = extract_u64(channel_cfg, "delimiter_byte")
                .and_then(|v| u8::try_from(v).ok())
                .unwrap_or(b'\n');
            TcpFraming::Delimiter(delimiter)
        }
        _ => TcpFraming::LengthPrefixed,
    }
}

fn infer_message_type(msg: &InboundMessage, fallback: &str) -> String {
    if msg.content_type.contains("json") {
        return "json-message".to_string();
    }

    fallback.to_string()
}

#[cfg(any(feature = "channel-http", feature = "channel-grpc"))]
fn extract_inbound_auth(channel_cfg: &ChannelSection) -> Result<InboundAuthConfig, EngineError> {
    let mode = extract_optional(channel_cfg, "auth_mode").unwrap_or_else(|| "disabled".to_string());
    let mode = match mode.as_str() {
        "disabled" => InboundAuthMode::Disabled,
        "static_bearer" => InboundAuthMode::StaticBearer,
        "jwt_hs256" => InboundAuthMode::JwtHs256,
        other => {
            return Err(EngineError::Config(format!(
                "invalid auth_mode `{other}` for channel `{}`",
                channel_cfg.channel_type
            )))
        }
    };

    let required_roles = channel_cfg
        .extra
        .get("auth_required_roles")
        .and_then(|value| value.as_array())
        .map(|values| {
            values
                .iter()
                .filter_map(|item| item.as_str().map(ToString::to_string))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    let auth = InboundAuthConfig {
        mode,
        bearer_token: extract_optional(channel_cfg, "auth_bearer_token")
            .map(|value| SecretString::new(value.into_boxed_str())),
        jwt_hs256_secret: extract_optional(channel_cfg, "auth_jwt_hs256_secret")
            .map(|value| SecretString::new(value.into_boxed_str())),
        jwt_issuer: extract_optional(channel_cfg, "auth_jwt_issuer"),
        jwt_audience: extract_optional(channel_cfg, "auth_jwt_audience"),
        required_roles,
        require_mtls_subject: channel_cfg
            .extra
            .get("auth_require_mtls_subject")
            .and_then(|value| value.as_bool())
            .unwrap_or(false),
        mtls_subject_header: extract_optional(channel_cfg, "auth_mtls_subject_header")
            .unwrap_or_else(|| "x-client-cert-subject".to_string()),
        mtls_allowed_subjects: channel_cfg
            .extra
            .get("auth_mtls_allowed_subjects")
            .and_then(|value| value.as_array())
            .map(|values| {
                values
                    .iter()
                    .filter_map(|item| item.as_str().map(ToString::to_string))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default(),
    };

    match auth.mode {
        InboundAuthMode::Disabled => {
            tracing::warn!(
                channel_type = %channel_cfg.channel_type,
                mode = %channel_cfg.mode,
                "inbound channel auth is disabled"
            );
            Ok(auth)
        }
        InboundAuthMode::StaticBearer => {
            if auth
                .bearer_token
                .as_ref()
                .map(|value| !value.expose_secret().trim().is_empty())
                .unwrap_or(false)
            {
                Ok(auth)
            } else {
                Err(EngineError::Config(
                    "channel auth_mode=static_bearer requires auth_bearer_token".to_string(),
                ))
            }
        }
        InboundAuthMode::JwtHs256 => {
            if !auth
                .jwt_hs256_secret
                .as_ref()
                .map(|value| !value.expose_secret().trim().is_empty())
                .unwrap_or(false)
            {
                return Err(EngineError::Config(
                    "channel auth_mode=jwt_hs256 requires auth_jwt_hs256_secret".to_string(),
                ));
            }
            // Require explicit role gating: without required_roles, any token
            // signed with the secret is fully authorized to ingest messages,
            // which is almost never the intended deployment posture.
            if auth.required_roles.is_empty() {
                return Err(EngineError::Config(
                    "channel auth_mode=jwt_hs256 requires auth_required_roles \
                     (without it, any signed token is fully authorized)"
                        .to_string(),
                ));
            }
            Ok(auth)
        }
    }
}

fn build_tx_id_prefix(instance_id: &str) -> String {
    let safe_instance = instance_id
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
                ch
            } else {
                '-'
            }
        })
        .collect::<String>();
    format!("TX-{safe_instance}-p{}", std::process::id())
}

fn next_tx_id(prefix: &str) -> String {
    let count = TX_COUNTER.fetch_add(1, Ordering::Relaxed);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_else(|_| Duration::from_secs(0))
        .as_millis();
    format!("{prefix}-{now}-{count}")
}

#[derive(Debug, thiserror::Error)]
pub enum EngineError {
    #[error("config error: {0}")]
    Config(String),
    #[error("no supported pipelines were configured")]
    NoSupportedPipelines,
    #[error("channel task failed for pipeline `{pipeline}` channel `{channel}`: {message}")]
    ChannelRun {
        pipeline: String,
        channel: String,
        message: String,
    },
    #[error("concurrency error: {0}")]
    Concurrency(String),
    #[error("pipeline drain incomplete after {0:?}; unfinished tasks cancelled")]
    DrainTimeout(Duration),
    #[error("inbound channel shutdown failed: {0}")]
    ChannelShutdown(String),
    #[error("store shutdown failed: {0}")]
    StoreShutdown(String),
    #[error("task join error: {0}")]
    TaskJoin(String),
}

#[cfg(test)]
mod tests {
    use mx20022_channels::InboundMessage;
    use mx20022_config::RuntimeConfig;
    use secrecy::ExposeSecret;

    use super::{build_tx_id_prefix, infer_message_type, next_tx_id};
    #[cfg(any(feature = "channel-http", feature = "channel-grpc"))]
    use super::{extract_inbound_auth, EngineError};

    #[test]
    fn infer_message_type_uses_json_marker() {
        let msg = InboundMessage {
            raw: "{\"ok\":true}".to_string(),
            content_type: "application/json".to_string(),
        };
        assert_eq!(infer_message_type(&msg, "pacs.008"), "json-message");
    }

    #[test]
    fn infer_message_type_falls_back_for_xml_and_unknown_types() {
        let xml = InboundMessage {
            raw: "<Document/>".to_string(),
            content_type: "application/xml".to_string(),
        };
        let plain = InboundMessage {
            raw: "plain".to_string(),
            content_type: "text/plain".to_string(),
        };
        assert_eq!(infer_message_type(&xml, "pacs.008"), "pacs.008");
        assert_eq!(infer_message_type(&plain, "pacs.008"), "pacs.008");
    }

    #[test]
    fn tx_id_prefix_includes_instance_id_and_pid() {
        let prefix = build_tx_id_prefix("local.node/01");
        assert!(prefix.starts_with("TX-local-node-01-p"));
    }

    #[test]
    fn next_tx_id_is_prefixed_and_unique() {
        let prefix = "TX-local-01-p1234";
        let first = next_tx_id(prefix);
        let second = next_tx_id(prefix);
        assert!(first.starts_with(prefix));
        assert!(second.starts_with(prefix));
        assert_ne!(first, second);
    }

    #[cfg(any(feature = "channel-http", feature = "channel-grpc"))]
    fn channel_config_block(extra_lines: &str) -> RuntimeConfig {
        let raw = format!(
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
{extra_lines}

[[pipeline]]
name = "demo"
channel_in = "http-in"
participants = [{{ name = "message-logger" }}]
"#
        );
        RuntimeConfig::parse(&raw).expect("config should parse")
    }

    #[cfg(any(feature = "channel-http", feature = "channel-grpc"))]
    #[test]
    fn extract_inbound_auth_rejects_missing_static_bearer_token() {
        let cfg = channel_config_block(r#"auth_mode = "static_bearer""#);
        let channel = cfg.channels.get("http-in").expect("channel should exist");
        let err = extract_inbound_auth(channel).expect_err("config should be rejected");
        assert!(
            matches!(err, EngineError::Config(message) if message.contains("auth_bearer_token"))
        );
    }

    #[cfg(any(feature = "channel-http", feature = "channel-grpc"))]
    #[test]
    fn extract_inbound_auth_accepts_valid_static_bearer() {
        let cfg = channel_config_block(
            r#"
auth_mode = "static_bearer"
auth_bearer_token = "secret"
"#,
        );
        let channel = cfg.channels.get("http-in").expect("channel should exist");
        let auth = extract_inbound_auth(channel).expect("auth should parse");
        assert!(
            auth.bearer_token
                .as_ref()
                .map(|value| value.expose_secret())
                == Some("secret")
        );
    }

    #[cfg(any(feature = "channel-http", feature = "channel-grpc"))]
    #[test]
    fn extract_inbound_auth_rejects_jwt_without_required_roles() {
        // Without required_roles any token signed with the secret is fully
        // authorized to ingest messages. Reject the config so operators must
        // declare an explicit role gate.
        let cfg = channel_config_block(
            r#"
auth_mode = "jwt_hs256"
auth_jwt_hs256_secret = "shared-secret"
"#,
        );
        let channel = cfg.channels.get("http-in").expect("channel should exist");
        let err = extract_inbound_auth(channel).expect_err("config should be rejected");
        assert!(
            matches!(err, EngineError::Config(ref message) if message.contains("auth_required_roles")),
            "expected required_roles rejection, got: {err:?}"
        );
    }

    #[cfg(any(feature = "channel-http", feature = "channel-grpc"))]
    #[test]
    fn extract_inbound_auth_accepts_jwt_with_required_roles() {
        let cfg = channel_config_block(
            r#"
auth_mode = "jwt_hs256"
auth_jwt_hs256_secret = "shared-secret"
auth_required_roles = ["channel.ingest"]
"#,
        );
        let channel = cfg.channels.get("http-in").expect("channel should exist");
        let auth = extract_inbound_auth(channel).expect("auth should parse");
        assert_eq!(auth.required_roles, vec!["channel.ingest".to_string()]);
    }

    #[cfg(feature = "channel-http")]
    fn pick_free_port() -> u16 {
        let listener =
            std::net::TcpListener::bind("127.0.0.1:0").expect("must bind ephemeral port");
        listener.local_addr().expect("must read local addr").port()
    }

    #[cfg(feature = "channel-http")]
    fn runnable_config(port: u16) -> RuntimeConfig {
        RuntimeConfig::parse(&format!(
            r#"
[runtime]
name = "engine-test"
instance_id = "engine-test-01"

[store]
backend = "sqlite"
url = "sqlite::memory:"

[channels.http-in]
type = "http"
mode = "server"
bind = "127.0.0.1:{port}"
auth_mode = "disabled"
allow_plaintext = true

[[pipeline]]
name = "demo"
channel_in = "http-in"
message_types = ["pacs.008"]
participants = [{{ name = "message-logger" }}]
"#
        ))
        .expect("config should parse")
    }

    #[cfg(feature = "channel-http")]
    #[tokio::test]
    async fn run_pipelines_returns_ok_when_shutdown_signals_immediately() {
        use std::sync::Arc;

        use super::run_pipelines;
        use crate::app::RuntimeApp;

        let port = pick_free_port();
        let config = runnable_config(port);
        let app = Arc::new(
            RuntimeApp::from_config(&config)
                .await
                .expect("app should build"),
        );
        // Already-resolved future = signal the engine to drain on first poll.
        let shutdown = async {};
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            run_pipelines(app, config, shutdown),
        )
        .await
        .expect("engine should exit before timeout");
        assert!(result.is_ok(), "engine returned error: {:?}", result.err());
    }

    #[cfg(feature = "channel-http")]
    #[tokio::test]
    async fn run_pipelines_returns_no_supported_pipelines_when_no_inbound_starts() {
        use std::sync::Arc;

        use super::{run_pipelines, EngineError};
        use crate::app::RuntimeApp;

        let port = pick_free_port();
        let mut config = runnable_config(port);
        let app = Arc::new(
            RuntimeApp::from_config(&config)
                .await
                .expect("app should build"),
        );
        // After the app has built (with the real http channel), poison the
        // config so the engine's per-pipeline match rejects every pipeline.
        // The validate() guard runs only at parse time, so direct mutation is
        // legal and exercises the engine's defensive `started == 0` branch.
        if let Some(channel) = config.channels.get_mut("http-in") {
            channel.channel_type = "nonexistent".to_string();
        }
        let result = run_pipelines(app, config, async {}).await;
        assert!(matches!(result, Err(EngineError::NoSupportedPipelines)));
    }

    #[cfg(feature = "channel-http")]
    #[tokio::test]
    async fn shutdown_outbound_channels_invokes_outbound_shutdown_without_error() {
        use std::sync::Arc;

        use crate::app::RuntimeApp;

        // Build an app whose pipeline declares an http outbound; the call
        // must complete without panic regardless of whether the outbound is
        // currently reachable (it is not — the URL is bogus).
        let in_port = pick_free_port();
        let toml = format!(
            r#"
[runtime]
name = "engine-test"
instance_id = "engine-test-02"

[store]
backend = "sqlite"
url = "sqlite::memory:"

[channels.http-in]
type = "http"
mode = "server"
bind = "127.0.0.1:{in_port}"
auth_mode = "disabled"
allow_plaintext = true

[channels.http-out]
type = "http"
mode = "client"
endpoint = "http://127.0.0.1:1/never-listened"
auth_mode = "disabled"
allow_plaintext = true

[[pipeline]]
name = "demo"
channel_in = "http-in"
channel_out = "http-out"
message_types = ["pacs.008"]
participants = [{{ name = "message-logger" }}]
"#
        );
        let config = RuntimeConfig::parse(&toml).expect("config should parse");
        let app = Arc::new(
            RuntimeApp::from_config(&config)
                .await
                .expect("app should build"),
        );
        // Direct call — must complete cleanly.
        app.shutdown_outbound_channels().await;
    }

    /// Shutdown must drain in-flight transactions before closing outbound
    /// channels: a slow participant plus a file outbound proves both the
    /// JoinSet drain and the outbound-after-drain ordering. If message tasks
    /// were detached again, or outbound were shut down before the drain, the
    /// immediate post-return assertions below would fail.
    #[cfg(all(feature = "channel-http", feature = "channel-file"))]
    #[tokio::test]
    async fn run_pipelines_drains_and_returns_ok_after_message_then_shutdown() {
        use std::sync::Arc;
        use std::time::Duration;

        use super::run_pipelines;
        use crate::app::RuntimeApp;
        use tokio::sync::oneshot;

        let out_dir = tempfile::tempdir().expect("outbound tempdir");
        let port = pick_free_port();
        let config = RuntimeConfig::parse(&format!(
            r#"
[runtime]
name = "engine-test"
instance_id = "engine-test-drain"

[store]
backend = "sqlite"
url = "sqlite::memory:"

[channels.http-in]
type = "http"
mode = "server"
bind = "127.0.0.1:{port}"
auth_mode = "disabled"
allow_plaintext = true

[channels.file-out]
type = "file"
mode = "write"
directory = "{dir}"

[[pipeline]]
name = "demo"
channel_in = "http-in"
channel_out = "file-out"
message_types = ["pacs.008"]
participants = [
  {{ name = "slow", config = {{ sleep_ms = 500 }} }},
  {{ name = "acknowledgement-builder", config = {{}} }},
]
"#,
            dir = out_dir.path().display()
        ))
        .expect("config should parse");
        let app = Arc::new(
            RuntimeApp::from_config(&config)
                .await
                .expect("app should build"),
        );

        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let engine_handle = tokio::spawn(run_pipelines(Arc::clone(&app), config, async move {
            let _ = shutdown_rx.await;
        }));

        assert!(
            mx20022_channels::wait_for_tcp(format!("127.0.0.1:{port}"), Duration::from_secs(2))
                .await,
            "inbound http should become ready"
        );

        // POST a minimal pacs.008 payload via a raw HTTP/1.1 request over a
        // TCP socket (avoids adding reqwest as a dev-dependency just for this
        // test). The inbound accepts the body and enqueues it; the slow
        // participant keeps the transaction in flight for ~500ms.
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let body = "<?xml version=\"1.0\"?>\
            <Document xmlns=\"urn:iso:std:iso:20022:tech:xsd:pacs.008.001.13\">\
            </Document>";
        let request = format!(
            "POST / HTTP/1.1\r\n\
             Host: 127.0.0.1:{port}\r\n\
             Content-Type: application/xml\r\n\
             Content-Length: {len}\r\n\
             Connection: close\r\n\
             \r\n\
             {body}",
            len = body.len()
        );
        let mut sock = tokio::net::TcpStream::connect(format!("127.0.0.1:{port}"))
            .await
            .expect("connect to inbound");
        sock.write_all(request.as_bytes())
            .await
            .expect("write POST");
        let mut response = Vec::new();
        sock.read_to_end(&mut response).await.ok();
        let response_str = String::from_utf8_lossy(&response);
        assert!(
            response_str.starts_with("HTTP/1.1 202") || response_str.starts_with("HTTP/1.1 200"),
            "inbound should accept the message (2xx); got: {}",
            response_str.split("\r\n").next().unwrap_or("?")
        );

        // Shut down while the transaction is still in flight.
        let _ = shutdown_tx.send(());

        tokio::time::timeout(Duration::from_secs(10), engine_handle)
            .await
            .expect("engine should drain and exit within 10s")
            .expect("engine task should not panic")
            .expect("run_pipelines should return Ok after drain");

        // Check the terminal state as soon as the engine returns — no polling
        // loop that could mask an orphaned in-flight task.
        let store = app.store_handle();
        let page = store
            .query(mx20022_store::StoreQuery {
                pipeline: Some("demo".to_string()),
                message_type: None,
                state: None,
                since: None,
                until: None,
                limit: Some(8),
            })
            .await
            .expect("store query");
        let record = page
            .records
            .first()
            .expect("drained transaction must be persisted when the engine returns");
        assert_eq!(
            record.state, "COMMITTED",
            "in-flight transaction must commit during drain, not be orphaned or poisoned"
        );

        // The outbound file must have been delivered: proves outbound
        // channels stayed open until after the drain.
        let delivered: Vec<_> = std::fs::read_dir(out_dir.path())
            .expect("read outbound dir")
            .filter_map(|entry| entry.ok())
            .filter(|entry| entry.path().extension().and_then(|e| e.to_str()) == Some("xml"))
            .collect();
        assert_eq!(
            delivered.len(),
            1,
            "drained transaction must deliver exactly one outbound file"
        );
        let contents = std::fs::read_to_string(delivered[0].path()).expect("read delivered file");
        assert!(
            contents.contains("head.001"),
            "delivered file should carry the acknowledgement, got: {contents}"
        );
    }

    #[cfg(feature = "channel-http")]
    #[tokio::test]
    async fn shutdown_reports_a_timeout_when_an_accepted_message_cannot_finish() {
        use std::sync::Arc;
        use std::time::Duration;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let port = pick_free_port();
        let mut config = runnable_config(port);
        let slow = &mut config.pipelines[0].participants[0];
        slow.name = "slow".to_owned();
        slow.config.insert("sleep_ms".into(), 60_000i64.into());
        let app = Arc::new(crate::app::RuntimeApp::from_config(&config).await.unwrap());
        let (sender, receiver) = tokio::sync::oneshot::channel::<()>();
        let runner = tokio::spawn(super::run_with_drain_timeout(
            Arc::clone(&app),
            config,
            async move { receiver.await.unwrap() },
            Duration::from_millis(50),
        ));
        let addr = format!("127.0.0.1:{port}");
        assert!(mx20022_channels::wait_for_tcp(&addr, Duration::from_secs(2)).await);
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream.write_all(b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/xml\r\nContent-Length: 11\r\nConnection: close\r\n\r\n<Document/>").await.unwrap();
        let mut reply = String::new();
        stream.read_to_string(&mut reply).await.unwrap();
        assert!(reply.starts_with("HTTP/1.1 202"), "{reply}");
        let store = app.store_handle();
        tokio::time::timeout(Duration::from_secs(2), async {
            while store
                .count_transactions_by_states(&["RECEIVED"])
                .await
                .unwrap()
                == 0
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("accepted transaction must be in flight");
        sender.send(()).unwrap();
        let result = tokio::time::timeout(Duration::from_secs(2), runner)
            .await
            .unwrap()
            .unwrap();
        assert!(
            matches!(result, Err(EngineError::DrainTimeout(_))),
            "{result:?}"
        );
        assert_eq!(
            store
                .count_transactions_by_states(&["RECEIVED"])
                .await
                .unwrap(),
            1
        );
    }
}
