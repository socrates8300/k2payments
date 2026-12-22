// Copyright (C) 2026 mx20022-runtime contributors
// SPDX-License-Identifier: AGPL-3.0-only

#[cfg(not(any(
    feature = "store-sqlite",
    feature = "store-postgres",
    feature = "store-rocksdb"
)))]
compile_error!(
    "at least one store backend feature must be enabled: store-sqlite, store-postgres, or store-rocksdb"
);

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use tokio::sync::RwLock;

#[cfg(feature = "channel-amqp")]
use mx20022_channel_amqp::{AmqpOutboundChannel, AmqpOutboundConfig};
#[cfg(feature = "channel-file")]
use mx20022_channel_file::FileOutboundChannel;
#[cfg(feature = "channel-grpc")]
use mx20022_channel_grpc::{GrpcOutboundChannel, GrpcOutboundConfig};
#[cfg(feature = "channel-http")]
use mx20022_channel_http::{HttpOutboundChannel, HttpOutboundConfig};
#[cfg(feature = "channel-kafka")]
use mx20022_channel_kafka::{KafkaOutboundChannel, KafkaOutboundConfig};
#[cfg(feature = "channel-nats")]
use mx20022_channel_nats::{NatsOutboundChannel, NatsOutboundConfig};
#[cfg(feature = "channel-tcp")]
use mx20022_channel_tcp::{TcpFraming, TcpOutboundChannel, TcpOutboundConfig};
use mx20022_channels::{OutboundChannel, OutboundMessage};
use mx20022_config::{ChannelSection, ParticipantConfig, RuntimeConfig};
use mx20022_correlation::{CorrelationEngine, CorrelationLookupKey};
use mx20022_participants::acknowledgement_builder::AcknowledgementBuilder;
use mx20022_participants::business_rule_validator::BusinessRuleValidator;
use mx20022_participants::cbpr_rule_validator::CbprRuleValidator;
use mx20022_participants::circuit_breaker::CircuitBreaker;
use mx20022_participants::duplicate_checker::{DuplicateChecker, DuplicateKey};
use mx20022_participants::error_response_builder::ErrorResponseBuilder;
use mx20022_participants::fednow_rule_validator::FednowRuleValidator;
use mx20022_participants::message_logger::MessageLogger;
use mx20022_participants::rate_limiter::{LimitScope, RateLimiter};
use mx20022_participants::routing_engine::{RouteRule, RoutingEngine};
use mx20022_participants::schema_validator::SchemaValidator;
use mx20022_participants::sepa_rule_validator::SepaRuleValidator;
use mx20022_participants::status_response_builder::StatusResponseBuilder;
use mx20022_runtime_core::context::{Context, ContextMeta};
use mx20022_runtime_core::participant::Participant;
use mx20022_runtime_core::transaction_manager::{Outcome, TransactionManager, TransactionReport};
use mx20022_store::{Store, StoreQuery};
#[cfg(feature = "store-postgres")]
use mx20022_store_postgres::PostgresStore;
#[cfg(feature = "store-rocksdb")]
use mx20022_store_rocksdb::RocksDbStore;
#[cfg(feature = "store-sqlite")]
use mx20022_store_sqlite::SqliteStore;

use crate::application::TransactionUseCase;
use crate::domain::{DomainError, TransactionRequest};

struct ActiveTransactionGuard {
    pipeline: String,
}

impl ActiveTransactionGuard {
    fn new(pipeline: impl Into<String>) -> Self {
        let pipeline = pipeline.into();
        mx20022_metrics::inc_active_transactions(&pipeline);
        Self { pipeline }
    }
}

impl Drop for ActiveTransactionGuard {
    fn drop(&mut self) {
        mx20022_metrics::dec_active_transactions(&self.pipeline);
    }
}

pub struct RuntimeApp {
    pipelines: RwLock<HashMap<String, PipelineRuntime>>,
    store: Arc<dyn Store>,
    correlation: Arc<CorrelationEngine>,
    runtime_name: String,
    instance_id: String,
    channel_names: Vec<String>,
    store_backend: String,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RecoveryReport {
    pub attempted: usize,
    pub recovered: usize,
    pub failed: usize,
    /// Transactions that failed recovery and were moved to the dead-letter
    /// store + marked Poison so they exit the recovery set on the next
    /// restart. Without this, a perpetually-failing tx replays on every
    /// startup forever.
    pub dead_lettered: usize,
}

#[derive(Clone)]
struct PipelineRuntime {
    message_types: Vec<String>,
    participant_names: Vec<String>,
    manager: Arc<TransactionManager>,
    channel_out: Option<String>,
    outbound: Option<Arc<dyn OutboundChannel>>,
    timeout_ms: Option<u64>,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ReloadReport {
    pub pipelines_reloaded: usize,
    pub participants_reloaded: usize,
}

impl RuntimeApp {
    pub async fn from_config(config: &RuntimeConfig) -> Result<Self, RuntimeBuildError> {
        let store: Arc<dyn Store> = match config.store.backend.as_str() {
            #[cfg(feature = "store-sqlite")]
            "sqlite" => Arc::new(SqliteStore::with_pool_size(
                config.store.url.clone(),
                config.store.pool_size,
            )?),
            #[cfg(feature = "store-postgres")]
            "postgres" => Arc::new(
                PostgresStore::connect_with_pool_size(
                    config.store.url.clone(),
                    config.store.pool_size,
                )
                .await?,
            ),
            #[cfg(feature = "store-rocksdb")]
            "rocksdb" => Arc::new(RocksDbStore::open(config.store.url.clone())?),
            other => {
                return Err(RuntimeBuildError::UnsupportedStoreBackend(
                    other.to_string(),
                ))
            }
        };

        let correlation = Arc::new(CorrelationEngine::new(Arc::clone(&store)).await?);
        let scan_interval_ms = config
            .runtime
            .correlation_scan_interval_ms
            .unwrap_or(10_000);
        if scan_interval_ms > 0 {
            Arc::clone(&correlation).spawn_timeout_worker(Duration::from_millis(scan_interval_ms));
        }

        let mut pipelines = HashMap::new();

        for pipeline_cfg in &config.pipelines {
            let participants = build_participants(&pipeline_cfg.participants, Arc::clone(&store))?;
            let channel_out = pipeline_cfg.channel_out.clone();
            let outbound = if let Some(channel_name) = channel_out.as_ref() {
                let channel_cfg = config.channels.get(channel_name).ok_or_else(|| {
                    RuntimeBuildError::Channel(format!(
                        "pipeline `{}` references missing channel_out `{}`",
                        pipeline_cfg.name, channel_name
                    ))
                })?;
                Some(build_outbound_channel(channel_name, channel_cfg)?)
            } else {
                None
            };
            let runtime = PipelineRuntime {
                message_types: pipeline_cfg.message_types.clone(),
                participant_names: pipeline_cfg
                    .participants
                    .iter()
                    .map(|participant| participant.name.clone())
                    .collect(),
                manager: Arc::new(TransactionManager::new(participants)),
                channel_out,
                outbound,
                timeout_ms: pipeline_cfg.timeout_ms,
            };
            pipelines.insert(pipeline_cfg.name.clone(), runtime);
        }

        Ok(Self {
            pipelines: RwLock::new(pipelines),
            store,
            correlation,
            runtime_name: config.runtime.name.clone(),
            instance_id: config.runtime.instance_id.clone(),
            channel_names: config.channels.keys().cloned().collect(),
            store_backend: config.store.backend.clone(),
        })
    }

    pub async fn pipeline_count(&self) -> usize {
        self.pipelines.read().await.len()
    }

    pub async fn pipeline_names(&self) -> Vec<String> {
        self.pipelines.read().await.keys().cloned().collect()
    }

    pub fn channel_names(&self) -> Vec<String> {
        self.channel_names.clone()
    }

    pub fn runtime_name(&self) -> &str {
        &self.runtime_name
    }

    pub fn instance_id(&self) -> &str {
        &self.instance_id
    }

    pub fn store_backend(&self) -> &str {
        &self.store_backend
    }

    pub fn store_handle(&self) -> Arc<dyn Store> {
        Arc::clone(&self.store)
    }

    /// Shut down every outbound channel currently registered on the app's
    /// pipelines. Errors are logged and swallowed — drain is best-effort and
    /// must not block on a single channel.
    pub async fn shutdown_outbound_channels(&self) {
        let outbounds: Vec<(String, Arc<dyn OutboundChannel>)> = {
            let pipelines = self.pipelines.read().await;
            pipelines
                .iter()
                .filter_map(|(name, pipeline)| {
                    pipeline
                        .outbound
                        .as_ref()
                        .map(|out| (name.clone(), Arc::clone(out)))
                })
                .collect()
        };
        for (pipeline_name, outbound) in outbounds {
            if let Err(error) = outbound.shutdown().await {
                tracing::warn!(
                    pipeline = %pipeline_name,
                    error = %error,
                    "outbound channel shutdown error",
                );
            }
        }
    }

    pub async fn accepts_message_type(&self, pipeline: &str, message_type: &str) -> bool {
        let pipelines = self.pipelines.read().await;
        let Some(runtime) = pipelines.get(pipeline) else {
            return false;
        };

        if runtime.message_types.is_empty() {
            return true;
        }

        runtime.message_types.iter().any(|mt| mt == message_type)
    }

    pub async fn process(
        &self,
        pipeline: &str,
        tx_id: impl Into<String>,
        source_channel: impl Into<String>,
        message_type: impl Into<String>,
        raw_message: impl Into<String>,
    ) -> Result<TransactionReport, RuntimeBuildError> {
        let request = TransactionRequest::new(
            tx_id.into(),
            pipeline.to_owned(),
            source_channel.into(),
            message_type.into(),
            raw_message.into(),
            HashMap::new(),
            SystemTime::now(),
        );
        self.process_request(&request, false).await
    }

    async fn process_request(
        &self,
        request: &TransactionRequest,
        recovering: bool,
    ) -> Result<TransactionReport, RuntimeBuildError> {
        let started = SystemTime::now();
        request.validate()?;
        let tx = &request.record;
        let pipeline = tx.pipeline.as_str();
        let runtime = self
            .pipelines
            .read()
            .await
            .get(pipeline)
            .cloned()
            .ok_or_else(|| RuntimeBuildError::UnknownPipeline(tx.pipeline.clone()))?;

        if !runtime.message_types.is_empty() && !runtime.message_types.contains(&tx.message_type) {
            return Err(RuntimeBuildError::MessageTypeNotAccepted {
                pipeline: tx.pipeline.clone(),
                message_type: tx.message_type.clone(),
            });
        }

        // Recovery already owns a stored record. Re-inserting it can lose the
        // original receipt time, lookup keys and audit history.
        if !recovering {
            self.store.begin_transaction(tx).await?;
        }

        let _active_guard = ActiveTransactionGuard::new(pipeline.to_string());
        let mut ctx = Context::new(ContextMeta {
            transaction_id: tx.tx_id.clone(),
            received_at: tx.received_at,
            pipeline: tx.pipeline.clone(),
            source_channel: tx.source_channel.clone(),
            message_type: tx.message_type.clone(),
            raw_message: tx.raw_message.clone(),
        });

        let mut report = match runtime.timeout_ms.filter(|timeout_ms| *timeout_ms > 0) {
            Some(timeout_ms) => {
                let timed = tokio::time::timeout(
                    Duration::from_millis(timeout_ms),
                    runtime.manager.process(&mut ctx),
                )
                .await;
                match timed {
                    Ok(result) => result.map_err(RuntimeBuildError::Processing)?,
                    Err(_) => {
                        let context_entries = context_entries_for_tx(&tx.tx_id, &ctx);
                        self.store
                            .batch_append_context_entries(&tx.tx_id, &context_entries)
                            .await
                            .map_err(RuntimeBuildError::Store)?;
                        self.store
                            .poison_transaction(
                                &tx.tx_id,
                                &format!("pipeline timeout after {timeout_ms}ms"),
                            )
                            .await?;
                        let duration_seconds = started
                            .elapsed()
                            .unwrap_or_else(|_| Duration::from_secs(0))
                            .as_secs_f64();
                        mx20022_metrics::record_transaction_duration(
                            pipeline,
                            &tx.message_type,
                            duration_seconds,
                        );
                        mx20022_metrics::record_transaction_total(
                            pipeline,
                            &tx.message_type,
                            "poison",
                        );
                        return Err(RuntimeBuildError::PipelineTimeout {
                            pipeline: pipeline.to_string(),
                            timeout_ms,
                        });
                    }
                }
            }
            None => runtime
                .manager
                .process(&mut ctx)
                .await
                .map_err(RuntimeBuildError::Processing)?,
        };

        let mut outbound_failed = false;
        if report.outcome == Outcome::Committed {
            if let Some(outbound) = runtime.outbound.as_ref() {
                if let Some(payload) = ctx.get_or_none::<String>("response.xml") {
                    let content_type = ctx
                        .get_or_none::<String>("response.content_type")
                        .cloned()
                        .unwrap_or_else(|| "application/xml".to_string());
                    if outbound
                        .send(OutboundMessage {
                            raw: payload.clone(),
                            content_type,
                        })
                        .await
                        .is_err()
                    {
                        // Transport errors may contain credentials or payment data.
                        outbound_failed = true;
                        report.outcome = Outcome::Poison;
                    }
                } else {
                    tracing::warn!(
                        tx_id = %tx.tx_id,
                        pipeline = %pipeline,
                        channel_out = ?runtime.channel_out,
                        "committed transaction has channel_out configured but no response.xml in context"
                    );
                }
            }
        }

        let context_entries = context_entries_for_tx(&tx.tx_id, &ctx);
        self.store
            .batch_append_context_entries(&tx.tx_id, &context_entries)
            .await
            .map_err(RuntimeBuildError::Store)?;

        if report.outcome == Outcome::Poison {
            let reason = if outbound_failed {
                "outbound delivery failed"
            } else {
                "pipeline outcome poison"
            };
            self.store.poison_transaction(&tx.tx_id, reason).await?;
        } else {
            self.store
                .complete_transaction(&tx.tx_id, TransactionUseCase::map_outcome(report.outcome))
                .await?;
        }

        if report.outcome == Outcome::Committed {
            if let Some(key) = ctx.get_or_none::<CorrelationLookupKey>("correlation.lookup_key") {
                self.correlation
                    .match_response(key.clone(), tx.tx_id.clone())
                    .await
                    .map_err(RuntimeBuildError::Correlation)?;
            }
            if let Some(expectation) =
                ctx.get_or_none::<mx20022_store::Expectation>("correlation.expectation")
            {
                self.correlation
                    .register(expectation.clone())
                    .await
                    .map_err(RuntimeBuildError::Correlation)?;
            }
        }

        let duration_seconds = started
            .elapsed()
            .unwrap_or_else(|_| Duration::from_secs(0))
            .as_secs_f64();
        mx20022_metrics::record_transaction_duration(pipeline, &tx.message_type, duration_seconds);
        mx20022_metrics::record_transaction_total(
            pipeline,
            &tx.message_type,
            match report.outcome {
                Outcome::Committed => "committed",
                Outcome::Aborted => "aborted",
                Outcome::Poison => "poison",
            },
        );
        if outbound_failed {
            return Err(RuntimeBuildError::Outbound(format!("pipeline {pipeline}")));
        }
        Ok(report)
    }

    pub async fn recover_incomplete_transactions(
        &self,
        limit: usize,
    ) -> Result<RecoveryReport, RuntimeBuildError> {
        let mut report = RecoveryReport::default();

        for state in RECOVERY_STATES {
            let remaining = limit.saturating_sub(report.attempted);
            if remaining == 0 {
                break;
            }

            let result = self
                .store
                .query(StoreQuery {
                    pipeline: None,
                    message_type: None,
                    state: Some(state.to_string()),
                    since: None,
                    until: None,
                    limit: Some(remaining),
                })
                .await
                .map_err(RuntimeBuildError::Store)?;

            for record in result.records {
                report.attempted += 1;
                let request = TransactionRequest { record };
                match self.process_request(&request, true).await {
                    Ok(result) if result.outcome == Outcome::Poison => {
                        report.failed += 1;
                        report.dead_lettered += 1;
                    }
                    Ok(_) => report.recovered += 1,
                    Err(RuntimeBuildError::Store(error)) => return Err(error.into()),
                    Err(error) => {
                        report.failed += 1;
                        let tx_id = &request.record.tx_id;
                        tracing::error!(%tx_id, %error, "startup recovery failed");
                        // These errors are returned only after atomic poisoning succeeds.
                        if matches!(
                            error,
                            RuntimeBuildError::Outbound(_)
                                | RuntimeBuildError::PipelineTimeout { .. }
                        ) || self.maybe_quarantine_failed_recovery(tx_id, &error).await?
                        {
                            report.dead_lettered += 1;
                        }
                    }
                }
            }
        }

        Ok(report)
    }

    async fn maybe_quarantine_failed_recovery(
        &self,
        tx_id: &str,
        error: &RuntimeBuildError,
    ) -> Result<bool, RuntimeBuildError> {
        let Some(current) = self.store.find_by_id(tx_id).await? else {
            return Ok(false);
        };
        if !recovery_should_quarantine(&current.state, error) {
            return Ok(false);
        }
        self.store
            .poison_transaction(tx_id, &format!("recovery failed: {error}"))
            .await?;
        Ok(true)
    }

    pub async fn reload_participant_configs(
        &self,
        config: &RuntimeConfig,
    ) -> Result<ReloadReport, RuntimeBuildError> {
        let current = self.pipelines.read().await;

        if current.len() != config.pipelines.len() {
            return Err(RuntimeBuildError::TopologyReloadNotAllowed(
                "pipeline count changed; restart is required".to_string(),
            ));
        }

        for pipeline_cfg in &config.pipelines {
            let Some(existing) = current.get(&pipeline_cfg.name) else {
                return Err(RuntimeBuildError::TopologyReloadNotAllowed(format!(
                    "pipeline `{}` does not exist in running topology",
                    pipeline_cfg.name
                )));
            };
            if existing.message_types != pipeline_cfg.message_types {
                return Err(RuntimeBuildError::TopologyReloadNotAllowed(format!(
                    "pipeline `{}` message_types changed; restart is required",
                    pipeline_cfg.name
                )));
            }
            if existing.channel_out != pipeline_cfg.channel_out {
                return Err(RuntimeBuildError::TopologyReloadNotAllowed(format!(
                    "pipeline `{}` channel_out changed; restart is required",
                    pipeline_cfg.name
                )));
            }
            if existing.timeout_ms != pipeline_cfg.timeout_ms {
                return Err(RuntimeBuildError::TopologyReloadNotAllowed(format!(
                    "pipeline `{}` timeout_ms changed; restart is required",
                    pipeline_cfg.name
                )));
            }

            let incoming_names = pipeline_cfg
                .participants
                .iter()
                .map(|participant| participant.name.clone())
                .collect::<Vec<_>>();
            if existing.participant_names != incoming_names {
                return Err(RuntimeBuildError::TopologyReloadNotAllowed(format!(
                    "pipeline `{}` participant order/topology changed; restart is required",
                    pipeline_cfg.name
                )));
            }
        }
        drop(current);

        let mut rebuilt = HashMap::new();
        for pipeline_cfg in &config.pipelines {
            let participants =
                build_participants(&pipeline_cfg.participants, Arc::clone(&self.store))?;
            let channel_out = pipeline_cfg.channel_out.clone();
            let outbound = if let Some(channel_name) = channel_out.as_ref() {
                let channel_cfg = config.channels.get(channel_name).ok_or_else(|| {
                    RuntimeBuildError::Channel(format!(
                        "pipeline `{}` references missing channel_out `{}`",
                        pipeline_cfg.name, channel_name
                    ))
                })?;
                Some(build_outbound_channel(channel_name, channel_cfg)?)
            } else {
                None
            };
            rebuilt.insert(
                pipeline_cfg.name.clone(),
                PipelineRuntime {
                    message_types: pipeline_cfg.message_types.clone(),
                    participant_names: pipeline_cfg
                        .participants
                        .iter()
                        .map(|participant| participant.name.clone())
                        .collect(),
                    manager: Arc::new(TransactionManager::new(participants)),
                    channel_out,
                    outbound,
                    timeout_ms: pipeline_cfg.timeout_ms,
                },
            );
        }

        let mut pipelines = self.pipelines.write().await;
        for (name, runtime) in rebuilt {
            pipelines.insert(name, runtime);
        }

        Ok(ReloadReport {
            pipelines_reloaded: config.pipelines.len(),
            participants_reloaded: config.pipelines.iter().map(|p| p.participants.len()).sum(),
        })
    }
}

fn context_entries_for_tx(tx_id: &str, ctx: &Context) -> Vec<mx20022_store::ContextEntry> {
    ctx.audit_log()
        .iter()
        .map(|entry| mx20022_store::ContextEntry {
            tx_id: tx_id.to_string(),
            key: entry.key.clone(),
            writer: entry.writer.clone(),
            written_at: entry.written_at,
        })
        .collect()
}

fn build_outbound_channel(
    channel_name: &str,
    channel_cfg: &ChannelSection,
) -> Result<Arc<dyn OutboundChannel>, RuntimeBuildError> {
    match (channel_cfg.channel_type.as_str(), channel_cfg.mode.as_str()) {
        #[cfg(feature = "channel-http")]
        ("http", "client") => Ok(Arc::new(HttpOutboundChannel::new(HttpOutboundConfig {
            name: channel_name.to_string(),
            endpoint: extract_required(channel_cfg, "endpoint")
                .or_else(|_| extract_required(channel_cfg, "url"))?,
            content_type: extract_optional(channel_cfg, "content_type")
                .unwrap_or_else(|| "application/xml".to_string()),
        }))),
        #[cfg(feature = "channel-grpc")]
        ("grpc", "client") => Ok(Arc::new(GrpcOutboundChannel::new(GrpcOutboundConfig {
            name: channel_name.to_string(),
            endpoint: extract_required(channel_cfg, "endpoint")
                .or_else(|_| extract_required(channel_cfg, "url"))?,
            tls_ca_cert_path: extract_optional(channel_cfg, "tls_ca_cert"),
        }))),
        #[cfg(feature = "channel-tcp")]
        ("tcp", "client") => Ok(Arc::new(TcpOutboundChannel::new(TcpOutboundConfig {
            name: channel_name.to_string(),
            endpoint: extract_required(channel_cfg, "endpoint")
                .or_else(|_| extract_required(channel_cfg, "url"))?,
            framing: extract_tcp_framing(channel_cfg),
            content_type: extract_optional(channel_cfg, "content_type")
                .unwrap_or_else(|| "application/xml".to_string()),
        }))),
        #[cfg(feature = "channel-file")]
        ("file", "write") => Ok(Arc::new(FileOutboundChannel::new(
            channel_name.to_string(),
            extract_required(channel_cfg, "directory")?,
            extract_optional(channel_cfg, "extension").unwrap_or_else(|| "xml".to_string()),
        ))),
        #[cfg(feature = "channel-nats")]
        ("nats", "publisher") => Ok(Arc::new(NatsOutboundChannel::new(NatsOutboundConfig {
            name: channel_name.to_string(),
            endpoint: extract_required(channel_cfg, "endpoint")
                .or_else(|_| extract_required(channel_cfg, "url"))?,
            subject: extract_required(channel_cfg, "subject")?,
        }))),
        #[cfg(feature = "channel-kafka")]
        ("kafka", "producer") => Ok(Arc::new(KafkaOutboundChannel::new(KafkaOutboundConfig {
            name: channel_name.to_string(),
            brokers: extract_string_list_or_single(channel_cfg, "brokers")
                .or_else(|| extract_optional(channel_cfg, "bootstrap_servers"))
                .ok_or_else(|| {
                    RuntimeBuildError::Channel(format!(
                        "channel `{channel_name}` requires `brokers` or `bootstrap_servers`"
                    ))
                })?,
            topic: extract_required(channel_cfg, "topic")?,
            security_protocol: extract_optional(channel_cfg, "security_protocol"),
            ssl_ca_location: extract_optional(channel_cfg, "ssl_ca_location")
                .or_else(|| extract_optional(channel_cfg, "tls_ca_cert")),
        }))),
        #[cfg(feature = "channel-amqp")]
        ("amqp", "publisher") => Ok(Arc::new(AmqpOutboundChannel::new(AmqpOutboundConfig {
            name: channel_name.to_string(),
            url: extract_required(channel_cfg, "url")?,
            exchange: extract_optional(channel_cfg, "exchange").unwrap_or_default(),
            routing_key: extract_required(channel_cfg, "routing_key")
                .or_else(|_| extract_required(channel_cfg, "queue"))?,
        }))),
        _ => Err(RuntimeBuildError::Channel(format!(
            "unsupported outbound channel `{channel_name}` type=`{}` mode=`{}`",
            channel_cfg.channel_type, channel_cfg.mode
        ))),
    }
}

fn extract_required(channel_cfg: &ChannelSection, key: &str) -> Result<String, RuntimeBuildError> {
    channel_cfg
        .extra
        .get(key)
        .and_then(|v| v.as_str())
        .map(ToString::to_string)
        .ok_or_else(|| RuntimeBuildError::Channel(format!("channel requires `{key}`")))
}

fn extract_optional(channel_cfg: &ChannelSection, key: &str) -> Option<String> {
    channel_cfg
        .extra
        .get(key)
        .and_then(|v| v.as_str())
        .map(ToString::to_string)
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
fn extract_u64(channel_cfg: &ChannelSection, key: &str) -> Option<u64> {
    channel_cfg
        .extra
        .get(key)
        .and_then(|v| v.as_integer())
        .and_then(|v| u64::try_from(v).ok())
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

fn build_participants(
    configs: &[ParticipantConfig],
    store: Arc<dyn Store>,
) -> Result<Vec<Arc<dyn Participant>>, RuntimeBuildError> {
    let registry = ParticipantRegistry::with_defaults();
    configs
        .iter()
        .map(|cfg| registry.build(cfg, Arc::clone(&store)))
        .collect()
}

type ParticipantBuilderFn =
    fn(&ParticipantConfig, Arc<dyn Store>) -> Result<Arc<dyn Participant>, RuntimeBuildError>;

#[derive(Default)]
struct ParticipantRegistry {
    builders: HashMap<&'static str, ParticipantBuilderFn>,
}

impl ParticipantRegistry {
    fn with_defaults() -> Self {
        let mut registry = Self::default();
        registry.register("message-logger", build_message_logger);
        registry.register("schema-validator", build_schema_validator);
        registry.register("fednow-rule-validator", build_fednow_rule_validator);
        registry.register("sepa-rule-validator", build_sepa_rule_validator);
        registry.register("cbpr-rule-validator", build_cbpr_rule_validator);
        registry.register("business-rule-validator", build_business_rule_validator);
        registry.register("status-response-builder", build_status_response_builder);
        registry.register("acknowledgement-builder", build_acknowledgement_builder);
        registry.register("error-response-builder", build_error_response_builder);
        registry.register("duplicate-checker", build_duplicate_checker);
        registry.register("routing-engine", build_routing_engine);
        registry.register("rate-limiter", build_rate_limiter);
        registry.register("circuit-breaker", build_circuit_breaker);
        #[cfg(test)]
        registry.register("slow", build_slow_participant);
        #[cfg(test)]
        registry.register("correlation-key-setter", build_correlation_key_setter);
        #[cfg(test)]
        registry.register(
            "correlation-expectation-setter",
            build_correlation_expectation_setter,
        );
        registry
    }

    fn register(&mut self, name: &'static str, builder: ParticipantBuilderFn) {
        self.builders.insert(name, builder);
    }

    fn build(
        &self,
        cfg: &ParticipantConfig,
        store: Arc<dyn Store>,
    ) -> Result<Arc<dyn Participant>, RuntimeBuildError> {
        let Some(builder) = self.builders.get(cfg.name.as_str()) else {
            return Err(RuntimeBuildError::UnknownParticipant(cfg.name.clone()));
        };
        builder(cfg, store)
    }
}

fn build_message_logger(
    cfg: &ParticipantConfig,
    _store: Arc<dyn Store>,
) -> Result<Arc<dyn Participant>, RuntimeBuildError> {
    let mut participant = MessageLogger::new();
    if let Some(tag) = cfg.config.get("tag").and_then(|v| v.as_str()) {
        participant = participant.with_tag(tag.to_string());
    }
    Ok(Arc::new(participant))
}

fn build_schema_validator(
    _cfg: &ParticipantConfig,
    _store: Arc<dyn Store>,
) -> Result<Arc<dyn Participant>, RuntimeBuildError> {
    Ok(Arc::new(SchemaValidator::new()))
}

fn build_fednow_rule_validator(
    _cfg: &ParticipantConfig,
    _store: Arc<dyn Store>,
) -> Result<Arc<dyn Participant>, RuntimeBuildError> {
    Ok(Arc::new(FednowRuleValidator::new()))
}

fn build_sepa_rule_validator(
    _cfg: &ParticipantConfig,
    _store: Arc<dyn Store>,
) -> Result<Arc<dyn Participant>, RuntimeBuildError> {
    Ok(Arc::new(SepaRuleValidator::new()))
}

fn build_cbpr_rule_validator(
    _cfg: &ParticipantConfig,
    _store: Arc<dyn Store>,
) -> Result<Arc<dyn Participant>, RuntimeBuildError> {
    Ok(Arc::new(CbprRuleValidator::new()))
}

fn build_business_rule_validator(
    cfg: &ParticipantConfig,
    _store: Arc<dyn Store>,
) -> Result<Arc<dyn Participant>, RuntimeBuildError> {
    let mut validator = BusinessRuleValidator::new();
    if let Some(scheme) = cfg.config.get("scheme").and_then(|v| v.as_str()) {
        validator = validator.with_scheme(match scheme {
            "fednow" => mx20022_participants::business_rule_validator::ValidationScheme::FedNow,
            "sepa" => mx20022_participants::business_rule_validator::ValidationScheme::Sepa,
            "cbpr" => mx20022_participants::business_rule_validator::ValidationScheme::Cbpr,
            other => {
                return Err(RuntimeBuildError::UnknownParticipant(format!(
                    "business-rule-validator scheme `{other}`"
                )));
            }
        });
    }
    Ok(Arc::new(validator))
}

fn build_status_response_builder(
    cfg: &ParticipantConfig,
    _store: Arc<dyn Store>,
) -> Result<Arc<dyn Participant>, RuntimeBuildError> {
    let auto = cfg
        .config
        .get("auto_pacs002")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    Ok(Arc::new(StatusResponseBuilder::new(auto)))
}

fn build_acknowledgement_builder(
    cfg: &ParticipantConfig,
    _store: Arc<dyn Store>,
) -> Result<Arc<dyn Participant>, RuntimeBuildError> {
    let overwrite = cfg
        .config
        .get("overwrite_existing")
        .and_then(|value| value.as_bool())
        .unwrap_or(false);
    Ok(Arc::new(AcknowledgementBuilder::new(overwrite)))
}

fn build_error_response_builder(
    cfg: &ParticipantConfig,
    _store: Arc<dyn Store>,
) -> Result<Arc<dyn Participant>, RuntimeBuildError> {
    let overwrite = cfg
        .config
        .get("overwrite_existing")
        .and_then(|value| value.as_bool())
        .unwrap_or(false);
    Ok(Arc::new(ErrorResponseBuilder::new(overwrite)))
}

fn build_duplicate_checker(
    cfg: &ParticipantConfig,
    store: Arc<dyn Store>,
) -> Result<Arc<dyn Participant>, RuntimeBuildError> {
    let keys = cfg
        .config
        .get("keys")
        .and_then(|value| value.as_array())
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.as_str())
                .map(|item| match item {
                    "message_id" | "msg_id" => Ok(DuplicateKey::MessageId),
                    "end_to_end_id" | "e2e_id" => Ok(DuplicateKey::EndToEndId),
                    "uetr" => Ok(DuplicateKey::Uetr),
                    other => Err(RuntimeBuildError::UnknownParticipant(format!(
                        "duplicate-checker key `{other}`"
                    ))),
                })
                .collect::<Result<Vec<_>, _>>()
        })
        .transpose()?
        .unwrap_or_else(|| {
            vec![
                DuplicateKey::MessageId,
                DuplicateKey::EndToEndId,
                DuplicateKey::Uetr,
            ]
        });
    Ok(Arc::new(DuplicateChecker::new(store).with_keys(keys)))
}

fn build_routing_engine(
    cfg: &ParticipantConfig,
    _store: Arc<dyn Store>,
) -> Result<Arc<dyn Participant>, RuntimeBuildError> {
    let default_route = cfg
        .config
        .get("default_route")
        .and_then(|value| value.as_str())
        .map(ToString::to_string);
    let mut engine = RoutingEngine::new(default_route);

    if let Some(rules) = cfg.config.get("rules").and_then(|value| value.as_array()) {
        for rule in rules {
            let table = rule.as_table().ok_or_else(|| {
                RuntimeBuildError::UnknownParticipant(
                    "routing-engine rule must be an inline table".to_string(),
                )
            })?;
            let destination = table
                .get("destination")
                .and_then(|value| value.as_str())
                .ok_or_else(|| {
                    RuntimeBuildError::UnknownParticipant(
                        "routing-engine rule requires destination".to_string(),
                    )
                })?
                .to_string();
            engine = engine.with_rule(RouteRule {
                destination,
                message_type: table
                    .get("message_type")
                    .and_then(|value| value.as_str())
                    .map(ToString::to_string),
                currency: table
                    .get("currency")
                    .and_then(|value| value.as_str())
                    .map(ToString::to_string),
                bic_prefix: table
                    .get("bic_prefix")
                    .and_then(|value| value.as_str())
                    .map(ToString::to_string),
            });
        }
    }

    Ok(Arc::new(engine))
}

fn build_rate_limiter(
    cfg: &ParticipantConfig,
    _store: Arc<dyn Store>,
) -> Result<Arc<dyn Participant>, RuntimeBuildError> {
    let rate = read_f64(cfg, "rate_per_second").unwrap_or(100.0);
    let burst = read_f64(cfg, "burst").unwrap_or(rate.max(1.0));
    let scope = match cfg
        .config
        .get("scope")
        .and_then(|value| value.as_str())
        .unwrap_or("global")
    {
        "global" => LimitScope::Global,
        "message_type" => LimitScope::MessageType,
        "source_channel" => LimitScope::SourceChannel,
        other => {
            return Err(RuntimeBuildError::UnknownParticipant(format!(
                "rate-limiter scope `{other}`"
            )))
        }
    };
    Ok(Arc::new(RateLimiter::new(
        rate.max(0.1),
        burst.max(1.0),
        scope,
    )))
}

fn build_circuit_breaker(
    cfg: &ParticipantConfig,
    _store: Arc<dyn Store>,
) -> Result<Arc<dyn Participant>, RuntimeBuildError> {
    let threshold = cfg
        .config
        .get("failure_threshold")
        .and_then(|value| value.as_integer())
        .and_then(|value| u32::try_from(value).ok())
        .unwrap_or(5);
    let open_ms = cfg
        .config
        .get("open_ms")
        .and_then(|value| value.as_integer())
        .and_then(|value| u64::try_from(value).ok())
        .unwrap_or(30_000);
    Ok(Arc::new(CircuitBreaker::new(
        threshold,
        Duration::from_millis(open_ms),
    )))
}

fn read_f64(cfg: &ParticipantConfig, key: &str) -> Option<f64> {
    cfg.config
        .get(key)
        .and_then(|value| value.as_float())
        .or_else(|| {
            cfg.config
                .get(key)
                .and_then(|value| value.as_integer().map(|v| v as f64))
        })
}

const RECOVERY_STATES: &[&str] = &[
    "RECEIVED",
    "PREPARING",
    "PREPARED",
    "COMMITTING",
    "ABORTING",
];

fn recovery_error_is_permanent(error: &RuntimeBuildError) -> bool {
    matches!(
        error,
        RuntimeBuildError::UnknownPipeline(_)
            | RuntimeBuildError::UnknownParticipant(_)
            | RuntimeBuildError::MessageTypeNotAccepted { .. }
    )
}

fn recovery_should_quarantine(current_state: &str, error: &RuntimeBuildError) -> bool {
    RECOVERY_STATES.contains(&current_state) && recovery_error_is_permanent(error)
}

#[derive(Debug, thiserror::Error)]
pub enum RuntimeBuildError {
    #[error("unknown participant `{0}`")]
    UnknownParticipant(String),
    #[error("unsupported store backend `{0}`")]
    UnsupportedStoreBackend(String),
    #[error("unknown pipeline `{0}`")]
    UnknownPipeline(String),
    #[error("topology reload is not allowed: {0}")]
    TopologyReloadNotAllowed(String),
    #[error("message type `{message_type}` not accepted by pipeline `{pipeline}`")]
    MessageTypeNotAccepted {
        pipeline: String,
        message_type: String,
    },
    #[error("channel configuration error: {0}")]
    Channel(String),
    #[error("pipeline `{pipeline}` timed out after {timeout_ms}ms")]
    PipelineTimeout { pipeline: String, timeout_ms: u64 },
    #[error("outbound delivery failed: {0}")]
    Outbound(String),
    #[error(transparent)]
    Domain(#[from] DomainError),
    #[error(transparent)]
    Store(#[from] mx20022_store::StoreError),
    #[error(transparent)]
    Processing(mx20022_runtime_core::transaction_manager::TransactionError),
    #[error(transparent)]
    Correlation(#[from] mx20022_correlation::CorrelationError),
}

#[cfg(test)]
struct SlowParticipant {
    sleep_ms: u64,
}

#[cfg(test)]
#[async_trait::async_trait]
impl Participant for SlowParticipant {
    fn name(&self) -> &str {
        "slow"
    }
    async fn prepare(
        &self,
        _ctx: &mut Context,
    ) -> Result<
        mx20022_runtime_core::participant::Action,
        mx20022_runtime_core::participant::ParticipantError,
    > {
        tokio::time::sleep(Duration::from_millis(self.sleep_ms)).await;
        Ok(mx20022_runtime_core::participant::Action::Prepared)
    }
}

#[cfg(test)]
fn build_slow_participant(
    cfg: &ParticipantConfig,
    _store: Arc<dyn Store>,
) -> Result<Arc<dyn Participant>, RuntimeBuildError> {
    let sleep_ms = cfg
        .config
        .get("sleep_ms")
        .and_then(|v| v.as_integer())
        .map(|v| v as u64)
        .unwrap_or(100);
    Ok(Arc::new(SlowParticipant { sleep_ms }))
}

#[cfg(test)]
struct CorrelationKeySetter {
    correlation_key: String,
    expected_message_type: String,
}

#[cfg(test)]
#[async_trait::async_trait]
impl Participant for CorrelationKeySetter {
    fn name(&self) -> &str {
        "correlation-key-setter"
    }
    async fn prepare(
        &self,
        ctx: &mut Context,
    ) -> Result<
        mx20022_runtime_core::participant::Action,
        mx20022_runtime_core::participant::ParticipantError,
    > {
        ctx.put(
            "correlation.lookup_key",
            CorrelationLookupKey {
                correlation_key: self.correlation_key.clone(),
                expected_message_type: self.expected_message_type.clone(),
            },
        );
        Ok(mx20022_runtime_core::participant::Action::Prepared)
    }
}

#[cfg(test)]
fn build_correlation_key_setter(
    cfg: &ParticipantConfig,
    _store: Arc<dyn Store>,
) -> Result<Arc<dyn Participant>, RuntimeBuildError> {
    let correlation_key = cfg
        .config
        .get("correlation_key")
        .and_then(|v| v.as_str())
        .unwrap_or("MSG-DEFAULT")
        .to_string();
    let expected_message_type = cfg
        .config
        .get("expected_message_type")
        .and_then(|v| v.as_str())
        .unwrap_or("pacs.002")
        .to_string();
    Ok(Arc::new(CorrelationKeySetter {
        correlation_key,
        expected_message_type,
    }))
}

#[cfg(test)]
struct CorrelationExpectationSetter {
    expectation_id: String,
    correlation_key: String,
    expected_message_type: String,
    timeout_ms: u64,
}

#[cfg(test)]
#[async_trait::async_trait]
impl Participant for CorrelationExpectationSetter {
    fn name(&self) -> &str {
        "correlation-expectation-setter"
    }
    async fn prepare(
        &self,
        ctx: &mut Context,
    ) -> Result<
        mx20022_runtime_core::participant::Action,
        mx20022_runtime_core::participant::ParticipantError,
    > {
        ctx.put(
            "correlation.expectation",
            mx20022_store::Expectation {
                id: self.expectation_id.clone(),
                correlation_key: self.correlation_key.clone(),
                expected_message_type: self.expected_message_type.clone(),
                timeout_at: SystemTime::now() + Duration::from_millis(self.timeout_ms),
            },
        );
        Ok(mx20022_runtime_core::participant::Action::Prepared)
    }
}

#[cfg(test)]
fn build_correlation_expectation_setter(
    cfg: &ParticipantConfig,
    _store: Arc<dyn Store>,
) -> Result<Arc<dyn Participant>, RuntimeBuildError> {
    let expectation_id = cfg
        .config
        .get("expectation_id")
        .and_then(|v| v.as_str())
        .unwrap_or("EXP-DEFAULT")
        .to_string();
    let correlation_key = cfg
        .config
        .get("correlation_key")
        .and_then(|v| v.as_str())
        .unwrap_or("MSG-DEFAULT")
        .to_string();
    let expected_message_type = cfg
        .config
        .get("expected_message_type")
        .and_then(|v| v.as_str())
        .unwrap_or("pacs.002")
        .to_string();
    let timeout_ms = cfg
        .config
        .get("timeout_ms")
        .and_then(|v| v.as_integer())
        .map(|v| v as u64)
        .unwrap_or(60_000);
    Ok(Arc::new(CorrelationExpectationSetter {
        expectation_id,
        correlation_key,
        expected_message_type,
        timeout_ms,
    }))
}

#[cfg(test)]
mod tests;
