// Copyright (C) 2026 mx20022-runtime contributors
// SPDX-License-Identifier: AGPL-3.0-only

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use futures_util::StreamExt;
use lapin::options::{
    BasicAckOptions, BasicConsumeOptions, BasicPublishOptions, QueueDeclareOptions,
};
use lapin::types::FieldTable;
use lapin::{BasicProperties, Channel, Connection, ConnectionProperties};
use mx20022_channels::{
    ChannelError, ChannelHealth, DeliveryReceipt, InboundChannel, InboundMessage, OutboundChannel,
    OutboundMessage,
};
use tokio::sync::{mpsc, watch, Mutex};

#[derive(Debug, Clone)]
pub struct AmqpInboundConfig {
    pub name: String,
    pub url: String,
    pub queue: String,
    pub consumer_tag: String,
    pub content_type: String,
}

#[derive(Clone)]
pub struct AmqpInboundChannel {
    config: AmqpInboundConfig,
    paused: Arc<AtomicBool>,
    shutdown: watch::Sender<bool>,
    connected: Arc<AtomicBool>,
}

impl AmqpInboundChannel {
    pub fn new(config: AmqpInboundConfig) -> Self {
        Self {
            config,
            paused: Arc::new(AtomicBool::new(false)),
            shutdown: watch::Sender::new(false),
            connected: Arc::new(AtomicBool::new(false)),
        }
    }
}

#[async_trait]
impl InboundChannel for AmqpInboundChannel {
    fn name(&self) -> &str {
        &self.config.name
    }

    async fn run(&self, sender: mpsc::Sender<InboundMessage>) -> Result<(), ChannelError> {
        let connection = Connection::connect(&self.config.url, ConnectionProperties::default())
            .await
            .map_err(|e| ChannelError::new(format!("amqp connect failed: {e}")))?;
        let mut channel = connection
            .create_channel()
            .await
            .map_err(|e| ChannelError::new(format!("amqp create channel failed: {e}")))?;

        // Existing queues may have different durability policies. Inspect them
        // without redeclaring or deleting them. Only create a missing queue.
        let lookup = channel
            .queue_declare(
                &self.config.queue,
                QueueDeclareOptions {
                    passive: true,
                    ..Default::default()
                },
                FieldTable::default(),
            )
            .await;
        match lookup {
            Ok(_) => {}
            Err(lapin::Error::ProtocolError(error)) if error.get_id() == 404 => {
                // RabbitMQ closes the channel after a failed passive declaration.
                channel = connection
                    .create_channel()
                    .await
                    .map_err(|e| ChannelError::new(format!("amqp create channel failed: {e}")))?;
                channel
                    .queue_declare(
                        &self.config.queue,
                        QueueDeclareOptions {
                            durable: true,
                            ..Default::default()
                        },
                        FieldTable::default(),
                    )
                    .await
                    .map_err(|e| ChannelError::new(format!("amqp queue declare failed: {e}")))?;
            }
            Err(error) => {
                return Err(ChannelError::new(format!(
                    "amqp queue lookup failed: {error}"
                )))
            }
        }
        self.connected.store(true, Ordering::Relaxed);

        let mut consumer = channel
            .basic_consume(
                &self.config.queue,
                &self.config.consumer_tag,
                BasicConsumeOptions::default(),
                FieldTable::default(),
            )
            .await
            .map_err(|e| ChannelError::new(format!("amqp basic consume failed: {e}")))?;

        let mut shutdown = self.shutdown.subscribe();
        while !*shutdown.borrow_and_update() {
            if self.paused.load(Ordering::Relaxed) {
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }

            // Stop waiting for new deliveries, but finish any already received.
            let next = tokio::select! {
                biased;
                _ = shutdown.changed() => break,
                next = consumer.next() => next,
            };
            let Some(delivery) = next else {
                break;
            };
            let delivery =
                delivery.map_err(|e| ChannelError::new(format!("amqp delivery failed: {e}")))?;

            sender
                .send(InboundMessage {
                    raw: String::from_utf8(delivery.data.to_vec())
                        .map_err(|_| ChannelError::new("amqp payload is not valid UTF-8"))?,
                    content_type: self.config.content_type.clone(),
                })
                .await
                .map_err(|e| ChannelError::new(format!("amqp enqueue failed: {e}")))?;

            delivery
                .ack(BasicAckOptions::default())
                .await
                .map_err(|e| ChannelError::new(format!("amqp ack failed: {e}")))?;
        }

        self.connected.store(false, Ordering::Relaxed);
        Ok(())
    }

    async fn shutdown(&self) -> Result<(), ChannelError> {
        self.shutdown.send_replace(true);
        Ok(())
    }

    async fn health(&self) -> Result<ChannelHealth, ChannelError> {
        Ok(ChannelHealth {
            ok: self.connected.load(Ordering::Relaxed) && !*self.shutdown.borrow(),
            message: Some(if self.paused.load(Ordering::Relaxed) {
                "paused".to_string()
            } else if self.connected.load(Ordering::Relaxed) {
                "connected".to_string()
            } else {
                "disconnected".to_string()
            }),
        })
    }

    async fn pause(&self) -> Result<(), ChannelError> {
        self.paused.store(true, Ordering::Relaxed);
        Ok(())
    }

    async fn resume(&self) -> Result<(), ChannelError> {
        self.paused.store(false, Ordering::Relaxed);
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct AmqpOutboundConfig {
    pub name: String,
    pub url: String,
    pub exchange: String,
    pub routing_key: String,
}

#[derive(Clone)]
pub struct AmqpOutboundChannel {
    config: AmqpOutboundConfig,
    channel: Arc<Mutex<Option<Channel>>>,
    shutdown: Arc<AtomicBool>,
}

impl AmqpOutboundChannel {
    pub fn new(config: AmqpOutboundConfig) -> Self {
        Self {
            config,
            channel: Arc::new(Mutex::new(None)),
            shutdown: Arc::new(AtomicBool::new(false)),
        }
    }

    async fn get_channel(&self) -> Result<Channel, ChannelError> {
        let mut guard = self.channel.lock().await;
        if let Some(channel) = guard.as_ref() {
            return Ok(channel.clone());
        }

        let connection = Connection::connect(&self.config.url, ConnectionProperties::default())
            .await
            .map_err(|e| ChannelError::new(format!("amqp connect failed: {e}")))?;
        let channel = connection
            .create_channel()
            .await
            .map_err(|e| ChannelError::new(format!("amqp create channel failed: {e}")))?;
        *guard = Some(channel.clone());
        Ok(channel)
    }
}

#[async_trait]
impl OutboundChannel for AmqpOutboundChannel {
    fn name(&self) -> &str {
        &self.config.name
    }

    async fn send(&self, msg: OutboundMessage) -> Result<DeliveryReceipt, ChannelError> {
        if self.shutdown.load(Ordering::Relaxed) {
            return Err(ChannelError::new("channel is shut down"));
        }

        let channel = self.get_channel().await?;
        let confirm = channel
            .basic_publish(
                &self.config.exchange,
                &self.config.routing_key,
                BasicPublishOptions::default(),
                msg.raw.as_bytes(),
                BasicProperties::default().with_content_type(msg.content_type.into()),
            )
            .await
            .map_err(|e| ChannelError::new(format!("amqp publish failed: {e}")))?
            .await
            .map_err(|e| ChannelError::new(format!("amqp publish confirm failed: {e}")))?;

        if !confirm.is_ack() {
            return Err(ChannelError::new("amqp publish not acknowledged"));
        }

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_else(|_| Duration::from_secs(0))
            .as_millis();
        Ok(DeliveryReceipt {
            id: format!("amqp-{now}"),
        })
    }

    async fn shutdown(&self) -> Result<(), ChannelError> {
        self.shutdown.store(true, Ordering::Relaxed);
        Ok(())
    }

    async fn health(&self) -> Result<ChannelHealth, ChannelError> {
        Ok(ChannelHealth {
            ok: !self.shutdown.load(Ordering::Relaxed),
            message: Some("ok".to_string()),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{AmqpInboundChannel, AmqpInboundConfig, AmqpOutboundChannel, AmqpOutboundConfig};
    use mx20022_channels::{InboundChannel, OutboundChannel, OutboundMessage};

    #[tokio::test]
    async fn inbound_pause_resume_updates_health_message() {
        let channel = AmqpInboundChannel::new(AmqpInboundConfig {
            name: "amqp-in".to_string(),
            url: "amqp://127.0.0.1:5672/%2f".to_string(),
            queue: "mx.inbound".to_string(),
            consumer_tag: "mxruntime".to_string(),
            content_type: "application/xml".to_string(),
        });

        channel.pause().await.expect("pause should succeed");
        let paused = channel.health().await.expect("health should succeed");
        assert_eq!(paused.message.as_deref(), Some("paused"));

        channel.resume().await.expect("resume should succeed");
        let resumed = channel.health().await.expect("health should succeed");
        assert_eq!(resumed.message.as_deref(), Some("disconnected"));
    }

    #[tokio::test]
    async fn outbound_send_fails_after_shutdown() {
        let channel = AmqpOutboundChannel::new(AmqpOutboundConfig {
            name: "amqp-out".to_string(),
            url: "amqp://127.0.0.1:5672/%2f".to_string(),
            exchange: "".to_string(),
            routing_key: "mx.outbound".to_string(),
        });
        channel.shutdown().await.expect("shutdown should succeed");

        let err = channel
            .send(OutboundMessage {
                raw: "<Document/>".to_string(),
                content_type: "application/xml".to_string(),
            })
            .await
            .expect_err("send should fail once channel is shut down");
        assert!(err.to_string().contains("shut down"));
    }
}
