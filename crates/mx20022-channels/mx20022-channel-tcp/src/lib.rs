// Copyright (C) 2026 mx20022-runtime contributors
// SPDX-License-Identifier: AGPL-3.0-only

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use mx20022_channels::{
    ChannelError, ChannelHealth, DeliveryReceipt, InboundChannel, InboundMessage, OutboundChannel,
    OutboundMessage,
};
use mx20022_crypto::auth::constant_time_eq;
use rustls::server::ServerConfig;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use secrecy::{ExposeSecret, SecretString};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch, Mutex};
use tokio::task::JoinSet;
use tokio_rustls::TlsAcceptor;

const TCP_IO_TIMEOUT: Duration = Duration::from_secs(10);
const TCP_MAX_INFLIGHT: usize = 256;
/// Default idle timeout for frame reads after the first. Bounds how long an
/// idle client can hold one of the TCP_MAX_INFLIGHT connection slots.
pub const TCP_DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy)]
pub enum TcpFraming {
    LengthPrefixed,
    Delimiter(u8),
}

#[derive(Debug, Clone)]
pub struct TcpInboundConfig {
    pub name: String,
    pub bind: String,
    pub framing: TcpFraming,
    pub content_type: String,
    pub auth_token: Option<SecretString>,
    /// Optional TLS. When set, accepted connections are wrapped in TLS before
    /// framing/auth. Strongly recommended when `auth_token` is set, since
    /// otherwise the shared secret traverses the wire in cleartext.
    pub tls_cert_path: Option<String>,
    pub tls_key_path: Option<String>,
    /// Idle timeout applied to every frame read after the first, so idle
    /// clients cannot hold connection slots indefinitely.
    pub idle_timeout: Duration,
}

#[derive(Clone)]
pub struct TcpInboundChannel {
    config: TcpInboundConfig,
    paused: Arc<AtomicBool>,
    shutdown_tx: watch::Sender<bool>,
    shutdown_rx: watch::Receiver<bool>,
}

impl TcpInboundChannel {
    pub fn new(config: TcpInboundConfig) -> Self {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        Self {
            config,
            paused: Arc::new(AtomicBool::new(false)),
            shutdown_tx,
            shutdown_rx,
        }
    }
}

#[async_trait]
impl InboundChannel for TcpInboundChannel {
    fn name(&self) -> &str {
        &self.config.name
    }

    async fn run(&self, sender: mpsc::Sender<InboundMessage>) -> Result<(), ChannelError> {
        // Refuse to carry an auth_token over a cleartext transport: without
        // TLS the shared secret is exposed on the wire to any network
        // observer. The config layer's enforce_secure_channels already
        // warns/errors on this combination; this is the defense-in-depth
        // check at the channel itself.
        let acceptor = match (
            self.config.tls_cert_path.as_deref(),
            self.config.tls_key_path.as_deref(),
        ) {
            (Some(cert_path), Some(key_path)) => Some(build_tls_acceptor(cert_path, key_path)?),
            (None, None) => None,
            _ => {
                return Err(ChannelError::new(
                    "tcp inbound TLS requires both tls_cert and tls_key",
                ))
            }
        };
        if self.config.auth_token.is_some() && acceptor.is_none() {
            return Err(ChannelError::new(
                "tcp inbound auth_token requires TLS (set tls_cert/tls_key); \
                 refusing to send the shared secret in cleartext",
            ));
        }

        let listener = TcpListener::bind(&self.config.bind).await.map_err(|e| {
            ChannelError::new(format!("tcp bind failed on {}: {e}", self.config.bind))
        })?;
        let mut connections = JoinSet::new();
        let mut shutdown_rx = self.shutdown_rx.clone();

        loop {
            if *shutdown_rx.borrow_and_update() {
                break;
            }
            if self.paused.load(Ordering::Relaxed) {
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }

            // Watch the shutdown signal alongside accept(): an idle listener
            // must exit promptly instead of waiting for the next connection.
            let stream = tokio::select! {
                biased;
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow_and_update() {
                        break;
                    }
                    continue;
                }
                Some(result) = connections.join_next() => {
                    result.map_err(connection_error)?;
                    continue;
                }
                accepted = listener.accept() => {
                    accepted
                        .map_err(|e| ChannelError::new(format!("tcp accept failed: {e}")))?
                        .0
                }
            };

            if connections.len() >= TCP_MAX_INFLIGHT {
                tracing::warn!("tcp inbound at concurrency limit; dropping connection");
                continue;
            };

            let sender = sender.clone();
            let framing = self.config.framing;
            let content_type = self.config.content_type.clone();
            let auth_token = self.config.auth_token.clone();
            let acceptor = acceptor.clone();
            let mut conn_shutdown = self.shutdown_rx.clone();
            let idle_timeout = self.config.idle_timeout;
            connections.spawn(async move {
                let result = match acceptor {
                    Some(acceptor) => {
                        let handshake = tokio::select! {
                            biased;
                            _ = shutdown_signal(&mut conn_shutdown) => return,
                            result = tokio::time::timeout(TCP_IO_TIMEOUT, acceptor.accept(stream)) => result,
                        };
                        match handshake {
                            Ok(Ok(tls_stream)) => {
                                process_connection(
                                    tls_stream,
                                    framing,
                                    content_type,
                                    auth_token,
                                    sender,
                                    conn_shutdown,
                                    idle_timeout,
                                )
                                .await
                            }
                            Ok(Err(error)) => {
                                Err(ChannelError::new(format!("tls handshake failed: {error}")))
                            }
                            Err(_) => Err(ChannelError::new("tls handshake timed out")),
                        }
                    }
                    None => {
                        process_connection(
                            stream,
                            framing,
                            content_type,
                            auth_token,
                            sender,
                            conn_shutdown,
                            idle_timeout,
                        )
                        .await
                    }
                };
                if let Err(error) = result {
                    tracing::warn!(error = %error, "tcp inbound connection failed");
                }
            });
        }

        drop(listener);
        drop(sender);
        drain_connections(&mut connections, TCP_IO_TIMEOUT).await
    }

    async fn shutdown(&self) -> Result<(), ChannelError> {
        let _ = self.shutdown_tx.send(true);
        Ok(())
    }

    async fn health(&self) -> Result<ChannelHealth, ChannelError> {
        Ok(ChannelHealth {
            ok: !*self.shutdown_rx.borrow(),
            message: Some(if self.paused.load(Ordering::Relaxed) {
                "paused".to_string()
            } else {
                "ok".to_string()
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
pub struct TcpOutboundConfig {
    pub name: String,
    pub endpoint: String,
    pub framing: TcpFraming,
    pub content_type: String,
}

#[derive(Clone)]
pub struct TcpOutboundChannel {
    config: TcpOutboundConfig,
    shutdown: Arc<AtomicBool>,
    connection: Arc<Mutex<Option<TcpStream>>>,
}

impl TcpOutboundChannel {
    pub fn new(config: TcpOutboundConfig) -> Self {
        Self {
            config,
            shutdown: Arc::new(AtomicBool::new(false)),
            connection: Arc::new(Mutex::new(None)),
        }
    }

    async fn connect(&self) -> Result<TcpStream, ChannelError> {
        TcpStream::connect(&self.config.endpoint)
            .await
            .map_err(|e| ChannelError::new(format!("tcp connect failed: {e}")))
    }
}

#[async_trait]
impl OutboundChannel for TcpOutboundChannel {
    fn name(&self) -> &str {
        &self.config.name
    }

    async fn send(&self, msg: OutboundMessage) -> Result<DeliveryReceipt, ChannelError> {
        if self.shutdown.load(Ordering::Relaxed) {
            return Err(ChannelError::new("channel is shut down"));
        }

        let mut guard = self.connection.lock().await;
        if guard.is_none() {
            *guard = Some(self.connect().await?);
        }

        let mut send_error = None;
        if let Some(stream) = guard.as_mut() {
            if let Err(error) = write_frame(stream, self.config.framing, msg.raw.as_bytes()).await {
                send_error = Some(error);
            }
        }

        if send_error.is_some() {
            *guard = Some(self.connect().await?);
            if let Some(stream) = guard.as_mut() {
                write_frame(stream, self.config.framing, msg.raw.as_bytes())
                    .await
                    .map_err(|e| ChannelError::new(format!("tcp send failed: {e}")))?;
            }
        }

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_else(|_| Duration::from_secs(0))
            .as_millis();
        Ok(DeliveryReceipt {
            id: format!("tcp-{now}"),
        })
    }

    async fn shutdown(&self) -> Result<(), ChannelError> {
        self.shutdown.store(true, Ordering::Relaxed);
        *self.connection.lock().await = None;
        Ok(())
    }

    async fn health(&self) -> Result<ChannelHealth, ChannelError> {
        Ok(ChannelHealth {
            ok: !self.shutdown.load(Ordering::Relaxed),
            message: Some(format!("content_type={}", self.config.content_type)),
        })
    }
}

fn connection_error(error: tokio::task::JoinError) -> ChannelError {
    ChannelError::new(format!("TCP connection task failed: {error}"))
}

/// Reads and handshakes stop immediately. A decoded frame keeps its queue
/// position until delivered or until the shared shutdown deadline expires.
async fn drain_connections(
    connections: &mut JoinSet<()>,
    deadline: Duration,
) -> Result<(), ChannelError> {
    let drain = async {
        while let Some(result) = connections.join_next().await {
            result.map_err(connection_error)?;
        }
        Ok(())
    };
    match tokio::time::timeout(deadline, drain).await {
        Ok(result) => result,
        Err(_) => {
            let pending = connections.len();
            connections.shutdown().await;
            Err(ChannelError::new(format!("TCP shutdown timed out with {pending} unfinished connections; decoded frames may be undelivered")))
        }
    }
}

async fn process_connection<S>(
    stream: S,
    framing: TcpFraming,
    content_type: String,
    auth_token: Option<SecretString>,
    sender: mpsc::Sender<InboundMessage>,
    mut shutdown_rx: watch::Receiver<bool>,
    idle_timeout: Duration,
) -> Result<(), ChannelError>
where
    S: AsyncReadExt + AsyncWriteExt + Unpin,
{
    match framing {
        TcpFraming::LengthPrefixed => {
            let mut stream = stream;
            if let Some(expected) = auth_token.as_ref().map(ExposeSecret::expose_secret) {
                let Some(auth_frame) = frame_read(
                    &mut shutdown_rx,
                    TCP_IO_TIMEOUT,
                    "tcp first frame timed out",
                    read_length_prefixed(&mut stream),
                )
                .await?
                else {
                    return Ok(());
                };
                let presented = decode_utf8_payload(&auth_frame)?;
                if !constant_time_eq(presented.trim(), expected) {
                    return Err(ChannelError::new("tcp auth failed"));
                }
            } else {
                let Some(frame) = frame_read(
                    &mut shutdown_rx,
                    TCP_IO_TIMEOUT,
                    "tcp first frame timed out",
                    read_length_prefixed(&mut stream),
                )
                .await?
                else {
                    return Ok(());
                };
                send_inbound(
                    &sender,
                    InboundMessage {
                        raw: decode_utf8_payload(&frame)?,
                        content_type: content_type.clone(),
                    },
                )
                .await?;
            }
            loop {
                let Some(frame) = frame_read(
                    &mut shutdown_rx,
                    idle_timeout,
                    "tcp idle timeout",
                    read_length_prefixed(&mut stream),
                )
                .await?
                else {
                    return Ok(());
                };
                send_inbound(
                    &sender,
                    InboundMessage {
                        raw: decode_utf8_payload(&frame)?,
                        content_type: content_type.clone(),
                    },
                )
                .await?;
            }
        }
        TcpFraming::Delimiter(delimiter) => {
            let mut reader = BufReader::new(stream);
            if let Some(expected) = auth_token.as_ref().map(ExposeSecret::expose_secret) {
                let mut auth_buf = Vec::new();
                let Some(bytes) = frame_read(
                    &mut shutdown_rx,
                    TCP_IO_TIMEOUT,
                    "tcp first frame timed out",
                    async {
                        (&mut reader)
                            .take(MAX_FRAME_SIZE as u64 + 1)
                            .read_until(delimiter, &mut auth_buf)
                            .await
                            .map_err(|e| ChannelError::new(format!("tcp read_until failed: {e}")))
                    },
                )
                .await?
                else {
                    return Ok(());
                };
                if bytes == 0 {
                    return Err(ChannelError::new("tcp auth failed"));
                }
                if auth_buf.last().copied() == Some(delimiter) {
                    let _ = auth_buf.pop();
                }
                let presented = decode_utf8_payload(&auth_buf)?;
                if !constant_time_eq(presented.trim(), expected) {
                    return Err(ChannelError::new("tcp auth failed"));
                }
            }
            let mut first_payload = auth_token.is_none();
            loop {
                let mut buf = Vec::new();
                let read = async {
                    (&mut reader)
                        .take(MAX_FRAME_SIZE as u64 + 1)
                        .read_until(delimiter, &mut buf)
                        .await
                        .map_err(|e| ChannelError::new(format!("tcp read_until failed: {e}")))
                };
                let (timeout, timeout_message) = if first_payload {
                    first_payload = false;
                    (TCP_IO_TIMEOUT, "tcp first frame timed out")
                } else {
                    (idle_timeout, "tcp idle timeout")
                };
                let Some(bytes) =
                    frame_read(&mut shutdown_rx, timeout, timeout_message, read).await?
                else {
                    return Ok(());
                };
                if bytes == 0 {
                    return Ok(());
                }
                if buf.last().copied() != Some(delimiter) && buf.len() > MAX_FRAME_SIZE {
                    return Err(ChannelError::new(format!(
                        "tcp delimited frame too large: exceeds {MAX_FRAME_SIZE} byte limit without delimiter"
                    )));
                }

                if buf.last().copied() == Some(delimiter) {
                    let _ = buf.pop();
                }
                send_inbound(
                    &sender,
                    InboundMessage {
                        raw: decode_utf8_payload(&buf)?,
                        content_type: content_type.clone(),
                    },
                )
                .await?;
            }
        }
    }
}

/// Resolves when the shutdown watch flips to true (or its sender drops), so
/// connection tasks stop reading and release their queue sender promptly.
async fn shutdown_signal(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow_and_update() {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

/// Read one frame with both a timeout and the shutdown signal. Returns
/// Ok(None) when shutdown wins the race, so the caller can exit cleanly.
async fn frame_read<F, T>(
    shutdown_rx: &mut watch::Receiver<bool>,
    timeout: Duration,
    timeout_message: &'static str,
    op: F,
) -> Result<Option<T>, ChannelError>
where
    F: std::future::Future<Output = Result<T, ChannelError>>,
{
    tokio::select! {
        biased;
        _ = shutdown_signal(shutdown_rx) => Ok(None),
        result = tokio::time::timeout(timeout, op) => match result {
            Ok(value) => value.map(Some),
            Err(_) => Err(ChannelError::new(timeout_message)),
        },
    }
}

async fn send_inbound(
    sender: &mpsc::Sender<InboundMessage>,
    message: InboundMessage,
) -> Result<(), ChannelError> {
    sender.send(message).await.map_err(|_| {
        ChannelError::new("inbound queue closed before decoded TCP frame was delivered")
    })
}

const MAX_FRAME_SIZE: usize = 10 * 1024 * 1024;

fn decode_utf8_payload(payload: &[u8]) -> Result<String, ChannelError> {
    String::from_utf8(payload.to_vec())
        .map_err(|_| ChannelError::new("tcp payload is not valid UTF-8"))
}

/// Load a cert chain + private key from PEM files and build a TLS acceptor.
/// Mirrors the admin host's axum_server TLS path but uses tokio-rustls
/// directly so the TCP channel can wrap raw accepted streams.
fn build_tls_acceptor(cert_path: &str, key_path: &str) -> Result<TlsAcceptor, ChannelError> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_path)
        .map_err(|e| ChannelError::new(format!("failed to open tls_cert `{cert_path}`: {e}")))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| ChannelError::new(format!("failed to parse tls_cert `{cert_path}`: {e}")))?;
    if certs.is_empty() {
        return Err(ChannelError::new(format!(
            "tls_cert `{cert_path}` contained no certificates"
        )));
    }
    let key = PrivateKeyDer::from_pem_file(key_path)
        .map_err(|e| ChannelError::new(format!("failed to load tls_key `{key_path}`: {e}")))?;

    let config =
        ServerConfig::builder_with_provider(rustls::crypto::aws_lc_rs::default_provider().into())
            .with_safe_default_protocol_versions()
            .map_err(|e| ChannelError::new(format!("tls protocol version selection failed: {e}")))?
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(|e| ChannelError::new(format!("tls server config build failed: {e}")))?;
    Ok(TlsAcceptor::from(Arc::new(config)))
}

async fn read_length_prefixed<S>(stream: &mut S) -> Result<Vec<u8>, ChannelError>
where
    S: AsyncReadExt + Unpin,
{
    let mut header = [0_u8; 4];
    stream
        .read_exact(&mut header)
        .await
        .map_err(to_channel_read_error)?;
    let len = u32::from_be_bytes(header) as usize;
    if len == 0 {
        return Err(ChannelError::new("invalid zero-length tcp frame"));
    }
    if len > MAX_FRAME_SIZE {
        return Err(ChannelError::new(format!(
            "tcp frame too large: {len} bytes exceeds {MAX_FRAME_SIZE} byte limit"
        )));
    }

    let mut payload = vec![0_u8; len];
    stream
        .read_exact(&mut payload)
        .await
        .map_err(to_channel_read_error)?;
    Ok(payload)
}

async fn write_frame(
    stream: &mut TcpStream,
    framing: TcpFraming,
    payload: &[u8],
) -> Result<(), io::Error> {
    match framing {
        TcpFraming::LengthPrefixed => {
            let len = u32::try_from(payload.len()).unwrap_or(u32::MAX);
            stream.write_all(&len.to_be_bytes()).await?;
            stream.write_all(payload).await?;
        }
        TcpFraming::Delimiter(delimiter) => {
            stream.write_all(payload).await?;
            stream.write_all(&[delimiter]).await?;
        }
    }
    stream.flush().await?;
    Ok(())
}

fn to_channel_read_error(error: io::Error) -> ChannelError {
    if error.kind() == io::ErrorKind::UnexpectedEof {
        ChannelError::new("tcp connection closed")
    } else {
        ChannelError::new(format!("tcp read failed: {error}"))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use mx20022_channels::{InboundChannel, OutboundChannel, OutboundMessage};
    use secrecy::SecretString;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::{
        TcpFraming, TcpInboundChannel, TcpInboundConfig, TcpOutboundChannel, TcpOutboundConfig,
        TCP_DEFAULT_IDLE_TIMEOUT,
    };

    fn find_available_port() -> u16 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap_or_else(|error| panic!("bind ephemeral port: {error}"));
        listener.local_addr().expect("read local addr").port()
    }

    fn inbound_config(port: u16) -> TcpInboundConfig {
        TcpInboundConfig {
            name: "tcp-in".to_string(),
            bind: format!("127.0.0.1:{port}"),
            framing: TcpFraming::LengthPrefixed,
            content_type: "application/xml".to_string(),
            auth_token: None,
            tls_cert_path: None,
            tls_key_path: None,
            idle_timeout: TCP_DEFAULT_IDLE_TIMEOUT,
        }
    }

    async fn write_frame<S>(stream: &mut S, payload: &[u8])
    where
        S: AsyncWriteExt + Unpin,
    {
        let len = u32::try_from(payload.len()).expect("frame fits u32");
        stream
            .write_all(&len.to_be_bytes())
            .await
            .expect("write len");
        stream.write_all(payload).await.expect("write payload");
        stream.flush().await.expect("flush");
    }

    #[tokio::test]
    async fn tcp_length_prefixed_roundtrip() {
        let port = find_available_port();
        let inbound = TcpInboundChannel::new(inbound_config(port));
        let (tx, mut rx) = tokio::sync::mpsc::channel(8);
        let runner = inbound.clone();
        tokio::spawn(async move {
            let _ = runner.run(tx).await;
        });

        assert!(
            mx20022_channels::wait_for_tcp(format!("127.0.0.1:{port}"), Duration::from_secs(2))
                .await,
            "tcp listener must become ready; a silent skip hides startup failures"
        );

        let outbound = TcpOutboundChannel::new(TcpOutboundConfig {
            name: "tcp-out".to_string(),
            endpoint: format!("127.0.0.1:{port}"),
            framing: TcpFraming::LengthPrefixed,
            content_type: "application/xml".to_string(),
        });
        outbound
            .send(OutboundMessage {
                raw: "<Document/>".to_string(),
                content_type: "application/xml".to_string(),
            })
            .await
            .expect("tcp outbound should send");

        let message = tokio::time::timeout(Duration::from_secs(1), rx.recv())
            .await
            .expect("message should be received")
            .expect("message must exist");
        assert_eq!(message.raw, "<Document/>");
    }

    #[tokio::test]
    async fn run_refuses_auth_token_without_tls() {
        let mut config = inbound_config(0);
        config.auth_token = Some(SecretString::new("shared-secret".into()));
        let inbound = TcpInboundChannel::new(config);
        let (tx, _rx) = tokio::sync::mpsc::channel(8);
        let result = inbound.run(tx).await;
        assert!(
            result.is_err(),
            "run() should refuse auth_token without TLS"
        );
        let message = result.expect_err("error message").to_string();
        assert!(
            message.contains("requires TLS"),
            "error should mention TLS requirement: {message}"
        );
    }

    #[tokio::test]
    async fn run_rejects_half_configured_tls() {
        let mut config = inbound_config(0);
        config.tls_cert_path = Some("/tmp/only-cert.pem".to_string());
        let inbound = TcpInboundChannel::new(config);
        let (tx, _rx) = tokio::sync::mpsc::channel(8);
        let result = inbound.run(tx).await;
        assert!(result.is_err());
        let message = result.expect_err("error message").to_string();
        assert!(
            message.contains("both tls_cert and tls_key"),
            "half-configured TLS must fail: {message}"
        );
    }

    /// Generate a self-signed cert for 127.0.0.1 and write PEM files.
    fn tls_fixtures() -> (
        tempfile::TempDir,
        String,
        String,
        rustls_pki_types::CertificateDer<'static>,
    ) {
        let certified = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()])
            .expect("generate self-signed cert");
        let dir = tempfile::tempdir().expect("tempdir");
        let cert_path = dir.path().join("cert.pem");
        let key_path = dir.path().join("key.pem");
        std::fs::write(&cert_path, certified.cert.pem()).expect("write cert");
        std::fs::write(&key_path, certified.signing_key.serialize_pem()).expect("write key");
        (
            dir,
            cert_path.display().to_string(),
            key_path.display().to_string(),
            certified.cert.der().clone(),
        )
    }

    async fn tls_client_connect(
        port: u16,
        cert_der: rustls_pki_types::CertificateDer<'static>,
    ) -> tokio_rustls::client::TlsStream<tokio::net::TcpStream> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert_der).expect("trust self-signed cert");
        let config = rustls::ClientConfig::builder_with_provider(
            rustls::crypto::aws_lc_rs::default_provider().into(),
        )
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
        let stream = tokio::net::TcpStream::connect(format!("127.0.0.1:{port}"))
            .await
            .expect("tcp connect");
        let server_name =
            rustls_pki_types::ServerName::try_from("127.0.0.1").expect("ip server name");
        connector
            .connect(server_name, stream)
            .await
            .expect("tls handshake")
    }

    #[tokio::test]
    async fn tcp_tls_roundtrip_accepts_good_token_and_rejects_bad() {
        let (_dir, cert_path, key_path, cert_der) = tls_fixtures();
        let port = find_available_port();
        let mut config = inbound_config(port);
        config.auth_token = Some(SecretString::new("good-token".into()));
        config.tls_cert_path = Some(cert_path);
        config.tls_key_path = Some(key_path);
        let inbound = TcpInboundChannel::new(config);
        let (tx, mut rx) = tokio::sync::mpsc::channel(8);
        let runner = inbound.clone();
        tokio::spawn(async move {
            let _ = runner.run(tx).await;
        });
        assert!(
            mx20022_channels::wait_for_tcp(format!("127.0.0.1:{port}"), Duration::from_secs(2))
                .await,
            "tls listener must become ready"
        );

        // Good token: auth frame then a message frame, both length-prefixed.
        let mut good = tls_client_connect(port, cert_der.clone()).await;
        write_frame(&mut good, b"good-token").await;
        write_frame(&mut good, b"<Document/>").await;
        let message = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("good-token message should arrive")
            .expect("message must exist");
        assert_eq!(message.raw, "<Document/>");

        // Bad token: the server must refuse the connection; no message may
        // arrive and the stream must close.
        let mut bad = tls_client_connect(port, cert_der).await;
        write_frame(&mut bad, b"wrong-token").await;
        let mut buf = [0_u8; 16];
        let closed = tokio::time::timeout(Duration::from_secs(2), bad.read(&mut buf))
            .await
            .expect("bad-token connection must close promptly");
        match closed {
            Ok(0) | Err(_) => {}
            Ok(n) => panic!("bad token must not be served; read {n} bytes"),
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(200), rx.recv())
                .await
                .is_err(),
            "bad token must not deliver a message"
        );
    }

    #[tokio::test]
    async fn idle_listener_and_connections_exit_promptly_on_shutdown() {
        let port = find_available_port();
        let inbound = TcpInboundChannel::new(inbound_config(port));
        let (tx, mut rx) = tokio::sync::mpsc::channel(8);
        let runner = inbound.clone();
        let handle = tokio::spawn(async move { runner.run(tx).await });
        assert!(
            mx20022_channels::wait_for_tcp(format!("127.0.0.1:{port}"), Duration::from_secs(2))
                .await,
            "listener must become ready"
        );

        // Hold an idle connection (no frames). Shutdown must not wait for
        // the engine's 30s drain limit.
        let mut idle = tokio::net::TcpStream::connect(format!("127.0.0.1:{port}"))
            .await
            .expect("connect idle client");
        inbound.shutdown().await.expect("shutdown");

        tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("idle listener must exit promptly on shutdown")
            .expect("join")
            .expect("run ok");

        // All queue senders must be released so the engine receiver closes.
        let closed = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("queue must close after shutdown");
        assert!(closed.is_none(), "queue must be closed, got {closed:?}");
        let _ = idle.read(&mut [0_u8; 1]).await;
    }

    #[tokio::test]
    async fn idle_connection_is_dropped_after_idle_timeout() {
        let port = find_available_port();
        let mut config = inbound_config(port);
        config.idle_timeout = Duration::from_millis(200);
        let inbound = TcpInboundChannel::new(config);
        let (tx, mut rx) = tokio::sync::mpsc::channel(8);
        let runner = inbound.clone();
        tokio::spawn(async move {
            let _ = runner.run(tx).await;
        });
        assert!(
            mx20022_channels::wait_for_tcp(format!("127.0.0.1:{port}"), Duration::from_secs(2))
                .await,
            "listener must become ready"
        );

        let mut client = tokio::net::TcpStream::connect(format!("127.0.0.1:{port}"))
            .await
            .expect("connect");
        write_frame(&mut client, b"<Document/>").await;
        let message = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("first frame should arrive")
            .expect("message must exist");
        assert_eq!(message.raw, "<Document/>");

        // Stay idle past the timeout; the server must close the connection
        // so the slot cannot be held forever.
        tokio::time::sleep(Duration::from_millis(500)).await;
        let mut buf = [0_u8; 16];
        let read = tokio::time::timeout(Duration::from_secs(2), client.read(&mut buf))
            .await
            .expect("idle connection must be closed by the server");
        match read {
            Ok(0) | Err(_) => {}
            Ok(n) => panic!("idle connection should be closed; read {n} bytes"),
        }
    }

    #[tokio::test]
    async fn shutdown_releases_unfinished_tls_handshake() {
        let (_dir, cert, key, _) = tls_fixtures();
        let port = find_available_port();
        let mut config = inbound_config(port);
        config.tls_cert_path = Some(cert);
        config.tls_key_path = Some(key);
        let inbound = TcpInboundChannel::new(config);
        let (sender, mut receiver) = tokio::sync::mpsc::channel(1);
        let runner = inbound.clone();
        let handle = tokio::spawn(async move { runner.run(sender).await });
        let _idle = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if let Ok(socket) = tokio::net::TcpStream::connect(("127.0.0.1", port)).await {
                    break socket;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("listener did not start");
        tokio::time::timeout(Duration::from_secs(2), async {
            while receiver.sender_strong_count() < 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("connection was not accepted");
        inbound.shutdown().await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("TLS handshake held up shutdown")
            .unwrap()
            .unwrap();
        assert!(receiver.recv().await.is_none());
    }

    #[tokio::test]
    async fn shutdown_delivers_decoded_frame_when_queue_capacity_returns() {
        let (sender, mut receiver) = tokio::sync::mpsc::channel(1);
        let permit = sender.clone().reserve_owned().await.unwrap();
        let mut connections = tokio::task::JoinSet::new();
        connections.spawn(async move {
            super::send_inbound(
                &sender,
                mx20022_channels::InboundMessage {
                    raw: "decoded".into(),
                    content_type: "application/xml".into(),
                },
            )
            .await
            .unwrap();
        });
        let drain = super::drain_connections(&mut connections, Duration::from_secs(2));
        tokio::pin!(drain);
        tokio::select! {
            biased;
            result = &mut drain => panic!("drain finished with a full queue: {result:?}"),
            _ = tokio::task::yield_now() => {}
        }
        drop(permit);
        drain.await.unwrap();
        assert_eq!(receiver.recv().await.unwrap().raw, "decoded");
    }

    #[tokio::test]
    async fn shutdown_reports_connections_still_waiting_at_deadline() {
        let mut connections = tokio::task::JoinSet::new();
        connections.spawn(std::future::pending());
        let error = super::drain_connections(&mut connections, Duration::from_millis(5))
            .await
            .unwrap_err();
        assert!(error.to_string().contains("undelivered"));
        assert!(connections.is_empty());
    }
}
