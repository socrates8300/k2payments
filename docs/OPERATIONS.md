# Operations Guide

This guide covers runtime operations, observability, and common workflows.

## Running the runtime

```bash
cargo run -p mx20022-runtime -- --config docs/examples/basic.toml
cargo run -p mx20022-runtime -- --config docs/examples/basic.toml --serve-admin
cargo run -p mx20022-runtime -- --config docs/examples/basic.toml --serve-admin --serve-admin-grpc
```

Use `--no-pipelines` to run admin-only.

## Configuration checklist

- `runtime.name` and `runtime.instance_id` must be non-empty.
- `store.backend` must be one of `sqlite`, `postgres`, or `rocksdb`.
- Each `[[pipeline]]` must reference an existing `channel_in` and include participants.
- Use `max_concurrent` to bound the per-pipeline task pool.
- `runtime.correlation_scan_interval_ms` controls the correlation timeout scan worker (0 disables).
- `runtime.participant_reload_poll_ms` enables automatic participant-config reload polling; `0`/unset disables watcher.
- `runtime.recover_incomplete_on_startup` controls startup replay of non-terminal transactions.
- `runtime.recovery_startup_limit` bounds the number of startup recovery attempts.
- `runtime.admin_auth.mode` supports `disabled`, `legacy_bearer`, or `jwt_hs256`.
- If `runtime.admin_auth.mode = "jwt_hs256"`, set `runtime.admin_auth.jwt_hs256_secret`.
- Channel HTTP/gRPC ingress supports `auth_mode = "disabled" | "static_bearer" | "jwt_hs256"`.
- TCP ingress requires a positive integer for `idle_timeout_ms`. The default is 60000 milliseconds after the first frame.
- TCP servers require both `tls_cert` and `tls_key` for encrypted transport. Broker settings cannot enable encryption.
- RabbitMQ consumers use existing queues as configured. The runtime creates missing queues as durable queues.
- TCP client (outbound) channels are plaintext only; `tls_*` keys are rejected
  there until outbound TLS exists. Use `allow_plaintext = true` to acknowledge
  this under `enforce_secure_channels`.
- For proxy-terminated mTLS, set `require_mtls_subject`/`auth_require_mtls_subject` and pass subject headers.

## Shutdown

The engine stops receiving, drains pending transactions, closes outbound channels, then flushes storage.
An unfinished TLS handshake stops immediately. Decoded TCP frames have up to ten seconds to enter the queue.
The engine cancels and joins unfinished tasks after 30 seconds and reports incomplete shutdown as an error.
Check downstream receipts before retrying any payment with uncertain delivery.

## Admin endpoints

HTTP admin (default `127.0.0.1:9090`):
- `GET /health` (no auth)
- `GET /ready` (auth required unless `runtime.admin_auth.mode = "disabled"`)
- `GET /status` (auth required unless `runtime.admin_auth.mode = "disabled"`)
- `POST /reload` (auth + RBAC required unless `runtime.admin_auth.mode = "disabled"`)
- `GET /tx/:tx_id` (auth + RBAC required unless `runtime.admin_auth.mode = "disabled"`)
- `GET /metrics` (auth + RBAC at the same level as `/status`, unless `runtime.admin_auth.mode = "disabled"`)

`GET /status` now includes operational depth fields:
- `uptime_ms`
- `store_ok` / `store_details`
- `in_flight_count`
- `pending_correlation_count`
- `dead_letter_count`
- `config_version`
- `last_reload_result` / `last_reload_at`

Admin auth supports:
- Legacy bearer mode (`legacy_bearer`) for compatibility.
- JWT RBAC mode (`jwt_hs256`) with per-route role policies (`ready_roles`, `status_roles`, `tx_roles`, `reload_roles`).
- Optional mTLS subject enforcement using forwarded certificate subject headers from your TLS terminator.

gRPC admin (default `127.0.0.1:9091`) exposes health, ready, status, reload, and transaction
queries. JWT/mTLS subject checks apply via gRPC metadata with the same header names.
Use `mxctl status --admin-grpc` and `mxctl reload --admin-grpc`.

Participant config reload options:
- Manual: `mxctl reload --admin ...` or `mxctl reload --admin-grpc ...`.
- Automatic: set `runtime.participant_reload_poll_ms` to a positive interval; runtime watches for file-content changes and applies participant-config-only reloads.

## Metrics

`GET /metrics` exports Prometheus metrics:
- `mx_transactions_total`
- `mx_transaction_duration_seconds`
- `mx_transactions_active`
- `mx_transaction_state_transitions_total`
- `mx_participant_duration_seconds`
- `mx_participant_errors_total`
- `mx_runtime_config_reload_total` (labels: `result=success|error`)
- `mx_runtime_config_reload_errors_total` (labels: `error_type`, e.g. `parse`, `apply`)

Scrape the admin host with your Prometheus instance. When admin auth is
enabled, `/metrics` returns 401 without a token, so the scrape must carry one
with a role allowed by `runtime.admin_auth.status_roles`:

```yaml
scrape_configs:
  - job_name: mx20022
    metrics_path: /metrics
    authorization:
      type: Bearer
      credentials: <admin-token-with-status-role>
    static_configs:
      - targets: ["127.0.0.1:9090"]
```

With `jwt_hs256` mode, use a JWT whose roles satisfy `status_roles` instead of
a static token.

## Logging

The runtime uses `tracing`. Configure verbosity with `RUST_LOG`, for example:

```bash
RUST_LOG=info mxruntime --config docs/examples/basic.toml
```

## Store operations

Use `mxctl` to manage migrations and seed data:

```bash
cargo run -p mx20022-cli -- db migrate docs/examples/basic.toml
cargo run -p mx20022-cli -- db seed docs/examples/basic.toml
cargo run -p mx20022-cli -- tx context docs/examples/basic.toml TX-123
cargo run -p mx20022-cli -- reload --admin http://127.0.0.1:9090 --token admin
cargo run -p mx20022-cli -- channel list --admin http://127.0.0.1:9090 --token readonly
```

### Dead-letter replay

Stop the runtime before replay. Use the same persistent store configuration as the service.
SQLite keeps one connection for in-memory databases to prevent shared-cache lock failures.
The in-memory example database does not persist across commands. File-backed databases honor `pool_size`.

```bash
mxctl deadletter list --config "$CONFIG" --limit 50
mxctl deadletter show --config "$CONFIG" --id "$LETTER_ID"
mxctl deadletter replay --config "$CONFIG" --id "$LETTER_ID"
```

A single write marks a transaction `POISON` and stores its dead letter.
A failed write leaves the previous state intact. Resolve the storage error before restarting.
Check downstream delivery before replaying a failed outbound payment.

Only a matching `POISON` transaction can consume a letter. Concurrent requests have one winner.
Replay resets the row to `RECEIVED` and clears completion time.
Startup recovery preserves the receipt time, identifiers and previous audit entries.
Leave `runtime.recover_incomplete_on_startup` enabled to process the payment on restart.
Review any stale letter manually. A rejected replay leaves the letter and transaction unchanged.

## Incident checklist

- Check `/health` and `/ready` for store connectivity.
- Inspect `/status` for pipeline/channel wiring.
- Review logs for `pipeline processing failed` or store errors.
- Review startup log entry `startup recovery run completed` for recovery replay counts.
- Validate the store backend URL and credentials in the config.
