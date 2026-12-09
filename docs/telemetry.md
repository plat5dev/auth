# Telemetry

Plat5 Auth follows Plat5's [telemetry conventions](https://github.com/plat5dev/plat5/blob/master/docs/reference/telemetry.md): structured JSON logs on stdout, Prometheus `/metrics` on `INTERNAL_PORT` (default `5001`), W3C `traceparent` propagation, and opt-in OTLP/HTTP (`http/protobuf`) trace and metric export via standard `OTEL_*` variables. Auth does not ship a collector.

## Logging

- **Level:** Controlled by `LOG_LEVEL` (`debug`, `info` default, `warn`/`warning`, `error`). Invalid values fail boot.
- **Format:** Single-line JSON on stdout with `timestamp` (UTC RFC3339 milliseconds), lowercase `level`, `message`, and automatic `trace_id` and `span_id` fields whenever a request carries an active span context.

## Resource defaults

| Attribute | Default |
|-----------|---------|
| `service.name` | `auth` (respects `OTEL_SERVICE_NAME`, e.g. `operator-auth` when running as the operator IdP) |
| `service.namespace` | `auth` |
| `service.version` | Build `VERSION` arg (`dev` without one) |
| `service.instance.id` | `HOSTNAME`, else OS hostname, else `<service.name>-<pid>` |
| `deployment.environment` | `development` |

Defaults are merged before `OTEL_SERVICE_NAME` and `OTEL_RESOURCE_ATTRIBUTES`, so environment overrides always win. Collector authentication uses `OTEL_EXPORTER_OTLP_HEADERS` (and per-signal `_TRACES_` / `_METRICS_` overrides). Invalid `OTEL_*` values fail boot and name the variable.

## Metrics

Served in Prometheus format at `/metrics` on `INTERNAL_PORT` (and optionally bridged to OTLP when `OTEL_EXPORTER_OTLP_ENDPOINT` is set), alongside standard Go runtime and process collectors:

### HTTP (RED)

| Metric | Type | Labels |
|--------|------|--------|
| `http_requests_total` | Counter | `method`, `route`, `status_code` |
| `http_request_duration_seconds` | Histogram | `method`, `route`, `status_code` |

### Database & connection pool

| Metric | Type | Labels |
|--------|------|--------|
| `db_operations_total` | Counter | `operation`, `status` (`ok`, `error`) |
| `db_operation_duration_seconds` | Histogram | `operation`, `status` (`ok`, `error`) |
| `pgxpool_acquired_conns` | Gauge | — |
| `pgxpool_idle_conns` | Gauge | — |
| `pgxpool_total_conns` | Gauge | — |
| `pgxpool_max_conns` | Gauge | — |
| `pgxpool_empty_acquire_total` | Counter | — |
| `pgxpool_acquire_duration_seconds_total` | Counter | — |

### Auth domain

| Metric | Type | Labels |
|--------|------|--------|
| `auth_decisions_total` | Counter | `outcome` (`allow`, `deny`) |
| `auth_success_total` | Counter | `provider` |
| `auth_failures_total` | Counter | `provider`, `reason` (e.g. `invalid_credentials`) |
| `auth_password_codes_total` | Counter | `delivery_method` (`email`, `log`) |
| `auth_purge_total` | Counter | `outcome` (`success`, `error`) |

Route labels use an allowlist of known issuer paths (unknown paths collapse to `unmatched`). High-cardinality values (`client_id`, `redirect_uri`, user IDs) stay on logs and spans, never metric labels.
