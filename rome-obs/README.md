# rome-obs

Observability crate for the Rome SDK workspace: logging to stdout,
OpenTelemetry tracing and metrics exported over OTLP (gRPC), and optional
pull-based Prometheus metrics.

## Initialization

Call once at startup, from inside a Tokio runtime:

```rust
rome_obs::Otel::init_from_env("my-service")?;
```

This installs the global tracing subscriber and the global meter. The
service name is used as the OpenTelemetry resource name and in the default
log filter (see `LOG_FILTER`).

## Environment variables

These names and defaults are the ones read by
[`src/env.rs`](src/env.rs) and [`src/tracer.rs`](src/tracer.rs).

| Variable | Default | Description |
|----------|---------|-------------|
| `ENABLE_STDOUT_LOGGING` | `true` | Attach a stdout logging layer. |
| `LOG_LEVEL_ENV` | `INFO` | Maximum level written by the stdout layer: `TRACE`, `DEBUG`, `INFO`, `WARN` or `ERROR` (case-insensitive). Unset or unparseable values fall back to `INFO`. Note that the variable name itself is `LOG_LEVEL_ENV`. |
| `LOG_FILTER` | `info,<service_name>=trace,h2=off,tower_http=off,hyper=info` | Global `tracing-subscriber` `EnvFilter` directive string. Applies to every layer (stdout and OTLP). |
| `LOG_SPAN_EVENTS` | `off` | Span lifecycle events on stdout: `off`, `close` (one line with `time.busy` / `time.idle` when each span closes) or `full` (enter and close; very verbose). Unrecognized values fall back to `off`. |
| `ENABLE_OTEL_TRACING` | `false` | Export spans over OTLP. |
| `ENABLE_OTEL_METRICS` | `false` | Export metrics over OTLP. |
| `OTLP_RECEIVER_URL` | none | OTLP collector endpoint (a URL). Required when `ENABLE_OTEL_TRACING` or `ENABLE_OTEL_METRICS` is `true`. |
| `OTEL_TRACING_QUEUE_SIZE` | `65536` | Maximum number of spans buffered before export. Only used when tracing is enabled. |

### Details

- **Boolean variables** (`ENABLE_STDOUT_LOGGING`, `ENABLE_OTEL_TRACING`,
  `ENABLE_OTEL_METRICS`) must be exactly `true` or `false`. Any other value
  causes a panic during initialization.
- **`OTLP_RECEIVER_URL`**: if it is unset or not a valid URL while OTLP
  export is enabled, initialization fails. For metrics the error is
  returned immediately; for tracing, building the exporter is retried with
  exponential backoff before the error is returned. Export is not silently
  disabled.
- **`OTEL_TRACING_QUEUE_SIZE`**: an unset or non-integer value falls back
  to `65536`. A value above `100000` makes initialization fail.
- **`LOG_LEVEL_ENV`** only affects the stdout layer; `LOG_FILTER` decides
  which events reach any layer at all. With the default filter, the host
  service is traced at `TRACE` and other crates at `INFO`. Services with
  hot instrumented loops can lower this, for example
  `LOG_FILTER=info,h2=off,tower_http=off,hyper=info`.
- When both stdout logging and OTLP tracing are enabled, events go to
  stdout and spans are also exported over OTLP.

## Prometheus (optional)

Enable the `prometheus` feature to register metrics against the default
Prometheus registry and render them for a `/metrics` endpoint:

```toml
rome-obs = { path = "../rome-obs", features = ["prometheus"] }
```

```rust
let body = rome_obs::prom::gather_text()?;
// serve with Content-Type: rome_obs::prom::CONTENT_TYPE
```

The `prometheus` crate is re-exported as `rome_obs::prometheus`. This path
is independent of OTLP; services can use either or both.
