//! Pull-based Prometheus metrics helper.
//!
//! Services that depend on `rome-obs` with the `prometheus` feature enabled
//! can register metrics against the standard Prometheus default registry —
//! e.g. via `lazy_static!` + `register_int_counter_vec!` — and call
//! [`gather_text`] from a `/metrics` HTTP handler to render the exposition
//! format. The `prometheus` crate itself is re-exported as
//! `rome_obs::prometheus` so downstream services don't need to add it to
//! their `Cargo.toml` directly.
//!
//! This module is independent of the OTLP push path: enabling Prometheus does
//! not disable OTLP traces or OTel metrics. Services can use either or both.

use prometheus::{Encoder, TextEncoder};

/// Render the default Prometheus registry as Prometheus exposition text.
///
/// The returned string is suitable as the body of a `GET /metrics` response
/// with `Content-Type: text/plain; version=0.0.4`.
pub fn gather_text() -> Result<String, prometheus::Error> {
    let mut buf = Vec::new();
    let metrics = prometheus::gather();
    TextEncoder::new().encode(&metrics, &mut buf)?;
    String::from_utf8(buf)
        .map_err(|e| prometheus::Error::Msg(format!("non-UTF8 prometheus output: {e}")))
}

/// Standard `Content-Type` for the Prometheus text exposition format.
pub const CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

#[cfg(test)]
mod tests {
    use super::*;
    use prometheus::{register_int_counter, IntCounter};

    #[test]
    fn gather_text_includes_registered_counter() {
        let counter: IntCounter =
            register_int_counter!("rome_obs_test_counter", "test counter for unit").unwrap();
        counter.inc();
        let text = gather_text().unwrap();
        assert!(text.contains("rome_obs_test_counter"));
        assert!(text.contains("# TYPE rome_obs_test_counter counter"));
    }
}
