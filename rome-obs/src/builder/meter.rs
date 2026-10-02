use {
    super::resource::OtelResourceBuilder,
    opentelemetry_otlp::{new_pipeline, TonicExporterBuilder},
    opentelemetry_sdk::{metrics::SdkMeterProvider, runtime::Tokio},
};

/// Builder for OpenTelemetry meter.
pub struct OtelMeterBuilder;

impl OtelMeterBuilder {
    /// Initializes the OpenTelemetry metrics system
    pub fn build(
        service_name: opentelemetry::Value,
        otel_exporter: TonicExporterBuilder,
    ) -> SdkMeterProvider {
        new_pipeline()
            .metrics(Tokio)
            .with_exporter(otel_exporter)
            .with_resource(OtelResourceBuilder::build(service_name))
            .build()
            .unwrap()
    }
}
