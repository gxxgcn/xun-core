use anyhow::Result;
use core_session::{RouteLabels, SessionMeta, TerminationReason};
use prometheus::{
    Encoder, HistogramOpts, HistogramVec, IntCounterVec, IntGauge, Opts, Registry, TextEncoder,
};
use tracing_subscriber::{EnvFilter, fmt};

use core_pipeline::PipelineStage;

#[derive(Clone)]
pub struct MetricsBundle {
    registry: Registry,
    pipeline_packets: IntCounterVec,
    pipeline_bytes: IntCounterVec,
    pipeline_drops: IntCounterVec,
    pipeline_latency: HistogramVec,
    runtime_resource_events: IntCounterVec,
    session_events: IntCounterVec,
    session_active: IntGauge,
    flow_bytes: IntCounterVec,
}

impl MetricsBundle {
    pub fn new(target: &str, scenario_id: &str) -> Result<Self> {
        let registry = Registry::new_custom(
            Some("next_core".into()),
            Some(std::collections::HashMap::from([
                ("target".into(), target.into()),
                ("scenario_id".into(), scenario_id.into()),
            ])),
        )?;

        let pipeline_packets = IntCounterVec::new(
            Opts::new("pipeline_packets_total", "packet counts by pipeline stage"),
            &["stage", "protocol", "route_decision", "upstream_mode"],
        )?;
        let pipeline_bytes = IntCounterVec::new(
            Opts::new("pipeline_bytes_total", "byte counts by pipeline stage"),
            &["stage", "protocol", "route_decision", "upstream_mode"],
        )?;
        let pipeline_drops = IntCounterVec::new(
            Opts::new("pipeline_drops_total", "drop counts by pipeline stage"),
            &[
                "stage",
                "reason",
                "protocol",
                "route_decision",
                "upstream_mode",
            ],
        )?;
        let pipeline_latency = HistogramVec::new(
            HistogramOpts::new("pipeline_latency_ms", "latency by pipeline stage in ms"),
            &["stage", "protocol", "route_decision", "upstream_mode"],
        )?;
        let session_events = IntCounterVec::new(
            Opts::new("session_events_total", "session lifecycle events"),
            &["event", "reason", "route_decision", "upstream_mode"],
        )?;
        let runtime_resource_events = IntCounterVec::new(
            Opts::new("runtime_resource_events_total", "runtime resource lifecycle and cache events"),
            &["protocol", "resource", "event"],
        )?;
        let session_active = IntGauge::new("session_active", "current active sessions")?;
        let flow_bytes = IntCounterVec::new(
            Opts::new("flow_bytes_total", "flow bytes by protocol and direction"),
            &["protocol", "direction", "route_decision", "upstream_mode"],
        )?;

        registry.register(Box::new(pipeline_packets.clone()))?;
        registry.register(Box::new(pipeline_bytes.clone()))?;
        registry.register(Box::new(pipeline_drops.clone()))?;
        registry.register(Box::new(pipeline_latency.clone()))?;
        registry.register(Box::new(runtime_resource_events.clone()))?;
        registry.register(Box::new(session_events.clone()))?;
        registry.register(Box::new(session_active.clone()))?;
        registry.register(Box::new(flow_bytes.clone()))?;

        Ok(Self {
            registry,
            pipeline_packets,
            pipeline_bytes,
            pipeline_drops,
            pipeline_latency,
            runtime_resource_events,
            session_events,
            session_active,
            flow_bytes,
        })
    }

    pub fn record_pipeline(
        &self,
        stage: PipelineStage,
        protocol: &str,
        route_labels: &RouteLabels,
        bytes: u64,
        latency_ms: f64,
        reason: Option<&str>,
    ) {
        let stage = stage.as_str();
        self.pipeline_packets
            .with_label_values(&[
                stage,
                protocol,
                &route_labels.route_decision,
                &route_labels.upstream_mode,
            ])
            .inc();
        self.pipeline_bytes
            .with_label_values(&[
                stage,
                protocol,
                &route_labels.route_decision,
                &route_labels.upstream_mode,
            ])
            .inc_by(bytes);
        self.pipeline_latency
            .with_label_values(&[
                stage,
                protocol,
                &route_labels.route_decision,
                &route_labels.upstream_mode,
            ])
            .observe(latency_ms);

        if let Some(reason) = reason {
            self.pipeline_drops
                .with_label_values(&[
                    stage,
                    reason,
                    protocol,
                    &route_labels.route_decision,
                    &route_labels.upstream_mode,
                ])
                .inc();
        }
    }

    pub fn record_session_started(&self, meta: &SessionMeta) {
        self.session_events
            .with_label_values(&[
                "started",
                "none",
                &meta.route_labels.route_decision,
                &meta.route_labels.upstream_mode,
            ])
            .inc();
    }

    pub fn record_runtime_resource(&self, protocol: &str, resource: &str, event: &str) {
        self.runtime_resource_events
            .with_label_values(&[protocol, resource, event])
            .inc();
    }

    pub fn record_session_closed(&self, reason: TerminationReason, route_labels: &RouteLabels) {
        self.session_events
            .with_label_values(&[
                "closed",
                reason.as_str(),
                &route_labels.route_decision,
                &route_labels.upstream_mode,
            ])
            .inc();
    }

    pub fn set_active_sessions(&self, count: usize) {
        self.session_active.set(count as i64);
    }

    pub fn record_flow_bytes(
        &self,
        protocol: &str,
        direction: &str,
        route_labels: &RouteLabels,
        bytes: u64,
    ) {
        self.flow_bytes
            .with_label_values(&[
                protocol,
                direction,
                &route_labels.route_decision,
                &route_labels.upstream_mode,
            ])
            .inc_by(bytes);
    }

    pub fn render(&self) -> Result<String> {
        let metric_families = self.registry.gather();
        let mut buffer = Vec::new();
        TextEncoder::new().encode(&metric_families, &mut buffer)?;
        Ok(String::from_utf8(buffer)?)
    }
}

pub fn init_logging(service_name: &str, filter: &str) -> Result<()> {
    let env_filter = EnvFilter::try_new(filter)
        .unwrap_or_else(|_| EnvFilter::new(format!("{service_name}=info,tower_http=info")));

    fmt()
        .with_env_filter(env_filter)
        .json()
        .with_current_span(true)
        .with_target(false)
        .try_init()
        .map_err(|err| anyhow::anyhow!(err.to_string()))?;

    Ok(())
}
