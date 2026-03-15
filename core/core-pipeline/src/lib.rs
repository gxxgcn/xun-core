use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PipelineStage {
    IngressRx,
    Classify,
    RouteMatch,
    DnsResolve,
    UpstreamSelect,
    Forward,
    EgressTx,
}

impl PipelineStage {
    pub const ALL: [PipelineStage; 7] = [
        PipelineStage::IngressRx,
        PipelineStage::Classify,
        PipelineStage::RouteMatch,
        PipelineStage::DnsResolve,
        PipelineStage::UpstreamSelect,
        PipelineStage::Forward,
        PipelineStage::EgressTx,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::IngressRx => "ingress_rx",
            Self::Classify => "classify",
            Self::RouteMatch => "route_match",
            Self::DnsResolve => "dns_resolve",
            Self::UpstreamSelect => "upstream_select",
            Self::Forward => "forward",
            Self::EgressTx => "egress_tx",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PipelineObservation {
    pub stage: PipelineStage,
    pub protocol: String,
    pub bytes: u64,
    pub latency_ms: f64,
    pub dropped: bool,
    pub reason: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stage_names_match_metric_labels() {
        assert_eq!(PipelineStage::IngressRx.as_str(), "ingress_rx");
        assert_eq!(PipelineStage::EgressTx.as_str(), "egress_tx");
    }
}
