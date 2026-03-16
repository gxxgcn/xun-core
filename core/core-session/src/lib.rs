use std::collections::HashMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionState {
    New,
    Classified,
    Routed,
    Connected,
    Active,
    Idle,
    Closed,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TerminationReason {
    Normal,
    UpstreamConnectFailed,
    Timeout,
    RemoteClosed,
    InternalError,
}

impl TerminationReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::UpstreamConnectFailed => "upstream_connect_failed",
            Self::Timeout => "timeout",
            Self::RemoteClosed => "remote_closed",
            Self::InternalError => "internal_error",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteLabels {
    pub route_decision: String,
    pub upstream_mode: String,
}

impl RouteLabels {
    pub fn new(
        route_decision: impl Into<String>,
        upstream_mode: impl Into<String>,
    ) -> Self {
        Self {
            route_decision: route_decision.into(),
            upstream_mode: upstream_mode.into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionMeta {
    pub client_peer: String,
    pub requested_target: String,
    pub effective_target: String,
    pub ingress_kind: String,
    pub protocol: String,
    pub route_labels: RouteLabels,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionRecord {
    pub id: Uuid,
    pub client_peer: String,
    pub requested_target: String,
    pub effective_target: String,
    pub ingress_kind: String,
    pub protocol: String,
    pub route_labels: RouteLabels,
    pub state: SessionState,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Default)]
pub struct SessionRegistry {
    active: HashMap<Uuid, SessionRecord>,
    closed: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SessionSnapshot {
    pub active_sessions: usize,
    pub closed_sessions: u64,
    pub active_session_ids: Vec<Uuid>,
}

impl SessionRegistry {
    pub fn start_session(&mut self, meta: SessionMeta) -> Uuid {
        let now = Utc::now();
        let record = SessionRecord {
            id: Uuid::new_v4(),
            client_peer: meta.client_peer,
            requested_target: meta.requested_target,
            effective_target: meta.effective_target,
            ingress_kind: meta.ingress_kind,
            protocol: meta.protocol,
            route_labels: meta.route_labels,
            state: SessionState::New,
            created_at: now,
            updated_at: now,
        };
        let id = record.id;
        self.active.insert(id, record);
        id
    }

    pub fn set_state(&mut self, id: Uuid, state: SessionState) -> bool {
        if let Some(record) = self.active.get_mut(&id) {
            record.state = state;
            record.updated_at = Utc::now();
            true
        } else {
            false
        }
    }

    pub fn finish_session(&mut self, id: Uuid) -> bool {
        let removed = self.active.remove(&id).is_some();
        if removed {
            self.closed += 1;
        }
        removed
    }

    pub fn labels_for(&self, id: Uuid) -> Option<RouteLabels> {
        self.active.get(&id).map(|record| record.route_labels.clone())
    }

    pub fn snapshot(&self) -> SessionSnapshot {
        SessionSnapshot {
            active_sessions: self.active.len(),
            closed_sessions: self.closed,
            active_session_ids: self.active.keys().copied().collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_tracks_active_and_closed_sessions() {
        let mut registry = SessionRegistry::default();
        let id = registry.start_session(SessionMeta {
            client_peer: "127.0.0.1:1234".to_string(),
            requested_target: "127.0.0.1:9001".to_string(),
            effective_target: "127.0.0.1:9001".to_string(),
            ingress_kind: "socks_tcp".to_string(),
            protocol: "tcp".to_string(),
            route_labels: RouteLabels::new("proxy", "direct"),
        });
        assert_eq!(registry.snapshot().active_sessions, 1);
        assert!(registry.set_state(id, SessionState::Active));
        assert!(registry.finish_session(id));
        let snapshot = registry.snapshot();
        assert_eq!(snapshot.active_sessions, 0);
        assert_eq!(snapshot.closed_sessions, 1);
        assert_eq!(
            registry.labels_for(id),
            None,
            "finished sessions should not be addressable"
        );
    }
}
