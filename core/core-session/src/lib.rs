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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionRecord {
    pub id: Uuid,
    pub protocol: String,
    pub target: String,
    pub route_decision: String,
    pub upstream: String,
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
    pub fn start_session(
        &mut self,
        protocol: impl Into<String>,
        target: impl Into<String>,
        route_decision: impl Into<String>,
        upstream: impl Into<String>,
    ) -> Uuid {
        let now = Utc::now();
        let record = SessionRecord {
            id: Uuid::new_v4(),
            protocol: protocol.into(),
            target: target.into(),
            route_decision: route_decision.into(),
            upstream: upstream.into(),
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

    pub fn labels_for(&self, id: Uuid) -> Option<(String, String)> {
        self.active
            .get(&id)
            .map(|record| (record.route_decision.clone(), record.upstream.clone()))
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
        let id = registry.start_session("tcp", "127.0.0.1:9001", "proxy", "direct");
        assert_eq!(registry.snapshot().active_sessions, 1);
        assert!(registry.set_state(id, SessionState::Active));
        assert!(registry.finish_session(id));
        let snapshot = registry.snapshot();
        assert_eq!(snapshot.active_sessions, 0);
        assert_eq!(snapshot.closed_sessions, 1);
    }
}
