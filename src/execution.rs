// SPDX-License-Identifier: MIT
//! Execution attempt and transition observations, projected from Nexus's durable task claims.
//! These records describe an attempt. They do not create a lease, authenticate an executor,
//! verify a receipt or authorize an action. Claim fencing and WAL transactions remain in Nexus.

use serde::{Deserialize, Deserializer, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AttemptState {
    Accepted,
    Running,
    Unknown,
    Expired,
    Completed,
    Failed,
}

impl AttemptState {
    /// Unrecognized source states remain unobservable, never reported as running.
    pub fn from_wire(value: &str) -> Self {
        Self::parse_known(value).unwrap_or(Self::Unknown)
    }

    /// Parse only the recognized protocol vocabulary. Authority and lease adapters use
    /// this to distinguish a legitimate `unknown` observation from malformed source state.
    pub fn parse_known(value: &str) -> Option<Self> {
        match value {
            "accepted" => Some(Self::Accepted),
            "running" => Some(Self::Running),
            "unknown" => Some(Self::Unknown),
            "expired" => Some(Self::Expired),
            "completed" => Some(Self::Completed),
            "failed" => Some(Self::Failed),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::Running => "running",
            Self::Unknown => "unknown",
            Self::Expired => "expired",
            Self::Completed => "completed",
            Self::Failed => "failed",
        }
    }

    /// A current unknown executor still holds its existing lease until its deadline.
    /// This predicate does not grant a lease or prove that execution has begun.
    pub fn holds_lease(self) -> bool {
        matches!(self, Self::Accepted | Self::Running | Self::Unknown)
    }
}

impl<'de> Deserialize<'de> for AttemptState {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        Ok(Self::from_wire(&value))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionAttempt {
    pub task_id: String,
    pub workspace_id: String,
    /// Fencing identity of this specific attempt, distinct from the task's identity.
    pub attempt_id: String,
    pub generation: i64,
    pub claimant_id: String,
    pub claimant_session_id: String,
    pub executor: String,
    pub state: AttemptState,
    pub reason_code: String,
    /// Absolute deadline from the authoritative service clock; restart does not reset it.
    pub expires_at_ms: i64,
    pub first_action: String,
    /// Unverified opaque reference. The owning service validates the actual receipt.
    pub result_receipt: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionEvent {
    pub id: String,
    pub task_id: String,
    pub attempt_id: String,
    pub generation: i64,
    pub actor_id: String,
    pub state: AttemptState,
    pub reason_code: String,
    /// Unverified opaque reference, not a signed receipt or proof of execution.
    pub receipt: String,
    pub at_ms: i64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unfamiliar_state_never_becomes_running_or_complete() {
        for state in ["unknown", "", "RUNNING", "new-provider-state"] {
            assert_eq!(AttemptState::from_wire(state), AttemptState::Unknown);
            let parsed: AttemptState = serde_json::from_value(serde_json::json!(state)).unwrap();
            assert_eq!(parsed, AttemptState::Unknown);
            assert!(parsed.holds_lease());
        }
        for state in [
            AttemptState::Expired,
            AttemptState::Completed,
            AttemptState::Failed,
        ] {
            assert!(!state.holds_lease());
        }
    }

    #[test]
    fn authority_parser_distinguishes_known_unknown_from_malformed_state() {
        assert_eq!(
            AttemptState::parse_known("unknown"),
            Some(AttemptState::Unknown)
        );
        for malformed in ["", "UNKNOWN", "RUNNING", "new-provider-state"] {
            assert_eq!(AttemptState::parse_known(malformed), None);
            assert!(!AttemptState::parse_known(malformed).is_some_and(AttemptState::holds_lease));
        }
        for state in [
            AttemptState::Accepted,
            AttemptState::Running,
            AttemptState::Unknown,
            AttemptState::Expired,
            AttemptState::Completed,
            AttemptState::Failed,
        ] {
            assert_eq!(AttemptState::parse_known(state.as_str()), Some(state));
        }
    }

    #[test]
    fn attempt_identity_fencing_deadline_and_receipt_reference_round_trip() {
        let attempt = ExecutionAttempt {
            task_id: "task-1".into(),
            workspace_id: "workspace-1".into(),
            attempt_id: "attempt-2".into(),
            generation: 7,
            claimant_id: "actor-1".into(),
            claimant_session_id: "session-1".into(),
            executor: "worker-1".into(),
            state: AttemptState::Accepted,
            reason_code: "ACCEPTED".into(),
            expires_at_ms: 1_798_500_000_123,
            first_action: String::new(),
            result_receipt: "receipt://unverified-reference".into(),
        };
        let parsed: ExecutionAttempt =
            serde_json::from_str(&serde_json::to_string(&attempt).unwrap()).unwrap();
        assert_eq!(attempt, parsed);
        assert_ne!(parsed.task_id, parsed.attempt_id);
        assert_ne!(parsed.state, AttemptState::Running);
        let event = ExecutionEvent {
            id: "event-1".into(),
            task_id: parsed.task_id,
            attempt_id: parsed.attempt_id,
            generation: parsed.generation,
            actor_id: parsed.claimant_id,
            state: AttemptState::Unknown,
            reason_code: "EXECUTOR_UNOBSERVABLE".into(),
            receipt: parsed.result_receipt,
            at_ms: 1_798_500_000_000,
        };
        assert_eq!(
            event,
            serde_json::from_value(serde_json::to_value(&event).unwrap()).unwrap()
        );
    }
}
