//! The lifecycle state machine of a `Change` aggregate.

use serde::{Deserialize, Serialize};

/// The lifecycle of a `Change` aggregate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LifecycleState {
    Draft,
    Open,
    Closed,
    Merged,
    Superseded,
    Reverted,
}

impl Default for LifecycleState {
    fn default() -> Self {
        Self::Draft
    }
}
