//! The lifecycle state machine of a `Change` aggregate.

use serde::{Deserialize, Serialize};

/// The lifecycle of a `Change` aggregate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LifecycleState {
    #[default]
    Draft,
    Open,
    Closed,
    Merged,
    Superseded,
    Reverted,
}
