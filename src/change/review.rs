//! The required-review state of a `Change`.
//!
//! This is deliberately just the state enum a `Change` carries — the full review subsystem
//! (`ReviewRun`, `ReviewFinding`, formal-verification reports) is caretaker-specific service
//! machinery that lives in caretaker, not in this shared model.

use serde::{Deserialize, Serialize};

/// The required-review state of a `Change`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ReviewState {
    #[default]
    NotRequired,
    Pending,
    Satisfied,
    ChangesRequested,
    Dismissed,
}
