// SPDX-License-Identifier: Apache-2.0
//! Versioned verification profile identity, not an evaluation authority.
use serde::{Deserialize, Serialize};

/// A versioned profile id. Bundled with the daemon; `Cargo.lock` digests
/// pin it.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(transparent)]
pub struct ProfileId(pub String);

impl ProfileId {
    pub fn new(s: impl Into<String>) -> Self {
        Self(s.into())
    }
}
