// SPDX-License-Identifier: Apache-2.0
//! Descriptive results only. These values never grant permission to release a table.

/// The result of one attack over the withheld sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttackReport {
    /// Individuals the attack was run on.
    pub evaluated: usize,
    /// Individuals the attack won on.
    pub wins: usize,
}

impl AttackReport {
    /// Wins as a share of evaluated individuals.
    #[must_use]
    pub fn share(&self) -> f64 {
        if self.evaluated == 0 {
            0.0
        } else {
            self.wins as f64 / self.evaluated as f64
        }
    }
}

/// What suppression did to a table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SuppressionReport {
    /// Rows in the table before suppression.
    pub rows_before: usize,
    /// Rows dropped because their generalised quasi-identifier group held
    /// fewer than `k` distinct players.
    pub rows_dropped: usize,
    /// Groups before suppression.
    pub groups_before: usize,
    /// Groups kept (at least `k` distinct players).
    pub groups_after: usize,
}

impl SuppressionReport {
    /// The dropped rows as a share of the table.
    #[must_use]
    pub fn share_dropped(&self) -> f64 {
        if self.rows_before == 0 {
            0.0
        } else {
            self.rows_dropped as f64 / self.rows_before as f64
        }
    }
}

/// The numbers a released table passed with.
#[derive(Debug, Clone, PartialEq)]
pub struct ReleaseChecks {
    pub min_group_size: usize,
    pub min_sensitive_diversity: usize,
    pub uniqueness_share: f64,
    pub trajectory: AttackReport,
    pub sequence: AttackReport,
}

/// Descriptive report carried by an LPB release. Not proof that a release was authorized.
#[derive(Debug, Clone, PartialEq)]
pub struct ReleaseReport {
    pub suppression: SuppressionReport,
    pub checks: ReleaseChecks,
}
