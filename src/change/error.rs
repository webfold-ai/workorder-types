//! Domain-level errors for the `change` module.

use thiserror::Error;

#[derive(Debug, Error)]
pub enum DomainError {
    #[error("invalid `{kind}` id: {value}")]
    InvalidId { kind: &'static str, value: String },

    #[error("invalid SHA: {0}")]
    InvalidSha(String),

    #[error("invalid branch name: {0}")]
    InvalidBranch(String),

    #[error("invalid digest: {0}")]
    InvalidDigest(String),

    #[error("invariant violated: {0}")]
    Invariant(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn message_includes_value() {
        let err = DomainError::InvalidId {
            kind: "ChangeId",
            value: "nope".to_owned(),
        };
        let msg = err.to_string();
        assert!(msg.contains("ChangeId"));
        assert!(msg.contains("nope"));
    }
}
