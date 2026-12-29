//! The canonical `Change` aggregate — a PR/MR governance object.
//!
//! *The* primary object a merge-queue/policy-gate service owns. Everything else — PRs, MRs,
//! branch protection rules, automerge status — is either a projection of this object or a
//! recorded fact about it.
//!
//! Originated in caretaker's `caretaker-domain` crate. Consolidated here, minus the parts of that
//! crate that are caretaker's own service machinery rather than the `Change` shape itself
//! (event envelopes, evidence attestation, authorization rules, redaction — those stay in
//! caretaker). `identifier` here is also trimmed to just the ids `Change` uses (`ChangeId`,
//! `TenantId`, `RepositoryId`, `PlanId`) — the rest (`EventId`, `EvidenceId`, `ReviewRunId`, …)
//! belong to caretaker's event/evidence/review subsystems, not this shared model.
//!
//! ## Mutable vs immutable
//!
//! The immutable fields are: canonical repository id, patch id, source policy digest, source
//! profile digest. The mutable bindings are: native change id (rebound on recreation), labels
//! (additive), and `revision` (monotonic counter).

pub mod dependency;
pub mod digest;
pub mod error;
pub mod forge_kind;
pub mod identifier;
pub mod lifecycle;
pub mod policy;
pub mod profile;
pub mod queue;
pub mod review;

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

pub use dependency::{ChangeDependency, DependencyKind, RequiredDependencyState};
pub use digest::{Digest, DigestAlgorithm};
pub use error::DomainError;
pub use forge_kind::ProviderKind;
pub use identifier::{BranchName, ChangeId, GitSha, PlanId, RepositoryId, TenantId};
pub use lifecycle::LifecycleState;
pub use policy::{Exception, ExceptionExpiry, PolicyDecision, PolicyState, PolicySummary};
pub use profile::ProfileId;
pub use queue::{MergeMethod, QueueState};
pub use review::ReviewState;

/// Why a `Change` exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    /// A maintenance PR created by the service (dependency bump,
    /// toolchain update, security remediation).
    MaintenanceDependencyUpdate,
    /// A `release-plz` / `cargo-release`-style release PR that bumps
    /// versions and tags.
    ReleaseBump,
    /// A bot-authored PR for *standardisation* — adding `rust-toolchain.toml`,
    /// `deny.toml`, `CODEOWNERS`, etc.
    Standardisation,
    /// A change submitted by a human but routed through the lifecycle
    /// engine (e.g., a developer workflow PR lifted into the queue).
    HumanAuthored,
    /// Anything not anticipated — see `metadata.rationale`.
    AdHoc,
}

/// The originator of a `Change`. Pinned at creation time; it does not
/// change across the lifetime of the aggregate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeOrigin {
    MaintenanceBot,
    SecurityBot,
    ReleaseBot,
    StandardisationBot,
    Human,
    AgentProposal,
}

/// A pointer to a forge-side identifier that *binds* to this aggregate.
/// The native id can be replaced (e.g., if a PR is recreated on a fresh
/// branch after a force-push).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeChangeRef {
    pub provider: ProviderKind,
    pub instance: String,
    pub native_id: String,
    pub web_url: String,
}

/// A forge-side repository reference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepositoryRef {
    pub id: RepositoryId,
    pub provider: ProviderKind,
    /// Configured forge instance / webhook installation key.
    pub instance: String,
    /// Provider-native repository locator (owner/name or project path).
    /// Adapters treat this as an identifier and encode it before requests.
    pub native_id: String,
    pub canonical_uri: String,
    pub default_branch: BranchName,
}

/// A pointer to the forge instance — which `ProviderKind`, which instance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderRef {
    pub kind: ProviderKind,
    pub instance: String,
}

/// The source side of a change — branch + head SHA. `is_fork` matters for
/// provenance and CI trust.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceRevision {
    pub branch: BranchName,
    pub head_sha: GitSha,
    pub is_fork: bool,
    pub trusted: bool,
}

/// The target side of a change — base SHA observed *at this evaluation*.
/// The base SHA advances continuously; each move invalidates prior
/// candidate merge results.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetRevision {
    pub branch: BranchName,
    pub base_sha: GitSha,
}

/// The merge-side state. Combines the choice of merge method with the
/// outcome of the most recent merge attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeState {
    pub state: QueueState,
    pub method: MergeMethod,
    pub candidate_sha: Option<GitSha>,
    pub last_attempt_at: Option<DateTime<Utc>>,
    pub last_error: Option<String>,
}

impl Default for MergeState {
    fn default() -> Self {
        Self {
            state: QueueState::NotQueued,
            method: MergeMethod::Squash,
            candidate_sha: None,
            last_attempt_at: None,
            last_error: None,
        }
    }
}

/// Free-form metadata that does not warrant its own domain enum.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ChangeMetadata {
    pub plan_id: Option<PlanId>,
    pub policy_revision: Option<Digest>,
    #[serde(default)]
    pub profile_id: Option<ProfileId>,
    pub rationale: Option<String>,
    pub base_sha_at_open: Option<GitSha>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Change {
    pub id: ChangeId,
    pub tenant_id: TenantId,

    pub repository: RepositoryRef,
    pub provider: ProviderRef,

    pub native: NativeChangeRef,
    pub kind: ChangeKind,
    pub origin: ChangeOrigin,

    pub source: SourceRevision,
    pub target: TargetRevision,

    pub author_principal: String,
    pub lifecycle: LifecycleState,

    pub merge: MergeState,
    pub review: ReviewState,
    pub policy: PolicyState,

    pub dependencies: Vec<ChangeDependency>,
    pub labels: BTreeSet<String>,
    pub metadata: ChangeMetadata,

    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub revision: u64,
}

impl Change {
    pub fn is_open(&self) -> bool {
        matches!(self.lifecycle, LifecycleState::Open)
    }

    pub fn is_maintenance(&self) -> bool {
        matches!(
            self.origin,
            ChangeOrigin::MaintenanceBot | ChangeOrigin::SecurityBot
        )
    }

    pub fn is_ready_for_merge(&self) -> bool {
        matches!(self.merge.state, QueueState::MergeAuthorized)
            && matches!(
                self.review,
                ReviewState::Satisfied | ReviewState::NotRequired
            )
            && matches!(
                self.policy.decision,
                PolicyDecision::Allow | PolicyDecision::ExceptionGranted
            )
    }

    #[cfg(feature = "native")]
    pub fn label(&mut self, label: impl Into<String>) {
        self.label_at(label, Utc::now());
    }

    /// Label a change using the owning service's clock.
    pub fn label_at(&mut self, label: impl Into<String>, timestamp: DateTime<Utc>) {
        self.labels.insert(label.into());
        self.touch_at(timestamp);
    }

    #[cfg(feature = "native")]
    pub fn unlabel(&mut self, label: &str) {
        self.unlabel_at(label, Utc::now());
    }

    /// Remove a label using the owning service's clock.
    pub fn unlabel_at(&mut self, label: &str, timestamp: DateTime<Utc>) {
        if self.labels.remove(label) {
            self.touch_at(timestamp);
        }
    }

    #[cfg(feature = "native")]
    pub fn touch(&mut self) {
        self.touch_at(Utc::now());
    }

    /// Update revision and timestamp using the owning service's clock.
    pub fn touch_at(&mut self, timestamp: DateTime<Utc>) {
        self.updated_at = timestamp;
        self.revision = self.revision.saturating_add(1);
    }
}

#[cfg(all(test, feature = "native"))]
mod tests {
    use super::*;

    #[test]
    fn legacy_metadata_and_profile_round_trip() {
        let old = serde_json::json!({"plan_id":null,"policy_revision":null,"rationale":null,"base_sha_at_open":null});
        let mut metadata: ChangeMetadata = serde_json::from_value(old).unwrap();
        assert!(metadata.profile_id.is_none());
        metadata.profile_id = Some(ProfileId::new("verify-v1"));
        let encoded = serde_json::to_value(&metadata).unwrap();
        assert_eq!(encoded["profile_id"], "verify-v1");
        assert_eq!(
            serde_json::from_value::<ChangeMetadata>(encoded).unwrap(),
            metadata
        );
    }

    #[test]
    fn labels_are_idempotent() {
        let mut c = make_fake();
        c.label("dependencies");
        c.label("dependencies");
        c.label("risk-low");
        assert_eq!(c.labels.len(), 2);
    }

    #[test]
    fn touch_increments_revision() {
        let mut c = make_fake();
        let r = c.revision;
        c.touch();
        assert!(c.revision > r);
    }

    fn make_fake() -> Change {
        Change {
            id: ChangeId::generate(),
            tenant_id: TenantId::generate(),
            repository: RepositoryRef {
                id: RepositoryId::generate(),
                provider: ProviderKind::Gitea,
                instance: "https://gitea.example".to_owned(),
                native_id: "platform/telemetry-agent".to_owned(),
                canonical_uri: "git+https://gitea.example/platform/telemetry-agent.git".to_owned(),
                default_branch: BranchName::new("main"),
            },
            provider: ProviderRef {
                kind: ProviderKind::Gitea,
                instance: "https://gitea.example".to_owned(),
            },
            native: NativeChangeRef {
                provider: ProviderKind::Gitea,
                instance: "https://gitea.example".to_owned(),
                native_id: "1842".to_owned(),
                web_url: "https://gitea.example/platform/telemetry-agent/-/merge_requests/1842"
                    .to_owned(),
            },
            kind: ChangeKind::MaintenanceDependencyUpdate,
            origin: ChangeOrigin::MaintenanceBot,
            source: SourceRevision {
                branch: BranchName::new("maint/cargo/serde-1.0.220"),
                head_sha: GitSha::new("4fe2b0c"),
                is_fork: false,
                trusted: true,
            },
            target: TargetRevision {
                branch: BranchName::new("main"),
                base_sha: GitSha::new("3c5e8ca"),
            },
            author_principal: "service://maintenance-planner".to_owned(),
            lifecycle: LifecycleState::Open,
            merge: MergeState::default(),
            review: ReviewState::Pending,
            policy: PolicyState::default(),
            dependencies: Vec::new(),
            labels: BTreeSet::new(),
            metadata: ChangeMetadata {
                plan_id: Some(PlanId::generate()),
                ..Default::default()
            },
            created_at: Utc::now(),
            updated_at: Utc::now(),
            revision: 0,
        }
    }
}
