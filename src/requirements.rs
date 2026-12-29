// SPDX-License-Identifier: MIT
//! Requirement revision and acceptance projection. No second store, executor, policy
//! engine or authorization bypass. Callers supply authenticated, independently
//! verified receipts from existing Telos/Caretaker/Scenario authorities, never raw
//! agent claims. Matching a digest checks identity, not a signature or legal advice.
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Domain {
    Engineering,
    Security,
    Compliance,
    Legal,
    Research,
    Ml,
    Operational,
}
impl Domain {
    pub fn name(self) -> &'static str {
        match self {
            Self::Engineering => "engineering",
            Self::Security => "security",
            Self::Compliance => "compliance",
            Self::Legal => "legal",
            Self::Research => "research",
            Self::Ml => "ml",
            Self::Operational => "operational",
        }
    }
    pub fn approval_required(self) -> bool {
        matches!(self, Self::Security | Self::Compliance | Self::Legal)
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    Scenario,
    Test,
    Benchmark,
    Deployment,
    Cedar,
    Opa,
    GoRules,
    Numscript,
    Qms,
    LegalReview,
}
impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Self::Scenario => "scenario",
            Self::Test => "test",
            Self::Benchmark => "benchmark",
            Self::Deployment => "deployment",
            Self::Cedar => "cedar",
            Self::Opa => "opa",
            Self::GoRules => "gorules",
            Self::Numscript => "numscript",
            Self::Qms => "qms",
            Self::LegalReview => "legal_review",
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Criterion {
    pub id: String,
    pub kind: Kind,
    pub assertion: String,
    /// Hash of the exact judge, policy, scenario, schema, test or reviewed source.
    pub verifier_digest: String,
    pub independent: bool,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Requirement {
    pub scope: String,
    pub id: String,
    pub revision: u64,
    pub predecessor: Option<String>,
    pub domain: Domain,
    /// Source may be chat, document, code, experiment or authoritative legal source.
    pub source_ref: String,
    pub source_digest: String,
    pub statement: String,
    pub proposer: String,
    pub reviewer: String,
    pub criteria: Vec<Criterion>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Pass,
    Fail,
    Blocked,
    Skipped,
    Unknown,
    NotApplicable,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReviewReceipt {
    pub scope: String,
    pub requirement_id: String,
    pub requirement_digest: String,
    pub reviewer: String,
    pub approved: bool,
    pub receipt_digest: String,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvidenceReceipt {
    pub scope: String,
    pub requirement_id: String,
    pub requirement_digest: String,
    pub criterion_id: String,
    pub verifier_digest: String,
    /// Exact observed source/commit/deployment/model artifact digest.
    pub subject_digest: String,
    pub evaluator: String,
    pub verdict: Verdict,
    pub receipt_digest: String,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckState {
    Pass,
    Fail,
    Missing,
    Stale,
    Conflicting,
    NeedsIndependentReview,
    Unverified,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Subject {
    pub digest: String,
    pub owner: String,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Gate {
    pub approved: bool,
    pub checks: BTreeMap<String, CheckState>,
    pub accepted: bool,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Impact {
    pub added: Vec<String>,
    pub changed: Vec<String>,
    pub removed: Vec<String>,
    pub unchanged: Vec<String>,
    pub source_changed: bool,
    pub reviewer_changed: bool,
    /// Every revision requires a fresh named review. Old results remain history.
    pub requires_new_review: bool,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaskSeed {
    pub id: String,
    pub title: String,
    pub description: String,
    pub independent_of: Option<String>,
    pub requires_approval: bool,
    pub requires_review: bool,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlanSeed {
    pub revision_digest: String,
    pub tasks: Vec<TaskSeed>,
}

fn id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
}
fn text(s: &str, max: usize) -> bool {
    !s.trim().is_empty()
        && s.len() <= max
        && !s
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\n' | '\t'))
}
fn sha(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}
fn part(h: &mut Sha256, s: &str) {
    h.update((s.len() as u64).to_be_bytes());
    h.update(s.as_bytes());
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
impl Criterion {
    fn fingerprint(&self) -> String {
        let mut h = Sha256::new();
        for p in [
            self.id.as_str(),
            self.kind.name(),
            self.assertion.as_str(),
            self.verifier_digest.as_str(),
            if self.independent { "1" } else { "0" },
        ] {
            part(&mut h, p)
        }
        hex(&h.finalize())
    }
}
impl Requirement {
    pub fn validate(&self) -> Result<(), String> {
        if !id(&self.scope)
            || !id(&self.id)
            || self.revision == 0
            || !text(&self.source_ref, 1024)
            || !sha(&self.source_digest)
            || !text(&self.statement, 4096)
            || !id(&self.proposer)
            || !id(&self.reviewer)
            || self.proposer == self.reviewer
            || self.criteria.is_empty()
            || self.criteria.len() > 40
            || match (&self.predecessor, self.revision) {
                (None, 1) => false,
                (Some(d), n) if n > 1 && sha(d) => false,
                _ => true,
            }
        {
            return Err(
                "invalid requirement identity, source, revision or named independent reviewer"
                    .into(),
            );
        }
        let mut seen = BTreeSet::new();
        for c in &self.criteria {
            if !id(&c.id)
                || !seen.insert(&c.id)
                || !text(&c.assertion, 4096)
                || !sha(&c.verifier_digest)
            {
                return Err("invalid or duplicate criterion".into());
            }
        }
        if self.domain == Domain::Legal
            && !self
                .criteria
                .iter()
                .any(|c| c.kind == Kind::LegalReview && c.independent)
        {
            return Err("legal requirement needs independent legal-review criterion".into());
        }
        Ok(())
    }
    /// Canonical identity is length-framed and order-independent for the set of criteria.
    pub fn digest(&self) -> Result<String, String> {
        self.validate()?;
        let mut h = Sha256::new();
        part(&mut h, "nexus/requirement/v1");
        for p in [
            &self.scope,
            &self.id,
            &self.revision.to_string(),
            self.predecessor.as_deref().unwrap_or(""),
            self.domain.name(),
            &self.source_ref,
            &self.source_digest,
            &self.statement,
            &self.proposer,
            &self.reviewer,
        ] {
            part(&mut h, p)
        }
        let mut cs: Vec<_> = self.criteria.iter().map(Criterion::fingerprint).collect();
        cs.sort();
        for c in cs {
            part(&mut h, &c);
        }
        Ok(hex(&h.finalize()))
    }
    /// Revisions cannot overwrite prior acceptance. A changed criterion is selected for revalidation;
    /// unchanged ones may be reviewed for evidence reuse, but their old receipts never silently pass.
    pub fn impact(&self, next: &Self) -> Result<Impact, String> {
        if next.scope != self.scope
            || next.id != self.id
            || self.revision.checked_add(1) != Some(next.revision)
            || next.predecessor.as_deref() != Some(self.digest()?.as_str())
        {
            return Err("not the next linked requirement revision".into());
        }
        next.validate()?;
        let old: BTreeMap<_, _> = self
            .criteria
            .iter()
            .map(|c| (&c.id, c.fingerprint()))
            .collect();
        let new: BTreeMap<_, _> = next
            .criteria
            .iter()
            .map(|c| (&c.id, c.fingerprint()))
            .collect();
        let added = new
            .keys()
            .filter(|id| !old.contains_key(*id))
            .map(|id| (**id).clone())
            .collect();
        let removed = old
            .keys()
            .filter(|id| !new.contains_key(*id))
            .map(|id| (**id).clone())
            .collect();
        let changed = new
            .iter()
            .filter(|(id, d)| old.get(*id).is_some_and(|o| o != *d))
            .map(|(id, _)| (*id).clone())
            .collect();
        let unchanged = new
            .iter()
            .filter(|(id, d)| old.get(*id) == Some(*d))
            .map(|(id, _)| (*id).clone())
            .collect();
        Ok(Impact {
            added,
            changed,
            removed,
            unchanged,
            source_changed: self.source_digest != next.source_digest
                || self.source_ref != next.source_ref,
            reviewer_changed: self.reviewer != next.reviewer,
            requires_new_review: true,
        })
    }
    /// Projection for existing PlanDB import/promotion; no second plan/requirement store.
    pub fn plan_seed(&self) -> Result<PlanSeed, String> {
        let rev = self.digest()?;
        let implement = format!("req-{}-implement", &rev[..16]);
        let mut ids = BTreeSet::from([implement.clone()]);
        let mut tasks = vec![TaskSeed {
            id: implement.clone(),
            title: format!("Implement {}", self.id),
            description: format!("Requirement revision {}: {}", rev, self.statement),
            independent_of: None,
            requires_approval: false,
            requires_review: true,
        }];
        for c in &self.criteria {
            let criterion_id = format!("req-{}-c-{}", &rev[..16], &c.fingerprint()[..16]);
            if !ids.insert(criterion_id.clone()) {
                return Err("plan task ID collision".into());
            }
            tasks.push(TaskSeed {
                id: criterion_id,
                title: format!("Verify {}: {}", self.id, c.id),
                description: format!(
                    "Requirement {} verifier {} ({}): {}",
                    rev,
                    c.verifier_digest,
                    c.kind.name(),
                    c.assertion
                ),
                independent_of: Some(implement.clone()),
                requires_approval: self.domain.approval_required(),
                requires_review: false,
            });
        }
        Ok(PlanSeed {
            revision_digest: rev,
            tasks,
        })
    }
    /// Only exact, current, trusted evidence can satisfy the revision. Duplicate opposing
    /// evidence is not resolved by arrival order. N/A can be proposed in a new revision;
    /// it is never silently converted into a pass.
    pub fn evaluate(
        &self,
        subjects: &BTreeMap<String, Subject>,
        reviews: &[ReviewReceipt],
        evidence: &[EvidenceReceipt],
    ) -> Result<Gate, String> {
        let digest = self.digest()?;
        let applicable_reviews: Vec<_> = reviews
            .iter()
            .filter(|r| {
                r.scope == self.scope
                    && r.requirement_id == self.id
                    && r.requirement_digest == digest
                    && r.reviewer == self.reviewer
                    && sha(&r.receipt_digest)
            })
            .collect();
        let named_reviewer_independent = self.criteria.iter().all(|c| {
            subjects
                .get(&c.id)
                .is_some_and(|s| id(&s.owner) && s.owner != self.reviewer)
        });
        let approved = named_reviewer_independent
            && !applicable_reviews.is_empty()
            && applicable_reviews.iter().all(|r| r.approved);
        let mut checks = BTreeMap::new();
        for c in &self.criteria {
            let Some(subject) = subjects
                .get(&c.id)
                .filter(|s| sha(&s.digest) && id(&s.owner))
            else {
                checks.insert(c.id.clone(), CheckState::Unverified);
                continue;
            };
            let related: Vec<_> = evidence
                .iter()
                .filter(|e| {
                    e.scope == self.scope && e.requirement_id == self.id && e.criterion_id == c.id
                })
                .collect();
            let current: Vec<_> = related
                .iter()
                .filter(|e| {
                    e.requirement_digest == digest
                        && e.verifier_digest == c.verifier_digest
                        && e.subject_digest == subject.digest
                        && sha(&e.receipt_digest)
                        && id(&e.evaluator)
                })
                .collect();
            let state = if current.is_empty() {
                if related.is_empty() {
                    CheckState::Missing
                } else {
                    CheckState::Stale
                }
            } else if current.iter().any(|e| e.verdict == Verdict::Fail) {
                if current.iter().any(|e| e.verdict == Verdict::Pass) {
                    CheckState::Conflicting
                } else {
                    CheckState::Fail
                }
            } else if current.iter().any(|e| e.verdict != Verdict::Pass) {
                CheckState::Unverified
            } else if c.independent
                && !current
                    .iter()
                    .any(|e| e.evaluator != self.proposer && e.evaluator != subject.owner)
            {
                CheckState::NeedsIndependentReview
            } else {
                CheckState::Pass
            };
            checks.insert(c.id.clone(), state);
        }
        Ok(Gate {
            accepted: approved && checks.values().all(|s| *s == CheckState::Pass),
            approved,
            checks,
        })
    }
}

/// Read-only acceptance result for a requirement linked to a scoped operational case.
/// No verified current receipt means the historical evidence cannot close the case.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaseRequirementGate {
    pub availability: crate::sre_cases::Availability,
    pub gate: Option<Gate>,
}
impl Requirement {
    /// Compute the normal requirement gate only for an exact current case revision.
    /// Source instance, case scope, history and heads must be independently resolved
    /// by the existing authorized adapter; raw browser JSON is not proof. This does
    /// not approve a requirement, grant a role, or change the work item lifecycle.
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_case_revision(
        &self,
        scope: &crate::sre_cases::CaseScope,
        source_instance: &str,
        history: &[crate::sre_cases::EvidenceRevision],
        heads: &[crate::sre_cases::RevisionHead],
        now: u64,
        max_age: u64,
        subjects: &BTreeMap<String, Subject>,
        reviews: &[ReviewReceipt],
        evidence: &[EvidenceReceipt],
    ) -> Result<CaseRequirementGate, String> {
        use crate::sre_cases::{project_revision_history, Availability, EvidenceKind, RevisionKey};
        if self.scope != scope.workspace {
            return Err("requirement is outside case workspace".into());
        }
        let digest = self.digest()?;
        let key = RevisionKey {
            kind: EvidenceKind::Requirement,
            source_instance: source_instance.into(),
            original_id: self.id.clone(),
        };
        let views = project_revision_history(scope, history, heads, now, max_age)
            .map_err(|e| format!("invalid case revision history: {e:?}"))?;
        let Some(view) = views.iter().find(|v| v.key == key) else {
            return Ok(CaseRequirementGate {
                availability: Availability::Unknown,
                gate: None,
            });
        };
        if view.availability != Availability::Current {
            return Ok(CaseRequirementGate {
                availability: view.availability,
                gate: None,
            });
        }
        let current = view
            .current
            .and_then(|i| view.history.get(i))
            .ok_or("current requirement revision missing")?;
        if current.revision != self.revision
            || hex(&current.evidence.sha256) != digest
            || current.predecessor.map(|p| hex(&p)) != self.predecessor
        {
            // Even a valid older requirement and its prior green gate are now history.
            return Ok(CaseRequirementGate {
                availability: Availability::Stale,
                gate: None,
            });
        }
        Ok(CaseRequirementGate {
            availability: Availability::Current,
            gate: Some(self.evaluate(subjects, reviews, evidence)?),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn d(c: char) -> String {
        c.to_string().repeat(64)
    }
    fn req() -> Requirement {
        Requirement {
            scope: "workspace-a".into(),
            id: "WF-INTEGRATE".into(),
            revision: 1,
            predecessor: None,
            domain: Domain::Engineering,
            source_ref: "journey:integrate".into(),
            source_digest: d('a'),
            statement: "One call contains verified setup".into(),
            proposer: "worker".into(),
            reviewer: "owner".into(),
            criteria: vec![Criterion {
                id: "packet".into(),
                kind: Kind::Scenario,
                assertion: "actual MCP one-step response".into(),
                verifier_digest: d('b'),
                independent: true,
            }],
        }
    }
    #[test]
    fn legacy_digest_vector() {
        assert_eq!(
            req().digest().unwrap(),
            "7ec1a4bfd265ba7a40ee27a011c44f2b9b6b1d5a5604fd01a94955524e313346"
        );
    }
    fn evidence(r: &Requirement, v: Verdict) -> EvidenceReceipt {
        EvidenceReceipt {
            scope: r.scope.clone(),
            requirement_id: r.id.clone(),
            requirement_digest: r.digest().unwrap(),
            criterion_id: "packet".into(),
            verifier_digest: d('b'),
            subject_digest: d('c'),
            evaluator: "reviewer".into(),
            verdict: v,
            receipt_digest: d('d'),
        }
    }
    fn review(r: &Requirement, approved: bool) -> ReviewReceipt {
        ReviewReceipt {
            scope: r.scope.clone(),
            requirement_id: r.id.clone(),
            requirement_digest: r.digest().unwrap(),
            reviewer: "owner".into(),
            approved,
            receipt_digest: d('e'),
        }
    }
    fn subjects() -> BTreeMap<String, Subject> {
        BTreeMap::from([(
            "packet".into(),
            Subject {
                digest: d('c'),
                owner: "implementer".into(),
            },
        )])
    }
    #[test]
    fn exact_review_and_evidence_pass() {
        let r = req();
        let g = r
            .evaluate(
                &subjects(),
                &[review(&r, true)],
                &[evidence(&r, Verdict::Pass)],
            )
            .unwrap();
        assert!(g.accepted);
    }
    #[test]
    fn no_empty_or_skipped_green() {
        let r = req();
        for v in [
            Verdict::Skipped,
            Verdict::Blocked,
            Verdict::Unknown,
            Verdict::NotApplicable,
            Verdict::Fail,
        ] {
            assert!(
                !r.evaluate(&subjects(), &[review(&r, true)], &[evidence(&r, v)])
                    .unwrap()
                    .accepted
            )
        }
        assert!(!r.evaluate(&subjects(), &[], &[]).unwrap().accepted);
    }
    #[test]
    fn revision_drift_invalidates_prior_receipts() {
        let r = req();
        let mut n = r.clone();
        n.revision = 2;
        n.predecessor = Some(r.digest().unwrap());
        n.statement = "New contract".into();
        let impact = r.impact(&n).unwrap();
        assert_eq!(impact.unchanged, vec!["packet"]);
        assert!(impact.requires_new_review);
        let g = n
            .evaluate(
                &subjects(),
                &[review(&r, true)],
                &[evidence(&r, Verdict::Pass)],
            )
            .unwrap();
        assert_eq!(g.checks["packet"], CheckState::Stale);
        assert!(!g.accepted);
    }
    #[test]
    fn changed_judge_source_and_criterion_selected() {
        let r = req();
        let mut n = r.clone();
        n.revision = 2;
        n.predecessor = Some(r.digest().unwrap());
        n.source_digest = d('f');
        n.criteria[0].verifier_digest = d('1');
        let i = r.impact(&n).unwrap();
        assert_eq!(i.changed, vec!["packet"]);
        assert!(i.source_changed);
        n.predecessor = Some(d('0'));
        assert!(r.impact(&n).is_err());
    }
    #[test]
    fn stale_subject_and_wrong_verifier_do_not_pass() {
        let r = req();
        let mut e = evidence(&r, Verdict::Pass);
        e.subject_digest = d('9');
        assert_eq!(
            r.evaluate(&subjects(), &[review(&r, true)], &[e])
                .unwrap()
                .checks["packet"],
            CheckState::Stale
        );
        let mut e = evidence(&r, Verdict::Pass);
        e.verifier_digest = d('9');
        assert_eq!(
            r.evaluate(&subjects(), &[review(&r, true)], &[e])
                .unwrap()
                .checks["packet"],
            CheckState::Stale
        );
    }
    #[test]
    fn independent_and_conflicting_receipts_fail_closed() {
        let r = req();
        let mut e = evidence(&r, Verdict::Pass);
        e.evaluator = "implementer".into();
        assert_eq!(
            r.evaluate(&subjects(), &[review(&r, true)], &[e])
                .unwrap()
                .checks["packet"],
            CheckState::NeedsIndependentReview
        );
        let fail = evidence(&r, Verdict::Fail);
        let good = evidence(&r, Verdict::Pass);
        assert_eq!(
            r.evaluate(&subjects(), &[review(&r, true)], &[good, fail])
                .unwrap()
                .checks["packet"],
            CheckState::Conflicting
        );
    }
    #[test]
    fn named_review_and_legal_criterion_are_required() {
        let mut r = req();
        r.reviewer = "worker".into();
        assert!(r.validate().is_err());
        r = req();
        r.domain = Domain::Legal;
        assert!(r.validate().is_err());
        r.criteria[0].kind = Kind::LegalReview;
        assert!(r.validate().is_ok());
    }
    #[test]
    fn proposal_makes_independent_review_task_not_duplicate_store() {
        let r = req();
        let p = r.plan_seed().unwrap();
        assert_eq!(p.tasks.len(), 2);
        assert!(p.tasks[0].requires_review);
        assert_eq!(
            p.tasks[1].independent_of.as_deref(),
            Some(p.tasks[0].id.as_str())
        );
    }
    #[test]
    fn wrong_tenant_receipt_never_closes() {
        let r = req();
        let mut e = evidence(&r, Verdict::Pass);
        e.scope = "other-workspace".into();
        let g = r.evaluate(&subjects(), &[review(&r, true)], &[e]).unwrap();
        assert_eq!(g.checks["packet"], CheckState::Missing);
        assert!(!g.accepted);
    }
    #[test]
    fn reviewer_cannot_approve_own_subject() {
        let r = req();
        let mut s = subjects();
        s.get_mut("packet").unwrap().owner = r.reviewer.clone();
        let g = r
            .evaluate(&s, &[review(&r, true)], &[evidence(&r, Verdict::Pass)])
            .unwrap();
        assert!(!g.accepted);
        assert!(!g.approved);
    }
    #[test]
    fn rejected_review_and_invalid_receipt_never_green() {
        let r = req();
        let mut bad = review(&r, true);
        bad.receipt_digest = "not-a-hash".into();
        assert!(
            !r.evaluate(&subjects(), &[bad], &[evidence(&r, Verdict::Pass)])
                .unwrap()
                .accepted
        );
        assert!(
            !r.evaluate(
                &subjects(),
                &[review(&r, true), review(&r, false)],
                &[evidence(&r, Verdict::Pass)]
            )
            .unwrap()
            .accepted
        );
    }
    #[test]
    fn independent_proposer_and_missing_subject_never_green() {
        let r = req();
        let mut e = evidence(&r, Verdict::Pass);
        e.evaluator = r.proposer.clone();
        assert_eq!(
            r.evaluate(&subjects(), &[review(&r, true)], &[e])
                .unwrap()
                .checks["packet"],
            CheckState::NeedsIndependentReview
        );
        assert_eq!(
            r.evaluate(
                &BTreeMap::new(),
                &[review(&r, true)],
                &[evidence(&r, Verdict::Pass)]
            )
            .unwrap()
            .checks["packet"],
            CheckState::Unverified
        );
    }
    #[test]
    fn maximum_ids_and_descriptions_are_bounded() {
        let mut r = req();
        r.id = "R".repeat(64);
        r.criteria.clear();
        r.statement = "s".repeat(4096);
        for i in 0..40 {
            r.criteria.push(Criterion {
                id: format!("{:064}", i),
                kind: Kind::Test,
                assertion: "x".repeat(4096),
                verifier_digest: d('b'),
                independent: true,
            });
        }
        let p = r.plan_seed().unwrap();
        assert_eq!(p.tasks.len(), 41);
        assert!(p
            .tasks
            .iter()
            .all(|t| id(&t.id) && t.description.len() <= 16384));
        assert_eq!(
            p.tasks.iter().map(|t| &t.id).collect::<BTreeSet<_>>().len(),
            41
        );
    }
    #[test]
    fn canonical_order_and_duplicate_rejected() {
        let mut r = req();
        let c = Criterion {
            id: "second".into(),
            kind: Kind::Benchmark,
            assertion: "paired".into(),
            verifier_digest: d('1'),
            independent: false,
        };
        r.criteria.push(c);
        let d = r.digest().unwrap();
        r.criteria.reverse();
        assert_eq!(d, r.digest().unwrap());
        r.criteria.push(r.criteria[0].clone());
        assert!(r.digest().is_err());
    }

    fn case_scope() -> crate::sre_cases::CaseScope {
        crate::sre_cases::CaseScope {
            workspace: "workspace-a".into(),
            project: "project".into(),
            wachd_instance: "wachd".into(),
            team: "11111111-1111-1111-1111-111111111111".into(),
            incident: "22222222-2222-2222-2222-222222222222".into(),
        }
    }
    fn bytes(hex: &str) -> [u8; 32] {
        let mut b = [0; 32];
        for (i, p) in hex.as_bytes().as_chunks::<2>().0.iter().enumerate() {
            b[i] = u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap();
        }
        b
    }
    fn case_revision(r: &Requirement) -> crate::sre_cases::EvidenceRevision {
        use crate::sre_cases::*;
        EvidenceRevision {
            evidence: EvidenceRef {
                scope: case_scope(),
                kind: EvidenceKind::Requirement,
                source_instance: "requirements".into(),
                original_id: r.id.clone(),
                observed_at: 100 + r.revision,
                sha256: bytes(&r.digest().unwrap()),
            },
            revision: r.revision,
            predecessor: r.predecessor.as_deref().map(bytes),
        }
    }
    fn case_head(r: &crate::sre_cases::EvidenceRevision) -> crate::sre_cases::RevisionHead {
        use crate::sre_cases::*;
        RevisionHead {
            captured_at: 105,
            scope: r.evidence.scope.clone(),
            key: RevisionKey {
                kind: r.evidence.kind,
                source_instance: r.evidence.source_instance.clone(),
                original_id: r.evidence.original_id.clone(),
            },
            revision: r.revision,
            sha256: r.evidence.sha256,
        }
    }
    #[test]
    fn case_requirement_current_revision_only_and_old_green_cannot_close() {
        use crate::sre_cases::Availability;
        let r = req();
        let a = case_revision(&r);
        let h = case_head(&a);
        let g = r
            .evaluate_case_revision(
                &case_scope(),
                "requirements",
                std::slice::from_ref(&a),
                &[h],
                105,
                5,
                &subjects(),
                &[review(&r, true)],
                &[evidence(&r, Verdict::Pass)],
            )
            .unwrap();
        assert!(g.gate.unwrap().accepted);
        let mut next = r.clone();
        next.revision = 2;
        next.predecessor = Some(r.digest().unwrap());
        next.source_digest = d('f');
        let b = case_revision(&next);
        let h = case_head(&b);
        let g = r
            .evaluate_case_revision(
                &case_scope(),
                "requirements",
                &[a.clone(), b.clone()],
                std::slice::from_ref(&h),
                105,
                5,
                &subjects(),
                &[review(&r, true)],
                &[evidence(&r, Verdict::Pass)],
            )
            .unwrap();
        assert_eq!(g.availability, Availability::Stale);
        assert_eq!(g.gate, None);
        let g = next
            .evaluate_case_revision(
                &case_scope(),
                "requirements",
                &[a, b],
                &[h],
                105,
                5,
                &subjects(),
                &[review(&r, true)],
                &[evidence(&r, Verdict::Pass)],
            )
            .unwrap();
        assert_eq!(g.availability, Availability::Current);
        let gate = g.gate.unwrap();
        assert_eq!(gate.checks["packet"], CheckState::Stale);
        assert!(!gate.accepted);
    }
    #[test]
    fn revised_policy_kinds_never_reuse_old_green() {
        use crate::sre_cases::Availability;
        for kind in [
            Kind::Cedar,
            Kind::Opa,
            Kind::GoRules,
            Kind::Numscript,
            Kind::Qms,
            Kind::LegalReview,
        ] {
            let mut r = req();
            r.domain = if kind == Kind::LegalReview {
                Domain::Legal
            } else {
                Domain::Compliance
            };
            r.criteria[0].kind = kind;
            let a = case_revision(&r);
            let mut next = r.clone();
            next.revision = 2;
            next.predecessor = Some(r.digest().unwrap());
            next.criteria[0].verifier_digest = d('9');
            let b = case_revision(&next);
            let h = case_head(&b);
            let g = next
                .evaluate_case_revision(
                    &case_scope(),
                    "requirements",
                    &[a, b],
                    &[h],
                    105,
                    5,
                    &subjects(),
                    &[review(&r, true)],
                    &[evidence(&r, Verdict::Pass)],
                )
                .unwrap();
            assert_eq!(g.availability, Availability::Current);
            let gate = g.gate.unwrap();
            assert_eq!(gate.checks["packet"], CheckState::Stale);
            assert!(!gate.accepted);
        }
    }
    #[test]
    fn case_head_missing_foreign_or_wrong_source_never_accepts() {
        use crate::sre_cases::Availability;
        let r = req();
        let a = case_revision(&r);
        let h = case_head(&a);
        let g = r
            .evaluate_case_revision(
                &case_scope(),
                "requirements",
                std::slice::from_ref(&a),
                &[],
                105,
                5,
                &subjects(),
                &[review(&r, true)],
                &[evidence(&r, Verdict::Pass)],
            )
            .unwrap();
        assert_eq!(g.availability, Availability::Unknown);
        assert_eq!(g.gate, None);
        let g = r
            .evaluate_case_revision(
                &case_scope(),
                "other",
                std::slice::from_ref(&a),
                std::slice::from_ref(&h),
                105,
                5,
                &subjects(),
                &[review(&r, true)],
                &[evidence(&r, Verdict::Pass)],
            )
            .unwrap();
        assert_eq!(g.gate, None);
        let mut foreign = case_scope();
        foreign.workspace = "other".into();
        assert!(r
            .evaluate_case_revision(
                &foreign,
                "requirements",
                &[a],
                &[h],
                105,
                5,
                &subjects(),
                &[],
                &[]
            )
            .is_err());
    }
}
