// SPDX-License-Identifier: MIT
//! Read-only SRE case projection. No database, upstream client, or HTTP route.
//! A future authenticated adapter must resolve Nexus workspace/project and Wachd team membership,
//! then authorize each referenced Nexus/evidence object before constructing these inputs.
//! This module checks correlation, not identity: it must never receive raw browser JSON.

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaseScope {
    pub workspace: String,
    pub project: String,
    pub wachd_instance: String,
    pub team: String,
    pub incident: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IncidentStatus {
    Open,
    Acknowledged,
    Resolved,
    Snoozed,
    Unknown,
}
impl IncidentStatus {
    pub fn from_wachd(raw: &str) -> Self {
        match raw {
            "open" => Self::Open,
            "acknowledged" => Self::Acknowledged,
            "resolved" => Self::Resolved,
            "snoozed" => Self::Snoozed,
            _ => Self::Unknown,
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Unknown,
}
impl Severity {
    pub fn from_wachd(raw: &str) -> Self {
        match raw {
            "critical" => Self::Critical,
            "high" => Self::High,
            "medium" => Self::Medium,
            "low" => Self::Low,
            _ => Self::Unknown,
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum EvidenceKind {
    Alert,
    NetBoxChange,
    ServiceNode,
    Metric,
    Log,
    Commit,
    Trace,
    Run,
    Requirement,
    Task,
    RunbookVersion,
}

/// An independently authorized object identity, not a URL, raw alert, or diagnostic payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvidenceRef {
    pub scope: CaseScope,
    pub kind: EvidenceKind,
    /// Stable configured source-instance namespace, not a request/group ID.
    pub source_instance: String,
    pub original_id: String,
    pub observed_at: u64,
    pub sha256: [u8; 32],
}

/// Receipt digest identifies the exact sanitized Wachd source capture.
/// The capture time is separate from incident's last-updated and fired time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IncidentReceipt {
    pub scope: CaseScope,
    pub status: IncidentStatus,
    pub severity: Severity,
    pub captured_at: u64,
    pub fired_at: u64,
    pub updated_at: u64,
    pub sha256: [u8; 32],
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Availability {
    Current,
    Stale,
    Unknown,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaseView {
    pub scope: CaseScope,
    pub availability: Availability,
    /// Observed upstream state, never the authoritative WorkItem lifecycle.
    /// Present only when the receipt is current and lifecycle vocabulary is known.
    pub current_upstream_status: Option<IncidentStatus>,
    pub last_known: Option<IncidentReceipt>,
    pub evidence: Vec<EvidenceRef>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProjectionError {
    InvalidScope,
    ForeignScope,
    InvalidReceipt,
    InvalidEvidence,
    ConflictingEvidence,
    Limit,
}

fn valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}
fn valid_uuid(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
            }
        })
        && s.bytes().any(|b| b != b'0' && b != b'-')
}
fn valid_scope(s: &CaseScope) -> bool {
    valid_id(&s.workspace)
        && valid_id(&s.project)
        && valid_id(&s.wachd_instance)
        && valid_uuid(&s.team)
        && valid_uuid(&s.incident)
}

/// Pure projection of an authorized exact case. Never converts missing/stale to "resolved".
/// A caller must have independently checked every input against its source authority.
pub fn project(
    scope: &CaseScope,
    receipt: Option<&IncidentReceipt>,
    evidence: &[EvidenceRef],
    now: u64,
    max_age: u64,
) -> Result<CaseView, ProjectionError> {
    if !valid_scope(scope) {
        return Err(ProjectionError::InvalidScope);
    }
    if evidence.len() > 256 || max_age == 0 || now == 0 {
        return Err(ProjectionError::Limit);
    }
    if let Some(r) = receipt {
        if &r.scope != scope {
            return Err(ProjectionError::ForeignScope);
        }
        if r.fired_at == 0
            || r.fired_at > r.updated_at
            || r.updated_at > r.captured_at
            || r.captured_at > now
            || r.sha256 == [0; 32]
        {
            return Err(ProjectionError::InvalidReceipt);
        }
    }
    let mut unique = std::collections::BTreeMap::new();
    for e in evidence {
        if &e.scope != scope {
            return Err(ProjectionError::ForeignScope);
        }
        if !valid_id(&e.original_id)
            || !valid_id(&e.source_instance)
            || e.observed_at == 0
            || e.observed_at > now
            || e.sha256 == [0; 32]
        {
            return Err(ProjectionError::InvalidEvidence);
        }
        let key = (e.source_instance.clone(), e.original_id.clone());
        if let Some(previous) = unique.insert(key, e.clone()) {
            if previous != *e {
                return Err(ProjectionError::ConflictingEvidence);
            }
        }
    }
    let availability = match receipt {
        None => Availability::Unknown,
        Some(r) if now - r.captured_at > max_age => Availability::Stale,
        Some(r) if r.status == IncidentStatus::Unknown => Availability::Unknown,
        Some(_) => Availability::Current,
    };
    Ok(CaseView {
        scope: scope.clone(),
        availability,
        current_upstream_status: if availability == Availability::Current {
            receipt.map(|r| r.status)
        } else {
            None
        },
        last_known: receipt.cloned(),
        evidence: unique.into_values().collect(),
    })
}

// A revisioned object is not an immutable observation/event. Keep separate from project()
// so callers cannot accidentally reinterpret an alert or NetBox change as a mutable object.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct RevisionKey {
    pub kind: EvidenceKind,
    pub source_instance: String,
    pub original_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvidenceRevision {
    pub evidence: EvidenceRef,
    pub revision: u64,
    /// Digest of the preceding version, not its observation or retrieval timestamp.
    pub predecessor: Option<[u8; 32]>,
}

/// An authorized source lookup of the exact current object version, not a caller assertion.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevisionHead {
    /// Time of independently authorized source lookup, not object revision time.
    pub captured_at: u64,
    pub scope: CaseScope,
    pub key: RevisionKey,
    pub revision: u64,
    pub sha256: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevisionView {
    pub key: RevisionKey,
    /// Ascending contiguous immutable history; exact duplicates coalesced.
    pub history: Vec<EvidenceRevision>,
    /// The index of the version independently confirmed by the current source lookup.
    /// None means not confirmed: never inferred from the most recently recorded row.
    pub current: Option<usize>,
    pub availability: Availability,
}

fn revision_key(e: &EvidenceRef) -> RevisionKey {
    RevisionKey {
        kind: e.kind,
        source_instance: e.source_instance.clone(),
        original_id: e.original_id.clone(),
    }
}

fn revision_kind(kind: EvidenceKind) -> bool {
    matches!(
        kind,
        EvidenceKind::Requirement | EvidenceKind::RunbookVersion
    )
}

/// Same-case version history for independently authorized requirement/runbook objects.
/// Does not read or write a store, attest a source, approve a revision, or infer a graph fact.
/// The caller must resolve exact scope and verify retained bytes and source head before calling;
/// an unavailable head is represented by absence, not by the latest cached version.
/// Unlike project(), this explicitly admits an immutable predecessor-linked revision chain.
pub fn project_revision_history(
    scope: &CaseScope,
    revisions: &[EvidenceRevision],
    heads: &[RevisionHead],
    now: u64,
    max_age: u64,
) -> Result<Vec<RevisionView>, ProjectionError> {
    use std::collections::BTreeMap;
    if !valid_scope(scope) {
        return Err(ProjectionError::InvalidScope);
    }
    if now == 0 || max_age == 0 || revisions.len() > 256 || heads.len() > 256 {
        return Err(ProjectionError::Limit);
    }
    let mut groups: BTreeMap<RevisionKey, BTreeMap<u64, EvidenceRevision>> = BTreeMap::new();
    let mut origin_kinds = BTreeMap::new();
    for r in revisions {
        let e = &r.evidence;
        if &e.scope != scope {
            return Err(ProjectionError::ForeignScope);
        }
        if !revision_kind(e.kind)
            || !valid_id(&e.source_instance)
            || !valid_id(&e.original_id)
            || e.observed_at == 0
            || e.observed_at > now
            || e.sha256 == [0; 32]
            || r.revision == 0
            || (r.revision == 1 && r.predecessor.is_some())
            || (r.revision > 1 && r.predecessor.is_none_or(|p| p == [0; 32]))
        {
            return Err(ProjectionError::InvalidEvidence);
        }
        if origin_kinds
            .insert((e.source_instance.clone(), e.original_id.clone()), e.kind)
            .is_some_and(|kind| kind != e.kind)
        {
            return Err(ProjectionError::ConflictingEvidence);
        }
        let versions = groups.entry(revision_key(e)).or_default();
        if let Some(previous) = versions.get(&r.revision) {
            if previous != r {
                return Err(ProjectionError::ConflictingEvidence);
            }
        } else {
            versions.insert(r.revision, r.clone());
        }
    }
    let mut known = BTreeMap::new();
    for h in heads {
        if &h.scope != scope {
            return Err(ProjectionError::ForeignScope);
        }
        if !revision_kind(h.key.kind)
            || !valid_id(&h.key.source_instance)
            || !valid_id(&h.key.original_id)
            || h.revision == 0
            || h.sha256 == [0; 32]
            || h.captured_at == 0
            || h.captured_at > now
        {
            return Err(ProjectionError::InvalidEvidence);
        }
        if origin_kinds
            .insert(
                (h.key.source_instance.clone(), h.key.original_id.clone()),
                h.key.kind,
            )
            .is_some_and(|kind| kind != h.key.kind)
        {
            return Err(ProjectionError::ConflictingEvidence);
        }
        if let Some(previous) = known.insert(h.key.clone(), h) {
            if previous != h {
                return Err(ProjectionError::ConflictingEvidence);
            }
        }
        // A known source head without retained evidence is useful: return Unknown rather
        // than pretending an empty history is current.
        groups.entry(h.key.clone()).or_default();
    }
    let mut views = Vec::with_capacity(groups.len());
    for (key, versions) in groups {
        let history: Vec<_> = versions.into_values().collect();
        let mut previous: Option<&EvidenceRevision> = None;
        for (i, r) in history.iter().enumerate() {
            if r.revision != i as u64 + 1 || r.predecessor != previous.map(|p| p.evidence.sha256) {
                return Err(ProjectionError::ConflictingEvidence);
            }
            if previous.is_some_and(|p| p.evidence.observed_at > r.evidence.observed_at) {
                return Err(ProjectionError::InvalidEvidence);
            }
            previous = Some(r);
        }
        let (availability, current) = match (history.last(), known.get(&key)) {
            (None, _) | (_, None) => (Availability::Unknown, None),
            (Some(last), Some(head)) if head.revision > last.revision => {
                (Availability::Stale, None)
            }
            (Some(last), Some(head))
                if head.revision == last.revision && head.sha256 == last.evidence.sha256 =>
            {
                if head.captured_at < last.evidence.observed_at {
                    return Err(ProjectionError::InvalidEvidence);
                }
                if now - head.captured_at > max_age {
                    (Availability::Stale, None)
                } else {
                    (Availability::Current, Some(history.len() - 1))
                }
            }
            // Retained version ahead of source or a different digest at same version is a
            // disagreement of authorities. Do not pick one by receipt arrival time.
            _ => return Err(ProjectionError::ConflictingEvidence),
        };
        views.push(RevisionView {
            key,
            history,
            current,
            availability,
        });
    }
    Ok(views)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn scope() -> CaseScope {
        CaseScope {
            workspace: "ws-1".into(),
            project: "proj-1".into(),
            wachd_instance: "wachd-staging".into(),
            team: "11111111-1111-1111-1111-111111111111".into(),
            incident: "22222222-2222-2222-2222-222222222222".into(),
        }
    }
    fn receipt() -> IncidentReceipt {
        IncidentReceipt {
            scope: scope(),
            status: IncidentStatus::Open,
            severity: Severity::High,
            captured_at: 100,
            fired_at: 80,
            updated_at: 90,
            sha256: [1; 32],
        }
    }
    fn evidence() -> EvidenceRef {
        EvidenceRef {
            scope: scope(),
            kind: EvidenceKind::RunbookVersion,
            source_instance: "nexus-staging-docs".into(),
            original_id: "doc-1:v2".into(),
            observed_at: 90,
            sha256: [2; 32],
        }
    }
    #[test]
    fn uppercase_or_nil_uuid_not_canonical() {
        let mut sc = scope();
        sc.team = "AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA".into();
        assert_eq!(
            project(&sc, None, &[], 105, 5),
            Err(ProjectionError::InvalidScope)
        );
        sc.team = "00000000-0000-0000-0000-000000000000".into();
        assert_eq!(
            project(&sc, None, &[], 105, 5),
            Err(ProjectionError::InvalidScope)
        );
    }
    #[test]
    fn exact_current() {
        let v = project(&scope(), Some(&receipt()), &[evidence()], 105, 5).unwrap();
        assert_eq!(v.availability, Availability::Current);
        assert_eq!(v.current_upstream_status, Some(IncidentStatus::Open));
        assert_eq!(v.evidence.len(), 1);
    }
    #[test]
    fn no_receipt_unknown() {
        let v = project(&scope(), None, &[], 105, 5).unwrap();
        assert_eq!(v.availability, Availability::Unknown);
        assert_eq!(v.current_upstream_status, None);
    }
    #[test]
    fn stale_resolved_not_current() {
        let mut r = receipt();
        r.status = IncidentStatus::Resolved;
        let v = project(&scope(), Some(&r), &[], 106, 5).unwrap();
        assert_eq!(v.availability, Availability::Stale);
        assert_eq!(v.current_upstream_status, None);
        assert_eq!(v.last_known, Some(r));
    }
    #[test]
    fn unknown_vocab_no_status() {
        let mut r = receipt();
        r.status = IncidentStatus::from_wachd("closed");
        assert_eq!(
            project(&scope(), Some(&r), &[], 105, 5)
                .unwrap()
                .availability,
            Availability::Unknown
        );
    }
    #[test]
    fn real_wachd_vocab() {
        assert_eq!(
            IncidentStatus::from_wachd("snoozed"),
            IncidentStatus::Snoozed
        );
        assert_eq!(
            IncidentStatus::from_wachd("acknowledged"),
            IncidentStatus::Acknowledged
        );
        assert_eq!(Severity::from_wachd("critical"), Severity::Critical);
        assert_eq!(Severity::from_wachd("sev1"), Severity::Unknown);
    }
    #[test]
    fn foreign_receipt_each_scope() {
        for field in 0..5 {
            let mut r = receipt();
            match field {
                0 => r.scope.workspace = "ws-2".into(),
                1 => r.scope.project = "proj-2".into(),
                2 => r.scope.team = "33333333-3333-3333-3333-333333333333".into(),
                3 => r.scope.wachd_instance = "wachd-other".into(),
                _ => r.scope.incident = "44444444-4444-4444-4444-444444444444".into(),
            };
            assert_eq!(
                project(&scope(), Some(&r), &[], 105, 5),
                Err(ProjectionError::ForeignScope)
            );
        }
    }
    #[test]
    fn foreign_evidence_each_scope() {
        for field in 0..5 {
            let mut e = evidence();
            match field {
                0 => e.scope.workspace = "ws-2".into(),
                1 => e.scope.project = "proj-2".into(),
                2 => e.scope.team = "33333333-3333-3333-3333-333333333333".into(),
                3 => e.scope.wachd_instance = "wachd-other".into(),
                _ => e.scope.incident = "44444444-4444-4444-4444-444444444444".into(),
            };
            assert_eq!(
                project(&scope(), Some(&receipt()), &[e], 105, 5),
                Err(ProjectionError::ForeignScope)
            );
        }
    }
    #[test]
    fn exact_duplicate_coalesces() {
        let e = evidence();
        assert_eq!(
            project(&scope(), Some(&receipt()), &[e.clone(), e], 105, 5)
                .unwrap()
                .evidence
                .len(),
            1
        );
    }
    #[test]
    fn conflicting_same_origin_rejected() {
        let e = evidence();
        let mut f = e.clone();
        f.sha256 = [3; 32];
        assert_eq!(
            project(&scope(), Some(&receipt()), &[e, f], 105, 5),
            Err(ProjectionError::ConflictingEvidence)
        );
    }
    #[test]
    fn future_or_inverted_receipt_refused() {
        let mut r = receipt();
        r.captured_at = 106;
        assert_eq!(
            project(&scope(), Some(&r), &[], 105, 5),
            Err(ProjectionError::InvalidReceipt)
        );
        r.captured_at = 89;
        assert_eq!(
            project(&scope(), Some(&r), &[], 105, 5),
            Err(ProjectionError::InvalidReceipt)
        );
    }
    #[test]
    fn missing_digest_or_url_refused() {
        let mut e = evidence();
        e.sha256 = [0; 32];
        assert_eq!(
            project(&scope(), Some(&receipt()), &[e], 105, 5),
            Err(ProjectionError::InvalidEvidence)
        );
        let mut e = evidence();
        e.original_id = "https://example.com/a".into();
        assert_eq!(
            project(&scope(), Some(&receipt()), &[e], 105, 5),
            Err(ProjectionError::InvalidEvidence)
        );
    }
    #[test]
    fn alert_and_change_replay_same_case() {
        let mut alert = evidence();
        alert.kind = EvidenceKind::Alert;
        alert.source_instance = "prometheus-tenant1".into();
        alert.original_id = "alert-123".into();
        let mut change = evidence();
        change.kind = EvidenceKind::NetBoxChange;
        change.source_instance = "netbox-tenant1".into();
        change.original_id = "781".into();
        let initial = project(
            &scope(),
            Some(&receipt()),
            &[alert.clone(), change.clone()],
            105,
            5,
        )
        .unwrap();
        let replay = project(
            &scope(),
            Some(&receipt()),
            &[change.clone(), alert.clone(), change, alert],
            105,
            5,
        )
        .unwrap();
        assert_eq!(initial, replay);
        assert_eq!(replay.evidence.len(), 2);
    }
    #[test]
    fn equal_event_ids_different_instances_are_distinct() {
        let mut a = evidence();
        let mut b = a.clone();
        a.source_instance = "netbox-a".into();
        b.source_instance = "netbox-b".into();
        assert_eq!(
            project(&scope(), Some(&receipt()), &[a, b], 105, 5)
                .unwrap()
                .evidence
                .len(),
            2
        );
    }
    #[test]
    fn equal_event_key_wrong_kind_conflicts() {
        let a = evidence();
        let mut b = a.clone();
        b.kind = EvidenceKind::NetBoxChange;
        assert_eq!(
            project(&scope(), Some(&receipt()), &[a, b], 105, 5),
            Err(ProjectionError::ConflictingEvidence)
        );
    }
    #[test]
    fn no_epoch_or_unbounded() {
        assert_eq!(
            project(&scope(), None, &[], 105, 0),
            Err(ProjectionError::Limit)
        );
        assert_eq!(
            project(&scope(), Some(&receipt()), &vec![evidence(); 257], 105, 5),
            Err(ProjectionError::Limit)
        );
    }

    fn revision(n: u64, d: u8, predecessor: Option<u8>) -> EvidenceRevision {
        let mut e = evidence();
        e.kind = EvidenceKind::Requirement;
        e.original_id = "requirement-1".into();
        e.observed_at = 80 + n;
        e.sha256 = [d; 32];
        EvidenceRevision {
            evidence: e,
            revision: n,
            predecessor: predecessor.map(|p| [p; 32]),
        }
    }
    fn head(r: &EvidenceRevision) -> RevisionHead {
        RevisionHead {
            captured_at: 105,
            scope: r.evidence.scope.clone(),
            key: revision_key(&r.evidence),
            revision: r.revision,
            sha256: r.evidence.sha256,
        }
    }
    #[test]
    fn revised_requirement_is_history_not_conflict_and_current_matches_source() {
        let a = revision(1, 1, None);
        let b = revision(2, 2, Some(1));
        let h = head(&b);
        // The immutable-event API must remain strict.
        assert_eq!(
            project(
                &scope(),
                None,
                &[a.evidence.clone(), b.evidence.clone()],
                105,
                5
            ),
            Err(ProjectionError::ConflictingEvidence)
        );
        let v =
            project_revision_history(&scope(), &[b.clone(), a.clone(), a.clone()], &[h], 105, 5)
                .unwrap();
        assert_eq!(v[0].history, vec![a, b]);
        assert_eq!(v[0].current, Some(1));
        assert_eq!(v[0].availability, Availability::Current);
    }
    #[test]
    fn missing_head_unknown_and_changed_head_stale_not_current() {
        let a = revision(1, 1, None);
        let b = revision(2, 2, Some(1));
        let v = project_revision_history(&scope(), std::slice::from_ref(&a), &[], 105, 5).unwrap();
        assert_eq!(v[0].availability, Availability::Unknown);
        assert_eq!(v[0].current, None);
        let v = project_revision_history(&scope(), &[a], &[head(&b)], 105, 5).unwrap();
        assert_eq!(v[0].availability, Availability::Stale);
        assert_eq!(v[0].current, None);
        let v = project_revision_history(&scope(), &[], &[head(&b)], 105, 5).unwrap();
        assert_eq!(v[0].availability, Availability::Unknown);
        assert_eq!(v[0].current, None);
    }
    #[test]
    fn revision_fork_wrong_predecessor_gap_and_head_conflict_refused() {
        let a = revision(1, 1, None);
        let b = revision(2, 2, Some(1));
        let f = revision(2, 3, Some(1));
        for input in [
            vec![a.clone(), b.clone(), f.clone()],
            vec![b.clone()],
            vec![a.clone(), revision(2, 2, Some(3))],
            vec![a.clone(), revision(3, 3, Some(1))],
        ] {
            assert_eq!(
                project_revision_history(&scope(), &input, &[], 105, 5),
                Err(ProjectionError::ConflictingEvidence)
            );
        }
        assert_eq!(
            project_revision_history(&scope(), &[a.clone(), b.clone()], &[head(&f)], 105, 5),
            Err(ProjectionError::ConflictingEvidence)
        );
        assert_eq!(
            project_revision_history(&scope(), &[a.clone(), b], &[head(&a)], 105, 5),
            Err(ProjectionError::ConflictingEvidence)
        );
    }
    #[test]
    fn foreign_scope_event_type_and_future_refused() {
        let a = revision(1, 1, None);
        let mut foreign = a.clone();
        foreign.evidence.scope.project = "other".into();
        assert_eq!(
            project_revision_history(&scope(), &[foreign], &[], 105, 5),
            Err(ProjectionError::ForeignScope)
        );
        let mut h = head(&a);
        h.scope.workspace = "other".into();
        assert_eq!(
            project_revision_history(&scope(), std::slice::from_ref(&a), &[h], 105, 5),
            Err(ProjectionError::ForeignScope)
        );
        let mut e = a.clone();
        e.evidence.kind = EvidenceKind::NetBoxChange;
        assert_eq!(
            project_revision_history(&scope(), &[e], &[], 105, 5),
            Err(ProjectionError::InvalidEvidence)
        );
        assert_eq!(
            project_revision_history(&scope(), &[a], &[], 80, 5),
            Err(ProjectionError::InvalidEvidence)
        );
    }
    #[test]
    fn aged_or_inverted_head_not_current() {
        let a = revision(1, 1, None);
        let mut h = head(&a);
        h.captured_at = 99;
        let v = project_revision_history(
            &scope(),
            std::slice::from_ref(&a),
            std::slice::from_ref(&h),
            105,
            5,
        )
        .unwrap();
        assert_eq!(v[0].availability, Availability::Stale);
        assert_eq!(v[0].current, None);
        h.captured_at = 80;
        assert_eq!(
            project_revision_history(&scope(), &[a], &[h], 105, 5),
            Err(ProjectionError::InvalidEvidence)
        );
    }
    #[test]
    fn same_object_name_different_source_and_kind_do_not_join() {
        let a = revision(1, 1, None);
        let mut b = a.clone();
        b.evidence.kind = EvidenceKind::RunbookVersion;
        assert_eq!(
            project_revision_history(&scope(), &[a.clone(), b.clone()], &[], 105, 5),
            Err(ProjectionError::ConflictingEvidence)
        );
        b.evidence.source_instance = "runbooks".into();
        let mut c = a.clone();
        c.evidence.source_instance = "separate".into();
        let v = project_revision_history(
            &scope(),
            &[a.clone(), b.clone(), c.clone()],
            &[head(&a), head(&b)],
            105,
            5,
        )
        .unwrap();
        assert_eq!(v.len(), 3);
        assert_eq!(v.iter().filter(|v| v.current.is_some()).count(), 2);
    }
}
