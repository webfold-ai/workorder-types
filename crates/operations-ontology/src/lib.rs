// SPDX-License-Identifier: MIT
//! Operational lifecycle vocabulary over the canonical iotaDB core. No parallel incident,
//! service, asset, customer, task, evidence, control, deployment, or workflow store.
//! A service request, problem, proposed change, measurable objective, contractual agreement,
//! objective observation window and immutable runbook revision are the missing domain types.
//!
//! Identity stays in `iotadb::ontology::{canonical_subject_id, canonical_key, Entity}`.
//! A tenant's authorized ontology scope is an application decision, not an ontology property
//! or inferred tenant identifier. Provenance remains Entity.source_id + Episode/support edges;
//! source revisions and original event time are preserved by the adapter, never invented here.
//! Shared contracts describe lifecycle transitions; the owning service authorizes them. This catalogue is schema data:
//! a link, status, or objective result does not authorize operational changes.

use iotadb::ontology::*;
use std::collections::{BTreeMap, BTreeSet};

pub const PREFIX: &str = "ops";
pub const PROBLEM: &str = "ops.problem";
pub const CHANGE_REQUEST: &str = "ops.change_request";
pub const SERVICE_REQUEST: &str = "ops.service_request";
pub const SERVICE_OBJECTIVE: &str = "ops.service_objective";
pub const SERVICE_AGREEMENT: &str = "ops.service_agreement";
pub const SLO_WINDOW: &str = "ops.slo_window";
pub const RUNBOOK_VERSION: &str = "ops.runbook_version";

fn vt(id: &str, name: &str, base: FieldType, constraints: Vec<FieldConstraint>) -> ValueType {
    ValueType {
        value_type_id: id.into(),
        name: name.into(),
        description: String::new(),
        base_type: base,
        constraints,
    }
}
fn property(
    kind: &str,
    name: &str,
    value_type: &ValueType,
    required: bool,
    description: &str,
) -> PropertyType {
    PropertyType {
        property_type_id: format!("{kind}.{name}"),
        name: name.into(),
        description: description.into(),
        value_type: value_type.clone(),
        required,
        primary_key: name == "id",
        shared: false,
    }
}
fn object(
    id: &str,
    name: &str,
    parent: &str,
    description: &str,
    property_types: Vec<PropertyType>,
) -> ObjectType {
    ObjectType {
        object_type_id: id.into(),
        name: name.into(),
        description: description.into(),
        space_id: PREFIX.into(),
        extends: Some(parent.into()),
        property_types,
        link_type_ids: Vec::new(),
        action_type_ids: Vec::new(),
        dataset_ids: Vec::new(),
        model_ids: Vec::new(),
    }
}
fn link(
    id: &str,
    name: &str,
    from: &str,
    to: &str,
    description: &str,
    cardinality: Cardinality,
) -> LinkType {
    LinkType {
        link_type_id: format!("ops.lt.{id}"),
        name: name.into(),
        description: description.into(),
        from_object_type_id: from.into(),
        to_object_type_id: to.into(),
        cardinality,
        specializes: None,
    }
}

/// Canonical graph vocabulary only. Parent and link endpoints refer to actual existing
/// universal object types (asset, service, incident, tenant, actor, document, evidence,
/// control, deployment, change_record, task, observation, metric, run).
#[must_use]
pub fn operations_ontology() -> Ontology {
    let text = vt("ops.vt.text", "Operational text", FieldType::String, vec![]);
    let date = vt(
        "ops.vt.instant",
        "Operational instant",
        FieldType::Date,
        vec![],
    );
    let ppm = vt(
        "ops.vt.ppm",
        "Objective target parts per million",
        FieldType::Number,
        vec![FieldConstraint::Min(0.0), FieldConstraint::Max(1_000_000.0)],
    );
    let count = vt(
        "ops.vt.count",
        "Observed count",
        FieldType::Number,
        vec![FieldConstraint::Min(0.0)],
    );
    let seconds = vt(
        "ops.vt.seconds",
        "Window seconds",
        FieldType::Number,
        vec![FieldConstraint::Min(1.0)],
    );
    let cause = vt(
        "ops.vt.cause_evidence",
        "Cause evidence status",
        FieldType::Enum(vec![
            "unconfirmed".into(),
            "candidate".into(),
            "confirmed".into(),
            "rejected".into(),
        ]),
        vec![],
    );
    let completeness = vt(
        "ops.vt.window_completeness",
        "Observation window completeness",
        FieldType::Enum(vec![
            "complete".into(),
            "partial".into(),
            "unavailable".into(),
        ]),
        vec![],
    );
    let digest = vt(
        "ops.vt.sha256",
        "SHA-256 content digest",
        FieldType::String,
        vec![
            FieldConstraint::MinLength(64),
            FieldConstraint::MaxLength(64),
            FieldConstraint::Pattern("^[0-9a-f]{64}$".into()),
        ],
    );
    let p = |kind: &str, name: &str, v: &ValueType, required: bool, description: &str| {
        property(kind, name, v, required, description)
    };
    let id = |kind: &str| {
        p(
            kind,
            "id",
            &text,
            true,
            "Existing stable canonical ontology subject; scope authorization is external.",
        )
    };
    let mut object_types=vec![
        object(PROBLEM,"Operational problem","task","Investigation of recurring or material incidents; a problem is not itself an outage or a confirmed cause.",vec![
            id(PROBLEM),p(PROBLEM,"title",&text,true,"Investigation title."),p(PROBLEM,"cause_evidence",&cause,true,"Candidate versus confirmed cause; confirmation requires independently authorized evidence."),
            p(PROBLEM,"opened_at",&date,false,"Source-observed investigation start."),p(PROBLEM,"resolved_at",&date,false,"Source-observed resolution; not a workorder transition.")]),
        object(CHANGE_REQUEST,"Operational change request","task","Proposed intervention distinct from observed change_record and actual deployment. Nexus and Telos enforce approval and execution separately.",vec![
            id(CHANGE_REQUEST),p(CHANGE_REQUEST,"title",&text,true,"Requested change."),p(CHANGE_REQUEST,"planned_start",&date,false,"Requested change window start."),
            p(CHANGE_REQUEST,"planned_end",&date,false,"Requested change window end."),p(CHANGE_REQUEST,"risk_assessment_ref",&text,false,"Opaque reference to the authoritative risk assessment; not a grant.")]),
        object(SERVICE_REQUEST,"Service request","task","A request for service delivery, access, information, or fulfilment; not automatically authorized.",vec![
            id(SERVICE_REQUEST),p(SERVICE_REQUEST,"title",&text,true,"Requested outcome."),p(SERVICE_REQUEST,"requested_at",&date,true,"Source-observed submission instant."),
            p(SERVICE_REQUEST,"due_at",&date,false,"Authoritative requested or agreed due instant; not an SLA verdict.")]),
        object(SERVICE_OBJECTIVE,"Service objective","scheme","A versioned measurable reliability target; counts are eligible events satisfying an explicit indicator definition.",vec![
            id(SERVICE_OBJECTIVE),p(SERVICE_OBJECTIVE,"name",&text,true,"Human-readable objective name."),p(SERVICE_OBJECTIVE,"indicator_definition",&text,true,"Exact measurement definition and eligibility/exclusions, not a free-text success claim."),
            p(SERVICE_OBJECTIVE,"target_ppm",&ppm,true,"Integer parts per million, 0..=1000000; e.g. 999900 means 99.99%."),
            p(SERVICE_OBJECTIVE,"window_seconds",&seconds,true,"Positive integer observation window length."),
            p(SERVICE_OBJECTIVE,"effective_from",&date,true,"Version effective start."),p(SERVICE_OBJECTIVE,"effective_to",&date,false,"Version supersession boundary.")]),
        object(SERVICE_AGREEMENT,"Service agreement","document","Versioned contractual commitment, linked to existing tenant/actor and objectives; never infer legal SLA compliance from a measured SLO.",vec![
            id(SERVICE_AGREEMENT),p(SERVICE_AGREEMENT,"contract_ref",&text,true,"Opaque signed-contract/version reference; not raw customer data."),
            p(SERVICE_AGREEMENT,"effective_from",&date,true,"Contractual effective start."),p(SERVICE_AGREEMENT,"effective_to",&date,false,"Contractual effective end."),
            p(SERVICE_AGREEMENT,"terms_digest",&digest,true,"SHA-256 of the exact authoritative terms revision.")]),
        object(SLO_WINDOW,"Service objective observation window","observation","One bounded source measurement interval. Incomplete or zero-denominator evidence cannot produce a met/missed result.",vec![
            id(SLO_WINDOW),p(SLO_WINDOW,"window_start",&date,true,"Inclusive start of the exact source interval."),
            p(SLO_WINDOW,"window_end",&date,true,"Exclusive end of the exact source interval."),p(SLO_WINDOW,"eligible_count",&count,false,"Integer measured eligible events, absent if unknown."),
            p(SLO_WINDOW,"satisfied_count",&count,false,"Integer measured satisfactory events, absent if unknown."),
            p(SLO_WINDOW,"completeness",&completeness,true,"Explicit source coverage; partial/unavailable never means met."),
            p(SLO_WINDOW,"observed_at",&date,true,"Source observation instant, not ingestion time.")]),
        object(RUNBOOK_VERSION,"Runbook revision","document","Immutable runbook revision linked to its existing document and actual execution/control evidence. A version is not permission to run it.",vec![
            id(RUNBOOK_VERSION),p(RUNBOOK_VERSION,"revision",&text,true,"Exact source revision or immutable version identifier."),
            p(RUNBOOK_VERSION,"content_digest",&digest,true,"SHA-256 of the exact authoritative revision content."),
            p(RUNBOOK_VERSION,"published_at",&date,false,"Source-observed publication instant.")]),
    ];
    use Cardinality::{ManyToMany, ManyToOne};
    let link_types=vec![
        link("service_component","service composed of component","service","component","Existing core service and component join; no copied inventory.",ManyToMany),
        link("component_asset","component deployed on asset","component","asset","Physical or virtual dependency evidenced by inventory; not assumed from names.",ManyToMany),
        link("service_tenant","service serves tenant","service","tenant","Existing tenant receiving service; not a permission grant.",ManyToMany),
        link("tenant_customer","tenant customer actor","tenant","actor","Customer role is an explicit relationship to existing actor, never a duplicated identity.",ManyToMany),
        link("incident_service","incident affects service","incident","service","Observed impact, not necessarily cause.",ManyToMany),
        link("incident_problem","incident investigated by problem","incident",PROBLEM,"Investigation association; no root-cause assertion implied.",ManyToMany),
        link("problem_change","problem motivates change",PROBLEM,CHANGE_REQUEST,"Proposed remediation, not execution.",ManyToMany),
        link("change_service","change targets service",CHANGE_REQUEST,"service","Requested target; does not authorize write.",ManyToMany),
        link("change_deployment","change implemented by deployment",CHANGE_REQUEST,"deployment","Actual deployment linked only with execution evidence.",ManyToMany),
        link("change_observed","change observed in audit record",CHANGE_REQUEST,"change_record","Actual observed audit event, not a proposed change.",ManyToMany),
        link("request_service","request concerns service",SERVICE_REQUEST,"service","Service context.",ManyToMany),
        link("request_requester","request from actor",SERVICE_REQUEST,"actor","Existing requester actor; authorization separately checked.",ManyToOne),
        link("request_tenant","request for tenant",SERVICE_REQUEST,"tenant","Explicit tenant context, not inherited from actor identity.",ManyToOne),
        link("request_change","request fulfilled by change",SERVICE_REQUEST,CHANGE_REQUEST,"Fulfilment linkage; completion separately evidenced.",ManyToMany),
        link("objective_service","objective measures service",SERVICE_OBJECTIVE,"service","Versioned service reliability target.",ManyToOne),
        link("objective_metric","objective uses metric",SERVICE_OBJECTIVE,"metric","Indicator source, measured observations remain separate.",ManyToMany),
        link("agreement_tenant","agreement applies to tenant",SERVICE_AGREEMENT,"tenant","Explicit contract party scope.",ManyToMany),
        link("agreement_objective","agreement refers to objective",SERVICE_AGREEMENT,SERVICE_OBJECTIVE,"Contractual linkage; not legal compliance equivalence.",ManyToMany),
        link("window_objective","window measures objective",SLO_WINDOW,SERVICE_OBJECTIVE,"Exact objective revision used for evaluation.",ManyToOne),
        link("window_evidence","window supported by evidence",SLO_WINDOW,"evidence","Source receipt and interval completeness, not invented observations.",ManyToMany),
        link("problem_evidence","problem supported by evidence",PROBLEM,"evidence","Supports or challenges finding; provenance remains independent.",ManyToMany),
        link("change_control","change governed by control",CHANGE_REQUEST,"control","Policy reference, not compliance proof or operational authority.",ManyToMany),
        link("runbook_document","revision of document",RUNBOOK_VERSION,"document","Existing runbook document identity.",ManyToOne),
        link("runbook_service","runbook revision applies to service",RUNBOOK_VERSION,"service","Applicable operational procedure, not execution permission.",ManyToMany),
        link("runbook_run","runbook revision used in run",RUNBOOK_VERSION,"run","Observed execution refers to exact revision.",ManyToMany),
        link("runbook_control","runbook revision supports control",RUNBOOK_VERSION,"control","Documented procedure does not prove control enforcement.",ManyToMany),
    ];
    // Do not overwrite parent catalogue rows merely to add a local back-reference.
    // Consumers traverse link rows themselves; new object types enumerate their own links.
    for obj in &mut object_types {
        obj.link_type_ids = link_types
            .iter()
            .filter(|l| {
                l.from_object_type_id == obj.object_type_id
                    || l.to_object_type_id == obj.object_type_id
            })
            .map(|l| l.link_type_id.clone())
            .collect();
    }
    Ontology {
        ontology_id: PREFIX.into(),
        name: "Operational lifecycle".into(),
        description:
            "Operational lifecycle facets over existing universal identity and provenance.".into(),
        spaces: vec![Space {
            space_id: PREFIX.into(),
            name: "Operational lifecycle".into(),
            description: "Schema extension, not an authorization or execution engine.".into(),
            created_at: String::new(),
        }],
        object_types,
        value_types: vec![text, date, ppm, count, seconds, cause, completeness, digest],
        link_types,
        action_types: vec![],
        functions: vec![],
        datasets: vec![],
        models: vec![],
    }
}

/// Structural gate for this additive catalogue. The caller supplies the actual installed
/// universal object IDs. Reject collisions, missing parent or endpoint, duplicate IDs,
/// malformed value references and local back-reference drift before writing any rows.
pub fn validate(ontology: &Ontology, external: &BTreeSet<String>) -> Result<(), String> {
    if ontology.ontology_id != PREFIX
        || ontology.spaces.len() != 1
        || ontology.spaces[0].space_id != PREFIX
    {
        return Err("invalid ops namespace".into());
    }
    let mut object_ids = BTreeSet::new();
    let mut value_ids = BTreeMap::new();
    let mut link_ids = BTreeMap::new();
    let mut props = BTreeSet::new();
    for val in &ontology.value_types {
        if !val.value_type_id.starts_with("ops.vt.")
            || value_ids.insert(val.value_type_id.as_str(), val).is_some()
        {
            return Err("duplicate/foreign value type".into());
        }
    }
    for obj in &ontology.object_types {
        if !obj.object_type_id.starts_with("ops.")
            || obj.space_id != PREFIX
            || external.contains(&obj.object_type_id)
            || !object_ids.insert(obj.object_type_id.as_str())
        {
            return Err("duplicate/foreign object type".into());
        }
        if !obj.extends.as_ref().is_some_and(|p| external.contains(p)) {
            return Err("missing universal parent".into());
        }
        if obj
            .property_types
            .iter()
            .filter(|p| p.primary_key && p.required && p.name == "id")
            .count()
            != 1
            || obj.property_types.iter().filter(|p| p.primary_key).count() != 1
        {
            return Err("invalid primary key".into());
        }
        let mut names = BTreeSet::new();
        for p in &obj.property_types {
            if p.property_type_id != format!("{}.{}", obj.object_type_id, p.name)
                || !props.insert(p.property_type_id.as_str())
                || !names.insert(p.name.as_str())
                || value_ids.get(p.value_type.value_type_id.as_str()).copied()
                    != Some(&p.value_type)
            {
                return Err("invalid property/value binding".into());
            }
        }
    }
    for l in &ontology.link_types {
        if !l.link_type_id.starts_with("ops.lt.")
            || link_ids.insert(l.link_type_id.as_str(), l).is_some()
        {
            return Err("duplicate/foreign link type".into());
        }
        for endpoint in [&l.from_object_type_id, &l.to_object_type_id] {
            if !external.contains(endpoint) && !object_ids.contains(endpoint.as_str()) {
                return Err("missing link endpoint".into());
            }
        }
        if l.specializes.is_some() {
            return Err("unverified parent link".into());
        }
    }
    for obj in &ontology.object_types {
        let expected: BTreeSet<&str> = ontology
            .link_types
            .iter()
            .filter(|l| {
                l.from_object_type_id == obj.object_type_id
                    || l.to_object_type_id == obj.object_type_id
            })
            .map(|l| l.link_type_id.as_str())
            .collect();
        let actual: BTreeSet<&str> = obj.link_type_ids.iter().map(String::as_str).collect();
        if actual.len() != obj.link_type_ids.len() || actual != expected {
            return Err("invalid local link references".into());
        }
    }
    if ontology.object_types.is_empty()
        || ontology.link_types.is_empty()
        || !ontology.action_types.is_empty()
        || !ontology.functions.is_empty()
        || !ontology.datasets.is_empty()
        || !ontology.models.is_empty()
    {
        return Err("invalid executable or empty catalogue".into());
    }
    Ok(())
}

/// Check a proposed relation's *identity binding* before handing it to the existing ontology
/// store. The application must already have authorized the supplied scope and both sources.
/// No cross-scope link is implicitly authorized, even if both canonical subjects exist.
pub fn validate_link_scope(
    authorized_scope: &str,
    link: &LinkType,
    from: &str,
    to: &str,
) -> Result<(), String> {
    let check = |subject: &str, kind: &str| {
        let mut parts = subject.split('/');
        let Some(scope) = parts.next() else {
            return false;
        };
        let Some(actual_kind) = parts.next() else {
            return false;
        };
        let Some(key) = parts.next() else {
            return false;
        };
        parts.next().is_none()
            && scope == authorized_scope
            && actual_kind == kind
            && canonical_subject_id(scope, actual_kind, key).as_deref() == Some(subject)
    };
    if !check(from, &link.from_object_type_id) || !check(to, &link.to_object_type_id) {
        return Err("relation subject scope or type mismatch".into());
    }
    Ok(())
}

pub use fleet_slo::{assess_slo_window, WindowVerdict};

/// Idempotent schema installation on an exclusively borrowed store. Verify actual core
/// rows and all existing ops rows before writing. Partial or incompatible prior installation
/// fails closed; no destructive repair or core overwrite.
#[cfg(feature = "native")]
pub fn install(store: &mut OntologyStore) -> Result<usize, String> {
    let onto = operations_ontology();
    let local: BTreeSet<&str> = onto
        .object_types
        .iter()
        .map(|x| x.object_type_id.as_str())
        .collect();
    let required: BTreeSet<&str> = onto
        .object_types
        .iter()
        .filter_map(|x| x.extends.as_deref())
        .chain(
            onto.link_types
                .iter()
                .flat_map(|x| [x.from_object_type_id.as_str(), x.to_object_type_id.as_str()]),
        )
        .filter(|id| !local.contains(id))
        .collect();
    let mut external = BTreeSet::new();
    for id in required {
        let row: ObjectType = store
            .get_row("object_type", id)
            .ok_or_else(|| format!("missing canonical object type {id}"))?;
        if row.object_type_id != id {
            return Err(format!("canonical object identity mismatch {id}"));
        }
        external.insert(id.to_string());
    }
    validate(&onto, &external)?;
    let mut present = 0usize;
    let mut total = 0usize;
    macro_rules! check {
        ($kind:expr,$row:expr,$id:expr,$ty:ty) => {{
            total += 1;
            if let Some(existing) = store.get_row::<$ty>($kind, $id) {
                if existing != *$row {
                    return Err(format!("conflicting {} {}", $kind, $id));
                }
                present += 1;
            } else if store
                .rows
                .get(&($kind.to_string(), $id.to_string()))
                .is_some()
            {
                return Err(format!("unreadable {} {}", $kind, $id));
            }
        }};
    }
    check!("ontology", &onto, &onto.ontology_id, Ontology);
    for row in &onto.spaces {
        check!("space", row, &row.space_id, Space);
    }
    for row in &onto.object_types {
        check!("object_type", row, &row.object_type_id, ObjectType);
    }
    for row in &onto.value_types {
        check!("value_type", row, &row.value_type_id, ValueType);
    }
    for row in &onto.link_types {
        check!("link_type", row, &row.link_type_id, LinkType);
    }
    if present == total {
        return Ok(0);
    }
    if present != 0 {
        return Err("partial operations catalogue; reviewed reconciliation required".into());
    }
    store.load_ontology(&onto);
    Ok(onto.object_types.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn core() -> BTreeSet<String> {
        [
            "task",
            "scheme",
            "document",
            "observation",
            "service",
            "component",
            "asset",
            "tenant",
            "actor",
            "incident",
            "deployment",
            "change_record",
            "metric",
            "evidence",
            "control",
            "run",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect()
    }
    #[test]
    fn actual_missing_types_only_and_closed_graph() {
        let onto = operations_ontology();
        validate(&onto, &core()).unwrap();
        assert_eq!(onto.object_types.len(), 7);
        assert_eq!(onto.link_types.len(), 26);
        assert!(onto
            .object_types
            .iter()
            .all(|o| !core().contains(&o.object_type_id)));
        assert!(onto.action_types.is_empty());
    }
    #[test]
    fn rejects_dangling_parent_endpoint_duplicate_ids_value_and_reference_drift() {
        let mut missing = core();
        missing.remove("task");
        assert!(validate(&operations_ontology(), &missing).is_err());
        let mut missing = core();
        missing.remove("incident");
        assert!(validate(&operations_ontology(), &missing).is_err());
        let mut onto = operations_ontology();
        onto.object_types.push(onto.object_types[0].clone());
        assert!(validate(&onto, &core()).is_err());
        let mut onto = operations_ontology();
        onto.link_types.push(onto.link_types[0].clone());
        assert!(validate(&onto, &core()).is_err());
        let mut onto = operations_ontology();
        onto.object_types[0].property_types[0].value_type.base_type = FieldType::Boolean;
        assert!(validate(&onto, &core()).is_err());
        let mut onto = operations_ontology();
        onto.object_types[0].link_type_ids.clear();
        assert!(validate(&onto, &core()).is_err());
        let mut existing = core();
        existing.insert(PROBLEM.into());
        assert!(validate(&operations_ontology(), &existing).is_err());
    }

    /// Explicit synthetic core rows use the exact existing universal IDs, never installed
    /// by production code. The real caller must already have the canonical core catalogue.
    #[cfg(feature = "native")]
    fn store_fixture() -> OntologyStore {
        let mut store = OntologyStore::with_ontology_defaults();
        for id in core() {
            let row = ObjectType {
                object_type_id: id.clone(),
                name: id.clone(),
                description: String::new(),
                space_id: "synthetic-core-fixture".into(),
                extends: None,
                property_types: vec![],
                link_type_ids: vec![],
                action_type_ids: vec![],
                dataset_ids: vec![],
                model_ids: vec![],
            };
            store.put_row("object_type", &id, &row);
        }
        store
    }
    #[cfg(feature = "native")]
    #[test]
    fn installation_gates_before_write_replay_is_noop_and_partial_or_conflict_refused() {
        let mut empty = OntologyStore::with_ontology_defaults();
        let before = (empty.rows.len(), empty.log.len());
        assert!(install(&mut empty).is_err());
        assert_eq!((empty.rows.len(), empty.log.len()), before);

        let mut store = store_fixture();
        let core_before = store
            .get_row::<ObjectType>("object_type", "service")
            .unwrap();
        assert_eq!(install(&mut store), Ok(7));
        let before = (store.rows.len(), store.log.len());
        assert_eq!(install(&mut store), Ok(0));
        assert_eq!(
            (store.rows.len(), store.log.len()),
            before,
            "identical schema install has no event or row mutation"
        );
        assert_eq!(
            store
                .get_row::<ObjectType>("object_type", "service")
                .unwrap(),
            core_before,
            "core unchanged"
        );
        let loaded = store.get_row::<Ontology>("ontology", PREFIX).unwrap();
        assert_eq!(loaded, operations_ontology());

        let mut partial = store_fixture();
        let one = &operations_ontology().object_types[0];
        partial.put_row("object_type", &one.object_type_id, one);
        let before = (partial.rows.len(), partial.log.len());
        assert!(install(&mut partial).is_err());
        assert_eq!((partial.rows.len(), partial.log.len()), before);

        let mut conflict = store_fixture();
        let mut one = operations_ontology().object_types.remove(0);
        one.description = "different existing schema".into();
        conflict.put_row("object_type", &one.object_type_id, &one);
        let before = (conflict.rows.len(), conflict.log.len());
        assert!(install(&mut conflict).is_err());
        assert_eq!((conflict.rows.len(), conflict.log.len()), before);
        assert_eq!(
            conflict
                .get_row::<ObjectType>("object_type", &one.object_type_id)
                .unwrap(),
            one
        );
    }

    #[test]
    fn relation_uses_existing_canonical_subjects_and_denies_wrong_scope_or_type() {
        let link = operations_ontology()
            .link_types
            .into_iter()
            .find(|l| l.link_type_id == "ops.lt.incident_problem")
            .unwrap();
        let from = canonical_subject_id(
            "tenant-project",
            "incident",
            &canonical_key("source/INC-42").unwrap(),
        )
        .unwrap();
        let to = canonical_subject_id("tenant-project", PROBLEM, "PRB-1").unwrap();
        assert!(validate_link_scope("tenant-project", &link, &from, &to).is_ok());
        assert!(validate_link_scope("other", &link, &from, &to).is_err());
        assert!(
            validate_link_scope("tenant-project", &link, &from, "other/ops.problem/PRB-1").is_err()
        );
        assert!(validate_link_scope(
            "tenant-project",
            &link,
            &from,
            "tenant-project/service/PRB-1"
        )
        .is_err());
        assert!(validate_link_scope(
            "tenant-project",
            &link,
            &from,
            "tenant-project/ops.problem/PRB/1"
        )
        .is_err());
        assert!(validate_link_scope(
            "tenant-project",
            &link,
            &from,
            "tenant-project/ops.problem/"
        )
        .is_err());
    }
    #[test]
    fn exact_window_arithmetic_refuses_unknown_or_inconsistent_counts() {
        use WindowVerdict::*;
        assert_eq!(
            assess_slo_window(999_900, Some(10_000), Some(9999), true),
            Ok(Met)
        );
        assert_eq!(
            assess_slo_window(999_901, Some(10_000), Some(9999), true),
            Ok(Missed)
        );
        assert_eq!(
            assess_slo_window(1_000_000, Some(u64::MAX), Some(u64::MAX), true),
            Ok(Met)
        );
        assert_eq!(
            assess_slo_window(1_000_000, Some(u64::MAX), Some(u64::MAX - 1), true),
            Ok(Missed)
        );
        assert_eq!(assess_slo_window(1, Some(0), Some(0), true), Ok(Unknown));
        assert_eq!(assess_slo_window(1, None, Some(0), true), Ok(Unknown));
        assert_eq!(assess_slo_window(1, Some(5), Some(5), false), Ok(Unknown));
        assert!(assess_slo_window(1_000_001, Some(1), Some(1), true).is_err());
        assert!(assess_slo_window(1, Some(1), Some(2), false).is_err());
    }
}
