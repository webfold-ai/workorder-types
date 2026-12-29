//! The same contracts used by native services must accept explicit host context.

#[cfg(feature = "workorder")]
#[test]
fn portable_admission_keeps_identity_time_and_research_binding() {
    use workfold::workorder::{ClassifiedBlocker, OutcomeClass, SourceManifest, WorkOrder};
    let id = uuid::Uuid::from_u128(42);
    let at = "2026-12-29T00:00:00Z";
    let mut work =
        WorkOrder::new_at("inspect", "tenant", "test", id, at).add_source("artifact://source");
    assert_eq!(work.id, id);
    assert_eq!(work.compiled_at, at);
    let mut sources = SourceManifest::new();
    sources.record_at("artifact://source", at, Some(19));
    assert!(sources.check_gate(&work).gate_passes);
    let hash = work.canonical_hash();
    let restored: WorkOrder = serde_json::from_str(&serde_json::to_string(&work).unwrap()).unwrap();
    assert_eq!(restored.canonical_hash(), hash);
    work.outcome_class = OutcomeClass::Research;
    assert!(!sources.check_gate(&work).gate_passes);
    let blocker = ClassifiedBlocker::classify_at("A policy restriction applies", None, &[], id, at);
    assert_eq!(blocker.id, id);
    assert_eq!(blocker.classified_at, at);
}

#[cfg(feature = "change")]
#[test]
fn shared_profile_metadata_round_trips_without_ambient_services() {
    use workfold::change::ChangeMetadata;
    let metadata: ChangeMetadata = serde_json::from_value(serde_json::json!({
        "category": "maintenance",
        "rationale": "test",
        "links": [],
        "profile_id": "portable-profile"
    }))
    .unwrap();
    assert_eq!(metadata.profile_id.unwrap().0, "portable-profile");
}

#[cfg(feature = "cleanroom")]
#[test]
fn shared_schema_keeps_checked_construction_and_original_errors() {
    use workfold::cleanroom::{Column, DType, Role, Schema};
    let column = Column::new("subject", Role::Identifier, DType::Text);
    let duplicate = Schema::new(vec![column.clone(), column.clone()]).unwrap_err();
    assert_eq!(
        duplicate.to_string(),
        "schema: duplicate column name `subject`"
    );
    let schema = Schema::new(vec![column]).unwrap();
    assert_eq!(schema.index_of("subject").unwrap(), 0);
    assert_eq!(
        schema.index_of("missing").unwrap_err().to_string(),
        "schema: no column named `missing`"
    );
}
