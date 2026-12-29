#![cfg(feature = "workitem")]

use workfold::workitem::{State, StateGroup, WorkItem};

fn item() -> WorkItem {
    let state = State::new("Cancelled", StateGroup::Cancelled).identified("state-1", "project-1");
    let mut item = WorkItem::new("item-1", "Keep all owners", "project-1", state)
        .assigned_to_many(vec!["owner-b".into(), "owner-a".into()]);
    item.workspace_id = Some("workspace-1".into());
    item.number = Some(7);
    item.position = Some(13);
    item.revision = 42;
    item.created_by = Some("creator-1".into());
    item.created_at = Some("2026-12-29T01:02:03.004Z".into());
    item.start_at = Some("2026-12-29T05:01:00+11:00".into());
    item
}

#[test]
fn scope_revision_instants_and_ordered_assignees_survive_round_trip() {
    let original = item();
    let json = serde_json::to_value(&original).unwrap();
    assert!(json.get("assignee").is_none());
    assert_eq!(json["assignees"], serde_json::json!(["owner-b", "owner-a"]));
    let decoded: WorkItem = serde_json::from_value(json).unwrap();
    assert_eq!(decoded, original);
    assert_eq!(decoded.assignee(), Some("owner-b"));
    assert_eq!(decoded.state.group, StateGroup::Cancelled);
}

#[test]
fn legacy_single_assignee_is_read_without_competing_mutable_fields() {
    for legacy in [serde_json::json!("owner-legacy"), serde_json::Value::Null] {
        let mut json = serde_json::to_value(item()).unwrap();
        json.as_object_mut().unwrap().remove("assignees");
        json["assignee"] = legacy.clone();
        let decoded: WorkItem = serde_json::from_value(json).unwrap();
        assert_eq!(decoded.assignee(), legacy.as_str());
        let written = serde_json::to_value(decoded).unwrap();
        assert!(written.get("assignee").is_none());
    }
}

#[test]
fn ambiguous_assignee_fields_and_missing_lifecycle_group_are_rejected() {
    let mut json = serde_json::to_value(item()).unwrap();
    json["assignee"] = serde_json::json!("other-owner");
    assert!(serde_json::from_value::<WorkItem>(json).is_err());
    let mut json = serde_json::to_value(item()).unwrap();
    json["state"].as_object_mut().unwrap().remove("group");
    assert!(serde_json::from_value::<WorkItem>(json).is_err());
}
