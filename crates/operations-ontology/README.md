# Operations catalogue

`workfold-operations` describes the seven missing operations object types and their
links over IotaDB's canonical ontology API. Existing universal types, identifiers,
provenance and scopes remain owned by IotaDB and its callers. The owning service
continues to authorize approval, task execution and lifecycle transitions.

## Dependencies and features

This package is independently versioned at **0.2.1**. The root `workfold` package
and its `v0.2.0` tag are unchanged.

- IotaDB: commit `01f95365e7ef0a0a6bd4f4b9945b25e64f3b42b7`, after application
  catalogue ownership moved to `domain-ontologies`.
- `fleet-slo`: commit `068887a344059c1e332b6c40b57806db2aab7575` in `fleet-health`.
  `assess_slo_window` and `WindowVerdict` are re-exported directly; no second SLO
  arithmetic implementation is maintained here.
- `native` is enabled by default, forwards `iotadb/native`, and exposes guarded
  installation into an IotaDB store. Disabling it removes this package's store
  installer; it does not make the complete IotaDB dependency graph workerd-safe.

The committed lockfile records the actual Git sources and revisions. Direct
IotaDB ontology types use its fixed Wirefold revision. Servelet's own transitive
Wirefold tag remains a distinct dependency; this change does not update Servelet.
Fetching `fleet-health` requires authorized repository access. The root contracts
are independently testable without fetching this operations dependency graph.

## Verification

Run from the repository root with access to the pinned dependencies:

```sh
cargo test --locked --manifest-path crates/operations-ontology/Cargo.toml
cargo test --locked --no-default-features --manifest-path crates/operations-ontology/Cargo.toml
cargo clippy --locked --all-targets --manifest-path crates/operations-ontology/Cargo.toml -- -D warnings
cargo fmt --manifest-path crates/operations-ontology/Cargo.toml -- --check
```

The 2026-12-29 verification used Rust 1.101.0 and the actual pinned Git source IDs:
5 native tests and 4 tests without default features passed, as did clippy with
warnings denied and formatting. The tests cover a closed catalogue graph,
dangling and duplicate identities, value/reference drift, scope and endpoint
type checks, SLO unknown/inconsistent-count handling, and installation validation
before writes, idempotent replay, partial state and conflicts. No workerd runtime
claim is made for this package; portable contracts live in the root crate.
