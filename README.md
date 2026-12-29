# workorder-types

![workorder-types](assets/social-card.png)

Canonical Rust contracts for work orders, work items, governed changes, SRE cases,
requirements and cleanroom reports. The main crate is named `workfold`; the repository
also contains the independent `workfold-operations` ontology package.

## Shared contracts

| Feature | Canonical module | Responsibility |
| --- | --- | --- |
| `workorder` | `workfold::workorder` | WorkOrder, ResearchIntake, admission binding, ToolAudit observations and evidence descriptions |
| `workitem` | `workfold::workitem` | WorkItem, Project, State, ordered assignees, cycles and the existing Backlog accumulator |
| `change` | `workfold::change` | Change, ProfileId, identifiers, policy, lifecycle, queue and review state |
| `sre_cases` | `workfold::sre_cases` | Scoped incident/case and revision-history projections |
| `requirements` | `workfold::requirements` | Requirements, criteria, acceptance references and independent review projections; enables `sre_cases` |
| `cleanroom` | `workfold::cleanroom` | Checked schema descriptions, transformation origins and release/check/attack reports |
| `execution` | `workfold::execution` | ExecutionAttempt, ExecutionEvent and explicit observed attempt state; receipt references carry no authority |
| `schemars` | optional derive support | JSON Schema for the shared ProfileId used by Caretaker |
| `native` | native conveniences | Operating-system clock, random IDs, file-backed ledger helpers and filesystem verifier |

All contract features and `native` are enabled by default except optional `schemars`.
Select explicit features for a smaller consumer. Service authorization, persistence
codecs, signed receipt verification and checked release construction remain with their
owning services. A shared evidence reference or report does not confer authority.

## Native and portable use

```toml
[dependencies]
workfold = { git = "https://github.com/webfold-ai/workorder-types", default-features = false, features = ["workorder", "requirements", "cleanroom"] }
```

Pin production consumers to a reviewed immutable commit or released tag. Native
Telos/Caretaker callers using the existing convenience constructors also enable
`native`. The default feature selection retains those APIs.

With `native` disabled, the contracts can compile for `wasm32-unknown-unknown`.
The workerd/OpenCompute host supplies time and random identifiers explicitly:

```rust
use workfold::workorder::WorkOrder;
let id = uuid::Uuid::from_u128(42); // Example only: real hosts supply their own identifier.
let order = WorkOrder::new_at("Inspect", "workspace", "Requested review", id,
                              "2026-12-29T00:00:00Z");
assert_eq!(order.id, id);
```

`SourceManifest::record_at`, `ClassifiedBlocker::classify_at` and
`Change::{touch_at,label_at,unlabel_at}` similarly accept host context. Portable
callers append explicitly formed `LedgerEntry` values; they cannot accidentally
call native file helpers or the filesystem verifier. This is a shared library,
not a Worker entrypoint; the runtime adapters live in Nexus and Telos.

## Version 0.2 migration

WorkOrder preserves the legacy serialized form when `research` is absent. Research
orders require a valid intake bound to the current order hash. Change metadata adds
the optional Caretaker `profile_id`; missing values deserialize as absent. It is
serialized as `null` when absent, matching Caretaker, so consumers that hash all
metadata must review that wire change.

WorkItem now has one ordered `assignees` vector. `assigned_to` remains the
single-owner builder and `assignee()` reads the first owner. Replace direct access
to the old `assignee` field when upgrading. Deserialization accepts the old
`assignee: string|null` form, writes only `assignees`, and rejects both fields
appearing together. The shared item and project retain workspace, stable state,
sequence, revision and source-time data. Exact instants and day-based planning
values are separate so adapters do not silently discard time precision.

State identity is explicit, never inferred from a display name or slug. Its
`StateGroup` remains mandatory and distinguishes completed from cancelled work.
An adapter must supply an explicit lifecycle classification; a legacy terminal
flag cannot choose that classification. Nexus retains its display metadata,
Collapse/WAL formats and legacy decoding adapters.

LPB retains its private `Release` constructor and all release checks. `Schema` keeps
its checked constructor and private columns; this crate does not add a deserialize
bypass or a transferable release credential.

## Operations catalogue

`crates/operations-ontology` is an independent package. It declares operational
types and links using IotaDB's ontology API and re-exports the canonical
`fleet-slo::{assess_slo_window, WindowVerdict}`. The optional `native` feature enables
installation on an IotaDB store and forwards `iotadb/native`.

The root `workfold` crate does not depend on IotaDB. The operations package still
uses IotaDB's full dependency graph; disabling its `native` feature alone is not a
claim that the entire database runtime is workerd compatible.

## Verification

```sh
cargo test --locked --all-features
cargo test --locked --no-default-features --features workorder,workitem,change,schemars,sre_cases,requirements,cleanroom,execution
cargo check --locked --target wasm32-unknown-unknown --lib --no-default-features --features workorder,workitem,change,schemars,sre_cases,requirements,cleanroom,execution
cargo fmt --all -- --check
cargo clippy --locked --all-features --all-targets -- -D warnings
```

Operations is tested through its own manifest. See `SHARED-TYPE-PROVENANCE.md` for
source revisions and license preservation. Packages use `publish = false` and are
consumed from Git rather than crates.io.

## Licensing and contributions

Existing MIT files retain their license. Added Apache-2.0 contracts retain theirs;
`MIT AND Apache-2.0` reflects the mixed package. See `LICENSE`, `LICENSE-APACHE` and
`CONTRIBUTING.md`. No third-party terminology datasets are bundled.

Report security concerns using `SECURITY.md`.
