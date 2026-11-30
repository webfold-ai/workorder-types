# workorder-types

![workorder-types](assets/social-card.png)

A small Rust library of shared data types for units of work: a work order for an AI agent, a ticket in a backlog, and a pull request under review. The crate is named `workfold`.

## Status

Early (version 0.1.0). `publish = false`, so it is not on crates.io. The types and their in-module tests are in the repository. I did not build or test it for this README (not verified).

## What it does

The crate keeps three separate shapes in one place, so other projects can depend on one copy instead of keeping their own.

- `workorder`: `WorkOrder`, a task for an autonomous agent. It holds the scope, the steps, a budget and the sources the agent must read first. It also has a classifier that sorts each obstacle into one of four kinds (hard blocker, soft blocker, deferred optimisation, assumption) and an append-only evidence log of artifacts, commands, costs and verifier results.
- `workitem`: `WorkItem`, `Project` and `Cycle`, a ticket model like those of Jira or Linear. It has states, priorities, estimates, relations between items and attachments.
- `change`: `Change`, a pull-request or merge-request record. It holds the lifecycle, reviews, merge queue, policy state and links to the forge provider.

The three shapes are kept distinct on purpose. Each is behind a Cargo feature (`workorder`, `workitem`, `change`), and all three are on by default. The types serialise with serde.

## Quick start

```toml
[dependencies]
workfold = { git = "https://github.com/webfold-ai/workorder-types" }
```

```sh
cargo test
```

Not verified. Read the doc comments at the top of `src/workorder.rs`, `src/workitem/mod.rs` and `src/change/mod.rs`.

## Scope and non-goals

- In scope: data types and the rules that belong to them.
- Not in scope: a ticket server, a merge-queue service, an agent runner, or any storage. Event handling, authorisation and redaction for pull requests stay in the services that use these types.

## Licence

`Cargo.toml` declares MIT. There is no LICENSE file in this repository yet; add one before others depend on it.

## Attribution

The types were merged from copies that lived in several Webfold projects. No third-party code is included. There is no ATTRIBUTION.md.

## Security contact

There is no `SECURITY.md`. Report vulnerabilities privately through GitHub private vulnerability reporting on this repository. Do not open a public issue.
