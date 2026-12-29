//! workfold — shared unit-of-work primitives.
//!
//! One crate for the three "a unit of work with a lifecycle" concepts that had drifted into
//! separate, independently-maintained copies across the Ptyktos/TWN workspace:
//!
//! - `workorder` — `WorkOrder`: an autonomous-agent execution directive (scope, steps, budget,
//!   evidence sources). Was byte-for-byte duplicated between margin's `crates/workorder` and
//!   telos's `telos-workorder`.
//! - `workitem` — `WorkItem`/`Backlog`/`Project`/`Cycle`: a Jira/Linear-style ticket model. Was
//!   maintained in biota (feature-gated `opsfold-work-items`) while opsfold read a frozen,
//!   pre-deletion snapshot of the same code vendored via `bedrock`.
//! - `change` — `Change`: a PR/MR governance aggregate (lifecycle, review, merge-queue, policy
//!   state) with a forge-neutral provider binding. Was caretaker-only; extracted here so other
//!   consumers can depend on the same PR/MR model instead of hand-rolling one.
//!
//! These are three distinct shapes for three distinct domains — this crate does not force them
//! into one struct. It gives them one address.

#[cfg(feature = "change")]
pub mod change;
#[cfg(feature = "cleanroom")]
pub mod cleanroom;
#[cfg(feature = "execution")]
pub mod execution;
#[cfg(feature = "requirements")]
pub mod requirements;
#[cfg(feature = "sre_cases")]
pub mod sre_cases;
#[cfg(feature = "workitem")]
pub mod workitem;
#[cfg(feature = "workorder")]
pub mod workorder;
