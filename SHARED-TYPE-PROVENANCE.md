# Shared type provenance

Existing workfold MIT files remain MIT. Telos-derived workorder changes, Caretaker ProfileId,
and LPB cleanroom contracts retain Apache-2.0; the package-level combined expression reflects
both licenses rather than relicensing original work. Nexus declares MIT OR Apache-2.0;
the extracted case and requirement modules use the MIT option. Operations ontology is MIT.
See LICENSE and LICENSE-APACHE. The owner authorized publication of the extracted shared
contracts. No private deployment configuration, customer data or service implementation is
included. The source revisions below were checked before applying the extraction.

The cleanroom report is not a release credential. The requirement and SRE-case modules require
trusted input supplied by authenticated callers; correlation does not establish authorization.

| Source | Reviewed revision | Extracted contract |
| --- | --- | --- |
| workorder-types | `cab2e52cab79bb036d557589c4e28fd853403e83` | Existing canonical WorkOrder, WorkItem and Change |
| telos | `2f3fc87c7c9d2570ac53c6488c01fb6583eaa6ad` | Research admission and ToolAudit observations |
| caretaker | `9db785810e3932aa1c6e08381a2e398c5a2942bb` | ProfileId and Change metadata field |
| nexus | `ac797a36155f814b32cb35fba282d645422f0dc4` | SRE case and requirement projections and source regression tests |
| lpb | `202fdbc6c5a20095219ca0bcc2db33dc3341e46c` | Cleanroom schema/error/report descriptions |
| domain-ontologies | `89452d7bb678eac4506c0b926cd461445b30dc23` | Independent operations catalogue |

Extraction changes: requirement digest implementation uses the existing `sha2` dependency
instead of `ring`, preserving its domain tag and length framing; a fixed legacy digest test
checks the result. Contract feature gates now control compilation. Host-context methods
separate clocks, random identifiers and filesystem helpers from portable contracts.
WorkItem/Project/State are extended with explicit persisted scope/revision information and
ordered assignees; UI metadata and storage adapters remain in Nexus.
