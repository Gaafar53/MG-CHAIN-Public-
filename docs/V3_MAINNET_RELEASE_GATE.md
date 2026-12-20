# MG-CHAIN V3 Mainnet Release Gate

**Decision: NO-GO.** This document is a release-control checklist, not a launch approval, security audit, or claim that a public network exists.

## Verified repository baseline

- The repository's local V3 cycle exercises a temporary genesis, validator-set transition, PREVOTE/PRECOMMIT evidence, a local SQLite commit, database reopen, and deterministic transfer.
- The local cycle explicitly reports `test_only=true`, `finalized=false`, `public_network=false`, and `rollback_resistant=false`.
- The V3 SQLite store describes itself as a local/test backend, not a public validator or rollback-resistant production database.
- The V3 transition projection and paired-certificate verification are evidence-verification components. They do not independently establish a complete production consensus state machine or public finality.
- The current production-readiness and technical-acceptance documents already record major release blockers.

These are repository-level statements. They do not constitute an independent operational verification.

## Blocking gates

| Gate | Required evidence before reconsideration | Current status |
|---|---|---|
| Consensus safety and finality | One versioned protocol specification covering proposal selection, locks, round changes, quorum, equivocation, commit, fork handling, and recovery; independently reviewed safety/liveness analysis | BLOCKED |
| Canonical state and commit | Atomic canonical block/state/tip commit; deterministic replay; conflicting-height rejection; crash and corruption tests | BLOCKED |
| Independent validator operation | Multiple separately administered nodes, separate keys and infrastructure, demonstrated quorum under partitions/restarts | NOT DEMONSTRATED |
| Peer networking | Reviewed encrypted transport, authenticated discovery/bootstrap, bounded gossip, rate limits, abuse controls, multi-host tests | BLOCKED |
| Rollback protection | Independent monotonic trust anchor and demonstrated recovery against database/provider snapshot rollback | BLOCKED |
| Numeric and transaction protocol | Versioned 18-decimal base-unit encoding integrated into transaction IDs, block hashes, state roots, and cross-language golden vectors | BLOCKED |
| Key custody and operations | Reviewed key generation/storage/rotation/revocation, reproducible signed releases, monitoring, backups, incident response, upgrade process | BLOCKED |
| Independent security review | External threat-model and protocol/code audit, findings, remediation evidence, signed report | NOT COMPLETED |
| Governance and launch controls | Published validator admission, upgrade, emergency, genesis, supply, and incident governance | BLOCKED |

## Mandatory release evidence

For every gate, retain:
1. Exact source commit SHA and protocol version.
2. Reproducible test commands, environment, and raw results.
3. Independent-node evidence where applicable; multiple journals in one process are not independent validators.
4. Negative and adversarial tests, including partitions, delayed/reordered messages, restarts, conflicting proposals, malformed inputs, and storage rollback.
5. Named reviewer and dated sign-off. Internal CI success is not an external audit.

## Release prohibitions while any gate is blocked

- Do not advertise MG-CHAIN as a live, decentralized, finalized, or production-ready mainnet.
- Do not expose the current loopback-only experimental peer runtime to the public Internet or bypass its loopback restriction.
- Do not accept real-value deposits, promise token value/redemption, or enable production issuance.
- Do not describe test-only balances or local commits as public-chain balances or finalized transactions.

## Reassessment rule

Mainnet may be reconsidered only after every blocking gate has verifiable evidence and independent technical/security review. Passing unit tests or merging this document does not change runtime behavior or grant launch approval.

## Source documents

- [Production Readiness](PRODUCTION_READINESS.md)
- [Commit and Finality Gap Analysis](COMMIT_FINALITY_GAP_ANALYSIS.md)
- [Technical Acceptance Gates](TECHNICAL_ACCEPTANCE_GATES_2026-12.md)
- [V3 Canonical Commit Contract](V3_CANONICAL_COMMIT_CONTRACT.md)
- [V3 Multi-node Compatibility Scope](V3_MULTI_NODE_COMPATIBILITY.md)
- [Public Testnet Roadmap](PUBLIC_TESTNET_ROADMAP.md)
