# Lock State Machine — Experimental Design and Boundary

Status: **experimental local state machine; not a production consensus protocol**.

## Implemented
- Verifies P-256 PREVOTE signatures against a fixed, validated validator set.
- Requires a distinct-validator PREVOTE quorum for one exact height, round, block hash, and parent hash.
- Persists one lock per height in SQLite with WAL and FULL synchronous durability.
- Rejects stale proofs, parent changes, duplicate signers, insufficient quorum, and conflicting targets at the same or lower round.
- Allows a conflicting target only when its own exact PREVOTE quorum is verified at a strictly higher round and for the same height and parent.
- Restores the persisted lock after reopening the database.
- The PRECOMMIT signing path now requires this durable lock transition to succeed for the exact matching PREVOTE quorum before it returns a PRECOMMIT signature. A missing lock store or conflicting/stale lock transition blocks signing.

## Not implemented
Signed round-change messages, timeout rules, nil-vote semantics, proposal validation, distributed message transport, multi-process validator orchestration, canonical block commit, and finality are not implemented. A timeout or round-change message is not accepted as an unlock proof. The module must not be used to authorize production validator signing.

## Safety boundary
The implementation is a deliberately small, local state transition component. It does not establish end-to-end BFT safety or liveness. The higher-round PREVOTE proof rule is a conservative prototype constraint and requires protocol review together with proposer, nil-vote, and round-change semantics before production use.
