# Round Manager — Experimental Integration

Status: **local durable round counter; not a production BFT protocol**.

The round manager verifies a signed, distinct-validator Round Change quorum
before monotonically advancing the stored round for a height. It stores the
certificate with SQLite WAL and FULL synchronous durability and can restore
the current round after restart. It derives the deterministic proposer for
the resulting round from the configured validator set.

The manager does not modify the lock store. A round-change certificate,
timeout, or round advancement never unlocks a validator, selects a safe
conflicting proposal, authorizes a PREVOTE/PRECOMMIT, commits a block, or
establishes finality. The existing lock is returned unchanged as evidence.

Still missing: distributed networking, timeout scheduling, protocol-level
lock-proof aggregation and safe proposal selection, nil-vote semantics,
canonical commit/fork choice, independent validator operations, and security
review. Keep this component experimental and off the public internet.
