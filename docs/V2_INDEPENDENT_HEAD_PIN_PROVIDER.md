# V2 Independent External Head-Pin Provider Contract

**Status: provider protocol and fail-closed orchestration only. No concrete independent pin service is implemented.**

## Contract

`mg_chain_external_head_pin_provider_v2.py` defines a provider that exposes:

- `read_current_pin_authenticated()`: returns the authenticated current pin, or `None` only before explicit bootstrap.
- `compare_and_advance_pin_authenticated(...)`: atomically advances the pin only when the current sequence and canonical pin hash match the expected values.

A pin binds chain ID, genesis hash, checkpoint sequence, and canonical checkpoint record hash. Bootstrap is sequence zero. Every later update must advance exactly one sequence. The coordinator requires authenticated read-back after a successful compare-and-advance. An exact retry is idempotent. CAS conflicts, outages, malformed values, and read-back mismatches fail closed.

The provider authentication and linearizable CAS are obligations of the concrete adapter, not properties created by this protocol. The protocol does not specify a network transport or store private keys.

## Crash ordering

The checkpoint provider must append a checkpoint before the independent pin provider advances. If the checkpoint append succeeds but pin advancement fails or is ambiguous, the system must halt trusted recovery and reconcile both authenticated histories. It must not silently advance from local chain state or roll back the checkpoint provider. If the pin provider is ahead of the checkpoint provider, recovery also fails closed until an independently authorized repair procedure is completed.

## Independence and anti-rollback boundary

A concrete pin provider is acceptable only if its durable monotonic state and administration are outside the checkpoint provider's rollback/failure domain. A second SQLite file on the same phone, another file in the same backup, an in-memory object, or another database with the same restore authority is not independent protection.

The tests use an in-memory fake solely to validate protocol ordering, CAS, retry, outage, read-back, and stale-history rejection. They do not establish durable retention, independent operators, monotonic hardware, remote availability, rollback resistance, or finality. All results remain explicitly `rollback_resistant: false` and `finalized: false`.

Before connecting a real adapter, select and independently review a specific service or hardware-backed monotonic facility, its authentication roots, operator separation, retention/backup policy, disaster recovery, key rotation, concurrency, and audit evidence. Do not wire this contract into node startup or public-network operation until those controls are implemented and independently reviewed.
