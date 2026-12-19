# V2 Policy-Aware Local Recovery Gate

`mg_chain_policy_aware_recovery_gate_v2.py` composes two existing verification
paths without changing either persistence layer:

1. Read the local governed policy SQLite store.
2. Compare its head with an independently supplied trusted policy-head pin.
3. Re-verify the complete signed policy history and governance approvals.
4. Only after policy verification succeeds, run authenticated V2 checkpoint
   recovery against the chain database.

The gate is read-only. It does not activate a policy, change a validator set,
write a checkpoint, or start consensus. Tests assert that a missing store,
mismatched external policy pin, or invalid governance history stops execution
before chain recovery is attempted.

## Required trust inputs

The policy-head pin and the public keys/policies used to verify it must be
obtained from an independently authenticated configuration channel. Reading
the head back from the same SQLite file is not an independent trust anchor.
The checkpoint provider must independently authenticate its own checkpoint
records, as required by the existing V2 recovery gate.

## Limitations

This integration establishes an ordered verification gate for local recovery;
it is not node-startup activation or validator-set transition. It does not
provide rollback resistance for the SQLite policy database, secure monotonic
storage, independent operator proof, consensus finality, or public-network
readiness. Results continue to report `finalized=false`.
