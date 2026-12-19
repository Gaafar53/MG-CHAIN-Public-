# V2 Fully Pinned Policy-Aware Recovery Gate

**Status: local read-only composition and integration tests; not connected to node startup.**

The module mg_chain_fully_pinned_policy_recovery_gate_v2.py composes three verification stages in order:

1. Verify the provider's complete signed checkpoint history against a caller-supplied external checkpoint head pin.
2. Verify the governed witness-policy history and approvals against the separately supplied policy-head pin.
3. Run the existing V2 authenticated chain recovery/replay gate.

If the checkpoint provider has been restored to an older but internally valid SQLite snapshot, the first stage rejects the stale history and chain recovery is not attempted. A malformed or unavailable provider also fails closed.

Both head pins must be provisioned and retained outside the rollback domains of the databases they protect. This wrapper does not authenticate, persist, distribute, or make either pin rollback-resistant. It does not activate policy or validators, change consensus, start a node, or establish finality.

The integration tests use actual file-backed SQLite stores and deterministic test-only signing keys. They demonstrate the order of checks and rejection of an older checkpoint database against a newer supplied pin. They do not prove that a real deployment stores either pin independently.
