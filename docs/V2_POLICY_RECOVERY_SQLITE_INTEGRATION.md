# V2 Policy Recovery: SQLite Integration Tests

The policy-aware recovery gate now has integration coverage that uses the real
file-backed governed-policy SQLite store and the real cryptographic policy
history/governance verifier. Only the downstream chain checkpoint recovery
function is replaced with a controlled test double in these tests.

Coverage includes:
- initialize and reopen the actual SQLite policy store;
- verify signed policy history and threshold governance approvals before chain
  recovery is invoked;
- reject a local policy head that differs from the independently supplied pin;
- reject a modified current-policy snapshot before chain recovery;
- fail closed on a malformed store snapshot;
- propagate checkpoint recovery failure as a failed overall gate.

This closes the mock-only gap for the policy half of the gate. It does not yet
exercise a real V2 chain database plus a real authenticated checkpoint provider
in the same test. That remains a separate integration boundary. SQLite policy
history is still not rollback-resistant, and the gate does not activate
validators, consensus, or finality.
