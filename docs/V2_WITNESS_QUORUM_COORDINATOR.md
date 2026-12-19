# V2 Witness Receipt Quorum Coordinator

**Status: offline evidence coordinator for tests and local development only. It is not a distributed service.**

`mg_chain_witness_coordinator_v2.py` verifies signed receipts emitted by the one-witness SQLite journal reference backend.

- Requires a caller-supplied trust bundle containing exactly four distinct witness IDs and Ed25519 public keys.
- Verifies each receipt's exact schema, chain binding, journal/pin sequence, Ed25519 signature, and entry hash.
- Requires three distinct witnesses to attest to the exact same chain, genesis, checkpoint sequence, and record hash.
- A single valid divergent receipt is reported as minority evidence; a 2-versus-2 split fails closed.
- Duplicate identities, duplicate public keys, malformed receipts, invalid signatures, and hash tampering are rejected.

## Partial advancement boundary

The coordinator only evaluates already-collected receipts. It does not send append requests, retry writes, query witness services, or decide whether to advance lagging witnesses. If fewer than three witnesses have advanced, it returns no quorum. If three agree and one is behind or unavailable, the caller may verify the three receipts, but this module does not perform catch-up or reconcile an ambiguous write. A later reconciliation layer must query each witness's authenticated current head and must never roll a witness backward.

## Trust boundary

The trust bundle is supplied by the caller and its provenance is not authenticated here. Distinct IDs and keys do not prove distinct operators, infrastructure, administration, or failure domains. The local SQLite journal is rollbackable. No remote witness provider, independent custody, monotonic hardware, anti-rollback guarantee, consensus, validator activation, node startup integration, or finality is implemented. Results explicitly keep `rollback_resistant` and `finalized` false.

Do not connect this reference coordinator to node startup or describe it as production-ready. Keep all node work loopback-only until separately provisioned and reviewed independent providers exist.
