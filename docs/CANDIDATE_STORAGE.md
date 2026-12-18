# Durable candidate journal

The SQLite candidate journal stores a validated block envelope, its candidate
state, certificate data, and the deterministic state root. It uses SQLite
transactions, WAL mode, and FULL synchronous mode. Recovery revalidates the
state and compares its computed root and block metadata with stored metadata.

## Deliberate scope

This is durable storage for **candidate records**, not a canonical blockchain
database. Saving a candidate does not advance a chain tip, commit a block,
finalize consensus, or make the candidate spendable. The caller must not treat
a stored candidate as an accepted public-chain block.

The module does not implement a consensus protocol, fork choice, rollback
protection against an attacker controlling the database and its backups,
independent validator operations, peer synchronization, or key management.
SQLite integrity checks detect database-level problems; they are not a security
audit or proof against deliberate tampering.

## Basic use

```python
from mg_chain_store import CandidateStore

store = CandidateStore("./data/mg_chain_candidates.sqlite3")
receipt = store.save_candidate(block, staged_candidate)
recovered = store.get_candidate(receipt["block_hash"])
```

Keep database files and backups private if they contain operational or user data.
