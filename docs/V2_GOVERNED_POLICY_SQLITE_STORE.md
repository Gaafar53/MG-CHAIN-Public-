# V2 Governed Witness-Policy SQLite Store

The reference implementation in `mg_chain_checkpoint_governed_policy_sqlite_store_v2.py`
adds a local transactional persistence layer for governed witness-policy updates.

## Atomic local update

The store persists each signed policy-history envelope, its threshold-approval
bundle, the current policy snapshot, and the current local head. An update runs
inside one SQLite `BEGIN IMMEDIATE` transaction:

1. Read the local history, policy snapshot, approvals, and head.
2. Require the caller-supplied independently retained head to match the local head.
3. Re-run the complete governed-history verifier and the candidate successor gate.
4. Insert the signed successor and approvals, update the policy snapshot, and
   compare-and-swap the local head.
5. Commit all changes together; failures roll back the transaction.

The history table rejects UPDATE and DELETE statements through SQLite triggers.
The store supports reopening the database and re-verifying the persisted
history. The tests cover successful append/reopen, rejection before mutation,
and stale external-head rejection.

## Trust and deployment limits

This is a file-backed local reference store, not a production policy service.
SQLite transactions provide atomicity for this local database only. Restoring an
older database backup can roll the history and local head backward together.
The database does not independently authenticate its own head, provide secure
monotonic storage, protect signing keys, prove that governance approvers are
independent operators, or establish consensus/finality.

The caller must retain and authenticate the external policy-head pin in a
separate trust domain. Bootstrap history and the initial policy remain an
out-of-band trust decision. This module does not activate policies in node
startup and does not enable a public network.
