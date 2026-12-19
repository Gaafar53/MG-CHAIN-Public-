# V2 Witness Reconciliation Planner

**Status: offline planning logic for local development and tests only. Not a distributed service.**

`mg_chain_witness_reconciliation_v2.py` evaluates four caller-supplied witness-head observations for a proposed checkpoint.

## Safety rules

- Requires exactly four distinct trusted witness IDs and exactly one observation for each.
- Counts a witness as confirmed only when its observed sequence and record hash exactly match the target.
- Plans a one-step append only when the observed head is exactly the target's previous sequence and hash.
- Requires catch-up data for gaps larger than one; it never guesses missing journal entries.
- Treats an ambiguous prior write as requiring a fresh authenticated read, not an automatic retry.
- Never plans a rollback for a witness whose head is ahead or divergent.
- Emits append actions only when confirmed plus safely appendable witnesses can reach the 3-of-4 threshold.

## Critical boundary

This module does not authenticate observations, contact witnesses, persist intent, perform writes, retry requests, or prove provider independence. A caller must authenticate each response and independently enforce idempotency and compare-and-append semantics at the witness service. The returned plan is not a quorum certificate, consensus decision, or finality statement. The output explicitly reports `writes_performed=false`, `authenticated_observations=false`, and `finalized=false`.

Keep all node work loopback-only until independent providers and their operational controls have been provisioned and reviewed.
