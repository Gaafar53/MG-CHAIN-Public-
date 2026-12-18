# Candidate recovery verification

After a process restart, the candidate journal can load a stored candidate and
re-run the block-envelope checks, validator-signature quorum verification, and
deterministic state execution.

The caller must provide:
- the validator public-key map it trusts for this verification;
- the trusted parent state corresponding to the candidate's parent block;
- the expected parent hash and round number.

The recovered candidate is accepted by this check only if the recomputed block
hash, state root, and full candidate state match the stored record.

This does not establish validator independence, a network-wide canonical chain,
fork choice, rollback resistance against an attacker who can replace both the
database and trusted inputs, or consensus finality. A successful result remains
a verified candidate, not a committed block.
