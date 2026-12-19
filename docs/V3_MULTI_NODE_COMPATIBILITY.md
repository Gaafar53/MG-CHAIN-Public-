# V3 independent journal replay compatibility

The test module `tests/test_mg_chain_v3_node_compatibility.py` creates
separate SQLite transition journals from the same trusted initial epoch,
validator public keys, and initial validator-set hash. It appends the same
quorum-signed transition evidence to both copies and checks that each copy:

- independently verifies to the same externally pinned history-head hash;
- projects the same validator-set epoch and hash at the activation height;
- accepts the same PRECOMMIT certificate for the same height and target; and
- returns matching certificate and projection metadata.

Additional cases replay two sequential transitions across both journals, check
both activation boundaries, reopen the database objects to verify durable
history-head agreement, and reject malformed stored JSON shapes with a bounded
domain error. Negative cases also cover a missing transition and a tampered
journal copy; both fail closed against the externally pinned history head. A
separate valid-but-divergent transition history is also rejected when its
head does not match the trusted external pin. Duplicate transition appends are
rejected, and the verified history head is checked to remain unchanged.

## Scope and limitations

This is deterministic replay compatibility across multiple local database
instances in one test process. It is **not** a network test, a multi-machine
test, a distributed consensus implementation, or proof that independently
operated validators will remain available or converge under real-world faults.
It does not add peer communication, block proposal selection, canonical block
commit, finality, validator activation, or automatic unlock behavior. The
existing V3 adapter remains evidence-only, and V2 is unchanged.
