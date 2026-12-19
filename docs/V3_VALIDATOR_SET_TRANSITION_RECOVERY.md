# V3 validator-set transition recovery projection

`mg_chain_validator_transition_recovery_v3.py` provides a read-only projection
of the validator set associated with a requested positive block height.

## Trust and verification

The caller must supply the trusted initial epoch, the complete initial
validator public-key map, and its independently pinned set hash. The journal
replays and cryptographically verifies the complete transition history from
that anchor, including old-set quorum signatures, sequential epochs,
increasing activation heights, record hash linkage, and an optional externally
pinned history-head hash. Projection uses the same SQLite read snapshot that
was verified.

## Height boundary

For this evidence projection only, a transition is reflected at its declared
activation height: the new set is projected when
`requested_height >= activation_height`. Before that height, the preceding
set is projected. Later transitions are applied in journal order.

## Explicit non-goals

This module does not activate validator sets, alter active consensus state,
accept or reject PREVOTE/PRECOMMIT messages, commit blocks, unlock funds, or
change V2 trusted recovery. The boundary convention is not yet a complete
consensus protocol rule. Before protocol-v3 vote validation can safely consume
this projection, all independent nodes must implement and agree on the same
activation semantics, persistence and crash-recovery rules, and conflict
handling. This remains experimental evidence tooling, not a public network or
production-ready consensus implementation.
