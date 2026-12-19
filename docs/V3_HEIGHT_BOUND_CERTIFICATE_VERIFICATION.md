# V3 height-bound phase-certificate verification

The `mg_chain_height_bound_certificate_v3.py` adapter connects two existing
evidence verifiers:

1. It validates the complete validator-transition journal from the caller's
   trusted initial epoch, validator public keys, and initial set hash. A
   mandatory externally pinned history-head hash is enforced; missing or
   malformed pins fail closed so a truncated transition journal cannot silently
   project an older validator set.
2. It projects the validator set associated with the requested block height.
3. It verifies the PREVOTE or PRECOMMIT certificate against that exact
   projected set, including epoch, set hash, target, signatures, and quorum.

## Boundary convention

The current evidence projection selects the new set at the declared activation
height itself (`height >= activation_height`). Tests cover the height before
activation, the activation height, rejection of old-set votes at the boundary,
and external history-head mismatch.

## Safety boundary

This adapter verifies evidence only. It does not activate validator sets,
commit blocks, establish finality, unlock funds, or change active consensus
state. The activation boundary is not yet a complete distributed consensus
specification. Independent nodes must agree on transition ordering, height
semantics, persistence, restart behavior, and conflict handling before this
adapter can be used as a consensus rule. V2 remains unchanged.
