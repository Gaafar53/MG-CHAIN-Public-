# Protocol V3 Validator-Set Epoch Transition Evidence

> **Status: experimental evidence verifier only. No validator-set activation,
> persistence, governance, or live consensus transition is implemented.**

## Trust model

A validator-set transition must be authorized by a quorum of the *previous*
validator set. The verifier must receive the current public-key map and its
expected epoch/hash from an independently trusted operator configuration.
It must never trust a current set supplied by the transition proposal itself.

## Evidence format and checks

The V3 transition verifier binds the network, chain ID, protocol version,
previous epoch and set hash, next epoch and set hash, activation height, and
the complete canonical next validator public-key map. The next epoch must be
exactly the previous epoch plus one. The previous set signs the complete
transition payload, and at least 2f+1 distinct previous-set validators must
verify for N=3f+1.

The verifier rejects stale or skipped epochs, wrong previous-set anchors,
malformed or duplicate signers, invalid signatures, malformed next keys,
and next-set hash mismatches. It returns evidence only.

## Explicit non-features

- No automatic activation at the activation height.
- No persistent epoch schedule or rollback protection.
- No governance policy for proposing or approving membership changes.
- No validator process integration or network message transport.
- No change to V2 genesis or V2 trusted recovery; V2 recovery remains pinned
  to the single validator set in its trusted genesis manifest.
- No canonical block commit, unlock, finality, or public-network readiness.

Before activation can be implemented, a separate design must specify where
transition evidence is committed, how all nodes derive the same active set at
each height, how conflicting transitions are resolved, how key compromise and
emergency revocation work, and how restart/recovery verifies the complete
epoch history from an out-of-band trust anchor.
