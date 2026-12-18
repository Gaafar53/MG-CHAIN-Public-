# MG-CHAIN Round-Change Safety Review

**Status: design review only. No unlock or finality behavior is implemented by this document.**

## Finding

The current round-change message signs a validator's optional lock report:
- lock round;
- block hash;
- parent hash.

The signature authenticates the report as a statement made by that validator. It does not prove that the reported lock was created from a valid PREVOTE quorum. The current round-change certificate verifier checks signatures, validator membership, destination height/round, and distinct-signer quorum, but it does not validate a proof of the reported lock.

Therefore, a quorum of signed lock reports is not, by itself, sufficient evidence to select a safe conflicting proposal or unlock a validator.

## Required protocol evidence

Before implementing safe proposal selection across rounds, the protocol must define a canonical, verifiable lock-proof object. At minimum, the object must bind:
- chain ID and protocol version;
- height, round, block hash, and parent hash;
- the exact PREVOTE phase;
- the required number of distinct configured validator signatures;
- canonical encoding and a domain-separated digest.

A round-change report that claims a lock must carry this proof, or a verifiable reference to an authenticated proof that every validator can retrieve and validate. A missing, malformed, stale, wrong-parent, wrong-height, wrong-phase, or insufficient proof must never be treated as a valid lock.

## Safe selection requirements

A future reviewed transition must:
1. Verify the round-change quorum and every included lock proof.
2. Determine the highest valid locked round represented by the certificate.
3. Reject ambiguous conflicting lock proofs at the same highest round.
4. Require the next proposal to obey the protocol's formally specified safe-value rule.
5. Require each validator to independently verify the same evidence before voting.
6. Preserve the existing durable lock unless the complete, specified protocol rule authorizes a transition.
7. Persist the accepted round-change evidence and resulting protocol state atomically.

This list is a set of review requirements, not a substitute for a formal safety proof. In particular, the precise safe-value rule and its interaction with nil votes, timeouts, delayed messages, and Byzantine validators must be specified and independently reviewed before implementation.

## Required tests

- A signed report claiming a lock without a PREVOTE quorum proof is rejected for safe-selection purposes.
- A valid lock proof with the wrong parent, height, round, phase, or chain is rejected.
- Duplicate signers cannot inflate either the round-change quorum or lock-proof quorum.
- Two different valid lock targets at the same highest round cause a fail-closed result.
- Lower-round lock reports cannot override a higher valid lock proof.
- A round-change certificate cannot clear a durable lock by itself.
- Restart preserves the accepted evidence and lock state.
- Replayed, delayed, malformed, and conflicting reports cannot advance protocol state incorrectly.

## Release gate

Keep the current conservative no-unlock behavior. Do not connect round-change reports to public proposal selection, canonical block commit, or finality until the proof format, safe-value rule, atomic state transition, adversarial tests, and independent review are complete.
