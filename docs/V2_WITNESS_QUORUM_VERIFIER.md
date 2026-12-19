# V2 Witness Quorum Evidence Verifier

**Status: offline signature verifier only. No witness service, witness operator, remote endpoint, or independent trust bundle is provisioned.**

## Implemented

`mg_chain_witness_quorum_v2.py` verifies an externally supplied head pin against a proposed four-witness, 3-of-4 Ed25519 signature quorum.

- The caller supplies exactly four witness IDs and raw 32-byte Ed25519 public keys.
- Each evidence item binds one witness ID to a 64-byte Ed25519 signature encoded as lowercase hexadecimal.
- Every signature must verify over the same canonical pin payload with the MG-CHAIN V2 domain separator.
- At least three distinct authorized witnesses must sign.
- Unknown IDs, duplicate IDs, malformed keys or signatures, invalid signatures, wrong chain identity, and malformed pin values fail closed.
- The result reports the signer IDs and quorum count while keeping trust-bundle provenance, witness-state independence, rollback resistance, and finality explicitly false.

## What this proves

The tests demonstrate that the verifier accepts three or four valid signatures from distinct test keys and rejects insufficient, duplicate, unknown, malformed, or invalid evidence.

## What this does not prove

The module does not:
- contact or operate witnesses;
- create or protect private keys;
- prove who controls the supplied public keys;
- prove that witnesses are independently administered;
- prove durable monotonic storage or detect a witness restored from an old backup;
- implement consensus among witnesses or resolve partial advancement;
- authenticate, persist, or distribute the trust bundle;
- protect against a compromised trust bundle or three colluding/compromised witnesses;
- provide MG-CHAIN consensus, validator activation, rollback resistance, or finality.

Test keys are ephemeral and generated only inside unit tests. Never use test keys or a trust bundle copied from the chain database as production trust material.

## Next gate

Before any adapter is connected, add and independently review witness persistence and anti-rollback behavior, signed per-witness append receipts, quorum collection and partial-advance reconciliation, trust-bundle provisioning and rotation, and adversarial tests for stale restores and conflicting same-sequence heads. Keep the node loopback-only throughout this work.
