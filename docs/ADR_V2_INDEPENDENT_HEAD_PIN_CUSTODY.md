# ADR: Independent Custody for V2 Checkpoint Head Pins

**Status: proposed architecture; no provider selected, provisioned, or connected.**  
**Scope: local-development design decision only. This ADR does not authorize public networking or production deployment.**

## Context

The V2 checkpoint history can be internally valid after restoring an older signed SQLite snapshot. The external head-pin verifier detects that condition only when the expected pin is obtained from a trust source outside the checkpoint provider's rollback and failure domain.

The repository currently has:
- a checkpoint-provider protocol and authenticated history adapter;
- an external head-pin verifier;
- a head-pin provider protocol with authenticated reads and compare-and-advance orchestration;
- tests using in-memory fakes and a file-backed SQLite checkpoint reference implementation.

It does **not** have a concrete independent pin service, independently administered witnesses, a monotonic hardware counter, or an anti-rollback guarantee.

## Decision

Adopt a **four-witness, 3-of-4 signed head-pin quorum** as the target architecture to evaluate before any implementation is connected.

This is a design target, not a claim that four suitable operators or services currently exist. No vendor, cloud account, endpoint, key, or witness is selected by this ADR.

Each witness would maintain its own durable, append-only sequence of accepted pins. A pin binds:
- chain ID;
- genesis hash;
- monotonically increasing sequence;
- canonical checkpoint record hash.

A witness signs an advance only after verifying the previous sequence and previous pin hash, and only if the proposed value is the exact next sequence. The client accepts a head only when at least three distinct, authorized witness signatures agree byte-for-byte on the same canonical pin.

The witness set, public keys, quorum threshold, and key-rotation policy must be provisioned in a separately retained trust bundle. The trust bundle must not be sourced solely from the chain database or from the witnesses being verified.

## Why this target

A single remote database or object store can still be rolled back by its administrator, backup restore process, or compromised control plane. A second SQLite file on the same phone is not an independent trust domain. A hardware-backed signing key is also insufficient unless the device/service documents and enforces a suitable monotonic state primitive.

A multi-witness quorum can reduce dependence on one storage administrator and one backup/restore domain. With four independently administered witnesses and a 3-of-4 threshold, any two quorums intersect in at least two witnesses. Under the explicit assumption that at most one witness is Byzantine and honest witnesses durably refuse conflicting advances, that intersection contains an honest witness that will not sign conflicting histories.

This is not a universal proof of safety: collusion, common-mode compromise, compromised trust bundles, weak witness persistence, or violations of the one-Byzantine-witness assumption can defeat the design. Independence must be demonstrated operationally, not inferred from different product names or cloud regions.

## Required witness contract

A concrete adapter is not acceptable until it specifies and tests all of the following:

1. **Identity and authorization:** distinct witness identities; authenticated requests; pinned public keys; explicit enrollment and revocation.
2. **Monotonic append:** durable sequence state; exact-next-sequence validation; refusal to sign two different pins at the same sequence.
3. **Quorum evidence:** canonical signed statements; distinct-witness counting; strict 3-of-4 threshold; rejection of duplicate identities and conflicting pins.
4. **Concurrency:** atomic compare-and-advance semantics per witness; concurrent attempts cannot both advance from the same predecessor.
5. **Crash reconciliation:** checkpoint append precedes witness advancement. If only some witnesses advance, halt trusted recovery and reconcile signed witness histories; never silently roll back or infer success from local state.
6. **Persistence and restore:** documented backup/restore controls. A restored witness must detect that its local state is stale before signing again, using an independently retained monotonic anchor or an independently verifiable append-only audit source.
7. **Key lifecycle:** rotation, revocation, compromise response, and trust-bundle updates requiring an independently authorized process.
8. **Operations:** independent administrators and credentials, audit evidence, retention, availability objectives, outage handling, and a documented recovery procedure.
9. **Privacy and scope:** no public chain endpoint, public peer listener, or public user data is needed for this checkpoint-custody function.

## Alternatives considered

| Option | Assessment |
|---|---|
| Same-device SQLite or another local file | Rejected: shares device and restore domain; no independent anti-rollback anchor. |
| One remote database or object store | Insufficient alone: a privileged operator or restore path may roll back the head. Could be used as one witness's storage, not as the trust model. |
| One hardware-backed signing key | Insufficient alone: signing-key protection does not imply a monotonic counter or non-restorable state. |
| One managed transparency/log service | Potentially useful as an audit witness, but must be assessed for operator rollback powers, consistency guarantees, retention, and independent verification. |
| Four independent witnesses, 3-of-4 | Selected as target for evaluation: avoids a single storage authority, subject to the assumptions and operational requirements above. |

## Safe implementation sequence

1. Keep the current protocol and local loopback node unchanged.
2. Write a threat model and a vendor-neutral witness conformance test suite.
3. Evaluate candidate services against the requirements above using their current, published technical guarantees.
4. Obtain explicit authorization before creating accounts, storing keys, or sending any project data to an external service.
5. Implement one adapter only after a provider is selected; test outages, stale restore, conflicting signatures, partial quorum advancement, key rotation, and recovery.
6. Independently review the implementation and trust-bundle provisioning.
7. Only then consider a local startup integration. It must remain loopback-only and must not imply consensus finality or public-network readiness.

## Non-goals and claims

This ADR does not implement a witness service, select a vendor, provision credentials, create a remote account, or connect the local node to the internet. It does not establish consensus, validator activation, block finality, production readiness, or legal/security certification.

Until a concrete provider and its independent trust domain are implemented and verified, all existing results must continue to report:
- `pin_provider_independence_established: false`;
- `rollback_resistant: false`;
- `finalized: false`.

## Acceptance gates for a future adapter

A future implementation must demonstrate, with reproducible tests and documented operational evidence:
- valid 3-of-4 signatures accepted for one canonical head;
- fewer than three signatures rejected;
- duplicate witness identities do not increase quorum;
- conflicting same-sequence pins rejected;
- stale witness restore detected before it can sign;
- concurrent advances cannot create conflicting accepted heads;
- partial witness advancement stops the client and is safely reconciled;
- loss or rotation of a witness key follows the independently authorized trust-bundle process;
- loss of the local chain/checkpoint database does not roll back the independently retained quorum head.

Passing software tests alone is not proof that real-world operator independence or hardware monotonicity exists. Those properties require evidence from the selected providers and their operational controls.
