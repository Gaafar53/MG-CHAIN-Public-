# MG-CHAIN V4 Signed-Transfer Candidate

Status: **isolated protocol candidate; linked to an unfrozen Genesis for height-1 staging and recoverable candidate journaling only; not connected to consensus, canonical commit, or public-network operation**.

This design addresses a security gap in the V2/V3 transfer prototypes: those formats accept a sender account string without proving control of the account. The V4 modules introduce experimental ownership verification, deterministic local state execution, an isolated block envelope, an unfrozen Genesis manifest, height-1 candidate staging, signed vote/quorum-certificate evidence with V4-specific domains, and a SQLite candidate journal that re-verifies quorum evidence and re-executes state on recovery using caller-supplied trust anchors. A separate local SQLite vote journal stores a validator's vote before returning it and rejects a different target/round for the same height and phase. These stores are not integrated with a consensus state machine and cannot detect database rollback/replacement; there is no safe unlock rule, canonical commit, or finality. V2/V3 hashes and state formats are unchanged.

## Candidate format

- Protocol version: `4`; network and chain ID are included in the signed message.
- Address: `mg4-` followed by the lowercase SHA-256 digest of the canonical P-256 SubjectPublicKeyInfo DER, domain-separated with `MG-CHAIN-ACCOUNT-v4\0`.
- Transfer: sender, recipient, amount, and nonce; amounts and nonces are canonical uint256 decimal strings.
- Public key: canonical base64-encoded P-256 SPKI DER.
- Signature: base64-encoded ASN.1 DER ECDSA P-256 signature over canonical JSON, prefixed by `MG-CHAIN-SIGNED-TRANSFER-v4\0`; signatures are normalized to and checked for canonical low-S form.
- Transaction ID: SHA-256 over the canonical unsigned envelope with its own v4 domain. It is stable across valid randomized ECDSA signatures for the same transaction intent. The V4 block envelope includes the signature in its block hash and re-verifies every transaction.

The sender address is derived from the signing key and cannot be chosen independently in the transfer payload. A signature for another network, chain ID, protocol version, transaction type, sender, recipient, amount, or nonce is rejected.

## Required work before use

1. Review the address derivation, signature encoding, transaction-ID semantics, ECDSA malleability policy, and error handling independently.
2. Decide and freeze the V4 genesis manifest, allocations, account/address schema, and state-root format.
3. Freeze and review a V4 genesis manifest, then integrate block/state execution with the approved manifest and validator configuration; current height-1 staging can optionally verify PREVOTE/PRECOMMIT quorum signatures, but has no consensus state machine or anti-equivocation locks.
4. Add Python/JavaScript golden vectors for address derivation, signing payload, transaction ID, block hash, and state root.
5. Integrate the V4 evidence-only vote helpers and local vote journal with a reviewed consensus state machine, rollback-resistant anti-equivocation, candidate staging, canonical commit, recovery, and synchronization, with cross-version rejection tests.
6. Add adversarial tests for malformed/non-canonical keys and signatures, wrong network/chain, wrong sender key, replayed nonce, duplicate transaction, and consensus disagreement.
7. Keep `transaction_authentication_reviewed` false until implementation, tests, protocol review, and independent security review provide evidence.

## Explicit limitations

These modules build/verify signed transfer objects, build an unfrozen genesis candidate, execute against in-memory candidate state, and persist recoverable candidate records. Candidate persistence is not canonical durable commit and depends on externally pinned Genesis/validator-set anchors; neither local SQLite store is resistant to administrator rollback. The modules do not provide an approved/frozen genesis, wallet, key storage, fees, mempool, block production, consensus, canonical finality, networking, or validator operations. The local unit tests are not an audit or a release decision. Do not use them to hold value or advertise a public MG-CHAIN network.
