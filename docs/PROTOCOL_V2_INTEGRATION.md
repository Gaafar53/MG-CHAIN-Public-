# Protocol V2 Integration Contract

Status: design contract only. Protocol v2 is **not activated**, and the v1 canonical pipeline remains unchanged.

## 1. Activation boundary

A node MUST select exactly one protocol version for a chain height from a trusted, authenticated chain configuration. It MUST NOT infer the version from a block's shape, accept a peer's version claim as authority, or silently fall back after validation failure.

Until an explicit activation manifest is reviewed and committed, the only production-facing interpretation is the existing experimental v1 path. The v2 module is a deterministic execution prototype and is not connected to consensus, persistence, or peer synchronization.

## 2. Versioned wire envelopes

Every future v2 network message MUST carry all of:
- `network = "MG-CHAIN"`
- `chain_id = 7737005`
- `protocol_version = 2`
- a message type and bounded canonical payload.

A handshake MUST exchange supported versions and the locally configured active version. A peer with no mutually supported active version MUST be rejected; there is no implicit downgrade. A peer cannot activate v2 by advertising it.

## 3. Genesis manifest

A v2 activation requires a separately versioned, deterministic genesis manifest. It must commit to network, chain ID, protocol version, token decimals, total supply, allocation map, validator-set identity/configuration, activation height, and canonicalization/hash algorithm identifiers. All balances and nonces use canonical uint256 decimal strings. The manifest hash must be independently reproduced by at least two implementations (Python and JavaScript) from published golden vectors.

The historical v1 genesis and hashes remain immutable. V2 must not reinterpret or overwrite them.

## 4. Hash and execution domains

V2 uses distinct domains:
- `MG-CHAIN-TRANSACTION-v2\0`
- `MG-CHAIN-BLOCK-ENVELOPE-v2\0`
- `MG-CHAIN-STATE-v2\0`

V1 hashes are not valid v2 identifiers. A v2 block must be validated and executed only by v2 code; a v1 block only by v1 code. Cross-version parent links are forbidden unless a future, separately specified migration checkpoint defines the exact transition.

## 5. Consensus and vote messages

The current `mg_chain_consensus_votes.py` signs protocol version 1 vote payloads under `MG-CHAIN-PHASE-VOTE-v1\0`. Those signatures MUST NOT authorize v2 blocks.

A future v2 vote format needs a new signature domain (for example, `MG-CHAIN-PHASE-VOTE-v2\0`), explicit protocol_version=2, chain ID, height, round, phase, block hash, parent hash, validator identity, and canonical serialization. The validator-set/quorum rules, lock/unlock safety, durable anti-equivocation journal, and certificate verifier must all be version-aware. No v1 vote may be re-labeled as v2.

A verified certificate alone is not a commit or finality proof unless the complete v2 consensus protocol specifies and implements that transition.

## 6. Persistence isolation

The existing `CandidateStore` and `PeerSyncJournal` are v1 components. They validate and store v1 state/block shapes. V2 data must use a separate versioned schema or a physically separate database until migration and recovery semantics have been reviewed. A store must persist protocol_version and verify it on every read; mixed-version rows must fail closed.

No v2 block may be inserted into the v1 candidate journal, and no v1 state may be loaded into the v2 executor.

## 7. Peer synchronization

The current peer synchronization path verifies v1 blocks and certificates. It must reject v2 envelopes. A future v2 sync path must negotiate protocol version before requesting data, validate every block against trusted local parent state and configured validators, enforce resource limits, and journal candidates separately. Remote peers are transport sources, not authorities.

## 8. Migration and compatibility

There is no automatic migration from v1 to v2. A future migration requires:
1. reviewed activation height and deterministic transition checkpoint;
2. an explicit mapping of balances, nonces, validators, and supply;
3. independently reproduced genesis/transition hashes;
4. rollback/recovery rules and replay protection;
5. cross-version rejection tests;
6. security review and multi-operator testnet evidence.

Until then, v1 remains unchanged and v2 remains an isolated prototype. No public-mainnet, token-transfer, or decentralization claim is authorized by this document.
