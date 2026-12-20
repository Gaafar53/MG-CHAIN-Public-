# Protocol V2 Integration Contract

Status: **isolated V2 commit/recovery prototype; not activated**. The V1 canonical pipeline remains unchanged.

## 1. Activation boundary

A node MUST select exactly one protocol version for a chain height from trusted, authenticated chain configuration. It MUST NOT infer the version from a block's shape, accept a peer's version claim as authority, or silently fall back after validation failure.

V2 now has a separate execution/staging pipeline, a SQLite V2CommitStore that can advance its own V2 tip after PREVOTE and PRECOMMIT verification, and a read-only trusted-recovery verifier. These components are isolated from the V1 canonical pipeline and are not wired into node startup, V1 persistence, or peer synchronization. Their existence does not activate V2.

## 2. Versioned wire envelopes

Every future V2 network message MUST carry all of:
- network = "MG-CHAIN"
- chain_id = 7737005
- protocol_version = 2
- a message type and bounded canonical payload.

A handshake MUST exchange supported versions and the locally configured active version. A peer with no mutually supported active version MUST be rejected; there is no implicit downgrade. A peer cannot activate V2 by advertising it.

The current peer synchronization path remains V1-only. The isolated
`mg_chain_protocol_negotiation_v2.py` module now defines and tests a bounded
`VERSION_HELLO` envelope containing supported versions and a locally configured
active version. It rejects unsorted/duplicate versions, context mismatches,
active-version disagreement, and implicit downgrade. It is not wired into node
startup or the current V1 peer runtime; V2 network negotiation and
synchronization remain unactivated.

## 3. Genesis manifest

A V2 activation requires a separately versioned, deterministic genesis manifest. The current candidate manifest commits to network, chain ID, protocol version, token symbol/decimals, total supply, allocation map, validator public keys, activation height, and canonicalization/hash identifiers. Balances and nonces use canonical uint256 decimal strings. Python and JavaScript golden vectors cover the manifest hash and numeric boundaries.

The operator-pinned genesis hash and manifest are explicit trust inputs to verify_trusted_recovery_v2; they must be distributed and reviewed independently of the SQLite database. The historical V1 genesis and hashes remain immutable. V2 must not reinterpret or overwrite them.

## 4. Hash and execution domains

V2 uses distinct domains:
- MG-CHAIN-TRANSACTION-v2\0
- MG-CHAIN-BLOCK-ENVELOPE-v2\0
- MG-CHAIN-STATE-v2\0
- MG-CHAIN-PHASE-VOTE-v2\0

V1 hashes and signatures are not valid V2 identifiers or votes. A V2 block must be validated and executed only by V2 code; a V1 block only by V1 code. Cross-version parent links are forbidden unless a future, separately specified migration checkpoint defines the exact transition.

## 5. Consensus evidence and commit boundary

V2 vote messages bind protocol version, network, chain ID, height, round, phase, block hash, parent hash, and validator identity under a V2 signature domain. The V2 staging pipeline verifies a PREVOTE quorum but does not commit.

The separate V2CommitStore.commit_block_v2 revalidates the staged candidate, verifies a matching PRECOMMIT quorum, requires signed round-change/safe-value evidence for non-zero rounds, and atomically writes the V2 block/state/certificates and its local canonical tip. This is a local commit-store primitive, not proof of an operational distributed consensus network or independent validator operation.

The store deliberately reports finalized: false. A PRECOMMIT quorum and local SQLite tip advancement must not be described as production finality. V1 vote signatures MUST NOT authorize V2 blocks, and no V1 vote may be re-labeled as V2.

## 6. Persistence and recovery isolation

The V1 CandidateStore and PeerSyncJournal remain V1 components. V2 uses a separate V2CommitStore schema and tip table. No V2 block may be inserted into the V1 candidate journal, and no V1 state may be loaded into the V2 executor.

Two recovery levels must be distinguished:
- V2CommitStore.verify_recovery() checks local SQLite structure, block links, state roots, and tip consistency. It does not authenticate the database against an operator-pinned genesis or verify stored vote signatures.
- verify_trusted_recovery_v2 additionally requires an externally pinned genesis manifest/hash and a trusted validator-key map, verifies PREVOTE/PRECOMMIT and persisted higher-round evidence, and replays state from genesis. It is read-only and currently supports only the single validator set committed in the genesis manifest; validator-set epoch transitions are not supported.

Neither recovery API activates V2, integrates with node startup, or establishes production finality.

## 7. Peer synchronization

The current peer synchronization path verifies V1 blocks and certificates and must reject V2 envelopes. A future V2 sync path must negotiate protocol version before requesting data, validate every block against trusted local parent state and configured validators, enforce resource limits, and journal candidates separately. Remote peers are transport sources, not authorities.

## 8. Migration and compatibility

There is no automatic migration from V1 to V2. A future migration requires:
1. reviewed activation height and deterministic transition checkpoint;
2. an explicit mapping of balances, nonces, validators, and supply;
3. independently reproduced genesis/transition hashes;
4. rollback/recovery rules and replay protection;
5. cross-version rejection tests;
6. validator-set epoch/transition rules and historical trust configuration;
7. security review and multi-operator testnet evidence.

Until then, V1 remains the existing canonical path and V2 remains an isolated prototype. No public-mainnet, live decentralized network, or production-finality claim is authorized by this document.
