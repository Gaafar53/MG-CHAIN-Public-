# MG-CHAIN Production Readiness

**Current status: NOT PRODUCTION READY.** This checklist describes engineering work required before any public production launch.

## Current verified boundaries

- The project has a local development network identity and Android-oriented client work.
- Peer identity and signed challenge/response authentication have experimental implementations.
- The current peer runtime is restricted to loopback addresses. It supports read-only status, optional signed phase-vote relay, and optional bounded synchronization-batch responses; it is not a public peer-discovery network.
- Relayed phase votes can be signature-checked and durably recorded against a configured validator set. A vote acknowledgement or observed quorum is not a canonical block commit or finality.
- Synchronization responses are candidate data only. The receiving side must validate entries locally; the runtime does not select forks or replace canonical state.
- Validator certificates can be checked and recorded, but the current implementation does not establish finality or commit blocks to canonical state.
- Experimental consensus foundations include fixed validator-set/quorum rules, signed PREVOTE/PRECOMMIT phases, a local PREVOTE gate, PRECOMMIT certificate verification, a durable PREVOTE-quorum lock store, signed round-change reports with durable anti-equivocation, and a durable round counter advanced only by a verified round-change quorum. These components remain local foundations; they do not provide a complete distributed BFT protocol, safe cross-round proposal selection, canonical commit, or finality.
- The protocol-v2 transfer candidate currently identifies a sender by an account string but does not verify a transaction signature or prove control of that account. It must not be used for public transfers until a versioned account/key binding, signed-transaction format, and adversarial verification tests are reviewed.
- An isolated V4 candidate now derives addresses from P-256 public keys, verifies domain-separated low-S transfer signatures, executes transfers in memory, and validates signed block envelopes. Certified staging, candidate storage, and deterministic recovery can extend beyond height 1 when the caller supplies the expected parent hash and parent state. Recovery compares that external state anchor with the stored parent state and re-executes the child, but does not authenticate the ancestry that binds the supplied parent state to its block hash; callers must independently validate that link. Optional PREVOTE/PRECOMMIT certificates remain quorum evidence only. A separate local SQLite vote journal persists one target per height and phase before returning a vote. These components are not integrated with a V4 consensus state machine; local database rollback/replacement is not prevented. Canonical commit, canonical-chain recovery, and peer networking remain absent. Genesis is not frozen; transaction authentication remains a blocked release gate.
- Local SQLite state can still be altered or rolled back by a device administrator.

## Implemented experimental peer primitives

- Signed HELLO/CHALLENGE/AUTH/ACK handshake bound to MG-CHAIN network,
  chain ID, protocol version, peer identities, and fresh nonces.
- Public-key pinning against an out-of-band trusted-peer allowlist.
- Durable replay protection for authenticated client nonces.
- Canonical JSON framing with a 64 KiB message limit and asyncio stream
  read/write helpers.
- Optional signed phase-vote relay with durable received-vote validation,
  duplicate handling, and conflicting-slot rejection.
- Optional bounded synchronization-batch serving; received entries remain
  unvalidated candidates.

These are protocol primitives and a loopback integration harness, not a
running public P2P network. The transport does not encrypt traffic. Automated
peer-runtime tests currently exercise client/server identities over loopback
within one test process; they do not demonstrate independently launched
processes, independently administered validators, or multi-host operation.
Do not expose the experimental runtime as a public service.

## Required engineering gates

### 1. Deterministic protocol and state machine
- Specify versioned wire messages, framing, size limits, timeouts, replay protection, and protocol negotiation.
- Define and verify signed transactions, cryptographic account ownership, nonce handling, chain-ID/domain separation, and deterministic state transitions; unsigned sender strings must never authorize transfers.
- Add clean-checkout CI tests for every consensus-critical rule.

### 2. Multi-peer networking
- Implement authenticated peer discovery and bootstrap.
- Add bounded peer counts, rate limits, connection quotas, and abuse protections.
- Test reconnects, duplicate peers, malformed messages, and intermittent mobile connectivity.
- Add independent-process loopback tests, then controlled multi-host tests after transport security and admission controls are reviewed.

### 3. Consensus and finality
- Select and document a consensus protocol.
- Define validator membership, quorum/finality, proposer rules, fork choice, equivocation handling, and recovery.
- Implement an atomic, crash-safe canonical commit path.
- Test conflicting histories, partitions, malicious peers, and restart recovery.

### 4. Independent validators
- Demonstrate at least three independently administered validator nodes with separate keys and persistent anti-equivocation protection.
- Test quorum behavior when validators are offline, partitioned, restarted, or misbehaving.
- Ensure validator-set changes are governed and independently verifiable.

### 5. Mobile operation
- Protect identity keys using platform-backed secure storage.
- Implement transactional persistence, recovery, and clear user controls.
- Measure battery, thermal, storage, and data usage on real devices.

### 6. Security and operations
- Complete an independent security review and threat model.
- Fuzz protocol parsers and run adversarial multi-node tests.
- Establish reproducible signed builds, key custody, monitoring, backups, upgrade policy, and incident response.

## Safe deployment rule

Do not expose the current experimental node to the public internet or port-forward its test port. Keep experiments on loopback or a trusted private network with explicit peer allowlists.

## Release acceptance

Do not describe MG-CHAIN as decentralized or production-ready until independent nodes on separate internet connections can authenticate, exchange and validate transactions and blocks, converge on the same finalized history, recover after disconnects and restarts, and reject conflicting or invalid histories in repeatable tests.

A successful unit test, APK build, local certificate check, or public source repository is not proof of a live blockchain.
