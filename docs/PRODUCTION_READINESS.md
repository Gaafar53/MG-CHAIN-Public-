# MG-CHAIN Production Readiness

**Current status: NOT PRODUCTION READY.** This checklist describes engineering work required before any public production launch.

## Current verified boundaries

- The project has a local development network identity and Android-oriented client work.
- Peer identity and signed challenge/response authentication have experimental implementations.
- The current node is read-only and is not a public peer-discovery network.
- Chain synchronization stores validated remote snapshots as candidates; it does not select forks or replace canonical state.
- Validator certificates can be checked and recorded, but the current implementation does not establish finality or commit blocks to canonical state.
- Experimental consensus foundations now include fixed validator-set/quorum rules, signed PREVOTE/PRECOMMIT phases, a local PREVOTE gate, PRECOMMIT certificate verification, a durable PREVOTE-quorum lock store, signed round-change reports with durable anti-equivocation, and a durable round counter advanced only by a verified round-change quorum. These components remain local foundations; they do not provide a complete distributed BFT protocol, safe cross-round proposal selection, canonical commit, or finality.
- Local SQLite state can still be altered or rolled back by a device administrator.

## Newly implemented experimental peer primitives

- Signed HELLO/CHALLENGE/AUTH/ACK handshake bound to MG-CHAIN network,
  chain ID, protocol version, peer identities, and fresh nonces.
- Public-key pinning against an out-of-band trusted-peer allowlist.
- Durable replay protection for authenticated client nonces.
- Canonical JSON framing with a 64 KiB message limit and asyncio stream
  read/write helpers.

These are protocol primitives, not a running P2P network. They do not encrypt
traffic and do not implement peer discovery, public listeners, connection
deadlines, rate limiting, bootstrap governance, key rotation, or production
operations. Do not expose them as a public service.

## Required engineering gates

### 1. Deterministic protocol and state machine
- Specify versioned wire messages, framing, size limits, timeouts, replay protection, and protocol negotiation.
- Specify signed transactions, nonce handling, chain-ID enforcement, and deterministic state transitions.
- Add clean-checkout CI tests for every consensus-critical rule.

### 2. Multi-peer networking
- Implement authenticated peer discovery and bootstrap.
- Add bounded peer counts, rate limits, connection quotas, and abuse protections.
- Test reconnects, duplicate peers, malformed messages, and intermittent mobile connectivity.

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
