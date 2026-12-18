# Authenticated phase-vote relay (experimental)

The peer runtime now supports a bounded `PHASE_VOTE` message over its
existing authenticated peer handshake.

## Receive path

1. The connection completes HELLO / CHALLENGE / AUTH / ACK against pinned
   peer identities.
2. The receiving node checks the vote's validator identity against its pinned
   validator public-key map.
3. It verifies the phase-vote signature and message encoding.
4. It passes the verified vote to the configured local `vote_handler`.
5. It returns `VOTE_ACK` only if the local handler accepts the message.

The sending helper `send_phase_vote` checks the signed acknowledgement and
returns `finalized: false`. An acknowledgement confirms only local message
acceptance; it is not a quorum certificate, block commit, or finality signal.

## Limits

- The runtime remains restricted to literal loopback IP addresses.
- Validator keys must be provisioned out of band; there is no peer discovery.
- The callback is responsible for feeding the vote into a separately reviewed
  consensus coordinator.
- This relay does not implement vote gossip fan-out, durable inbound vote
  storage, leader election, safe round changes, commit, fork choice, or finality.
- The current handshake does not provide TLS or transport encryption.

This feature is an experimental integration step, not a public P2P network or
Mainnet release.

## Independent peer-runtime integration test

The test suite now starts four independent `PeerNodeRuntime` instances,
each with its own signing key and replay-guard database. Three validator
process identities send signed PREVOTE messages to a receiving node over
separate authenticated TCP connections. The receiving node persists the
votes in its own SQLite journal and reports the quorum transition (1, 2, 3)
in signed acknowledgements. The test verifies the three distinct validator
identities in durable storage and confirms that no acknowledgement reports
finality.

This is an end-to-end socket integration test, but it still binds exclusively
to loopback in CI. It does not establish public Internet reachability,
production network security, Byzantine fault tolerance under adversarial
network conditions, block execution agreement, or canonical commit.
