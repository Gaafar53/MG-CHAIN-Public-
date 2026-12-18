# Authenticated Peer Protocol — Experimental

Status: **protocol primitives and tests only; no public listener or peer discovery**.

## Handshake

1. The connecting peer sends HELLO with the MG-CHAIN network/chain/protocol
   identity, its peer ID, public P-256 key, and a fresh 32-byte client nonce.
2. The receiver checks the public key against an out-of-band pinned peer list
   and replies with a fresh server nonce and a signature over both identities,
   both nonces, and the protocol context.
3. The client verifies the server against its own pinned peer list and signs
   the same transcript in AUTH.
4. The receiver verifies the client signature and atomically consumes the
   client nonce in a durable SQLite replay guard before accepting the peer.
5. The receiver returns a signed ACK bound to the same transcript.

Private keys never enter messages. Trust is based on manually provisioned
public keys; this module does not implement a public PKI or peer discovery.

## Framing and limits

Messages use canonical ASCII JSON with a four-byte big-endian length prefix.
Frames larger than 64 KiB, malformed JSON, truncated frames, and non-object
payloads are rejected. Async stream read/write helpers are provided.

## Security boundaries

The handshake primitives do not encrypt traffic, hide metadata, protect against
traffic analysis, or provide a complete secure channel. Production deployment
still needs TLS or an equivalently reviewed encrypted transport, connection
and read deadlines, rate limits, bounded peer quotas, authenticated bootstrap,
key rotation/revocation, fuzzing, and multi-process adversarial tests.

Do not expose a listener publicly or send real-value transactions through this
experimental component. It is not a production P2P network.
