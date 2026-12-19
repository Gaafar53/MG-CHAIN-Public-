# Peer Node Runtime — Loopback Integration

Status: **experimental loopback-only peer integration; not a public P2P network**.

The runtime composes the signed HELLO/CHALLENGE/AUTH/ACK handshake with
bounded frame I/O and an authenticated message loop. Its implemented message
families are:

- `PING` / `PONG` and read-only `STATUS` metadata.
- `PHASE_VOTE` relay, when a durable received-vote store or an explicit
  vote handler is configured. The durable store verifies configured
  validator signatures, rejects conflicting votes in a validator slot, and
  supports idempotent retransmission. Acknowledgement means local acceptance
  only; even a reported vote quorum is **not block finality**.
- `SYNC_REQUEST` / `SYNC_BATCH`, when a sync provider is configured.
  Responses are bounded to 1–32 entries and the client marks received entries
  as unvalidated. They must be independently validated before use.

Safety limits:
- Both server bind and client connect require a literal loopback IP address.
- Maximum concurrent authenticated/in-flight handlers is configurable from
  1 to 32; the default is 8.
- Handshake and idle read/write operations have bounded timeouts.
- Message framing remains limited to 64 KiB.
- Client nonces are checked through the durable replay guard.
- Unsupported messages are rejected. The runtime does not expose a canonical
  block-commit operation.

Test-scope clarification:
- The current automated peer-runtime tests create separate client and server
  identities and exercise the socket protocol over loopback, but instantiate
  both endpoints inside one Python test process.
- This is not yet a demonstrated pair of independently launched OS processes,
  independently administered devices, or hosts on separate networks.

The transport is **not encrypted**. The runtime does not provide peer
discovery, public bootstrap, production-grade denial-of-service protection,
distributed consensus, canonical commit, or finality. It intentionally
refuses non-loopback interfaces. A future network implementation requires
reviewed encrypted transport, peer bootstrap governance, key rotation and
revocation, connection admission controls, fuzzing, multi-process and
multi-host tests, and independent security review.
