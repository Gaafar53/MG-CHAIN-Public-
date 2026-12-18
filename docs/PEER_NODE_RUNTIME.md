# Peer Node Runtime — Loopback Integration

Status: **two-node loopback test runtime only; not a public P2P network**.

The runtime composes the signed HELLO/CHALLENGE/AUTH/ACK handshake with
bounded frame I/O and a small authenticated message loop. It supports only
PING/PONG and a read-only STATUS response. Unknown messages are rejected.

Safety limits:
- Both server bind and client connect require a literal loopback IP address.
- Maximum concurrent authenticated/in-flight handlers is configurable from
  1 to 32; the default is 8.
- Handshake and idle read/write operations have bounded timeouts.
- Message framing remains limited to 64 KiB.
- Client nonces are checked through the durable replay guard.
- No transaction submission, block proposal, validator vote, or state mutation
  messages are accepted.

This runtime does not encrypt traffic, discover peers, synchronize blocks,
run consensus, or provide production-grade denial-of-service protection.
It intentionally refuses public interfaces. A future network implementation
requires reviewed encrypted transport, peer bootstrap governance, key
rotation/revocation, connection admission controls, fuzzing, multi-host tests,
and independent security review.
