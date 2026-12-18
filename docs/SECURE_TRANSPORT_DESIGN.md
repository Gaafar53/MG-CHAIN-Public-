# MG-CHAIN Secure Transport Design (Draft)

**Status: DESIGN ONLY — NOT IMPLEMENTED, NOT ENABLED, NOT A PUBLIC SERVICE.**

This document defines a conservative boundary for a future peer transport. It does not authorize opening ports, changing the loopback runtime, or operating public validators.

## Existing verified boundary

- `mg_chain_peer_runtime.py` is a loopback-only experimental harness.
- It rejects non-loopback bind and connect addresses.
- `mg_chain_peer_protocol.py` provides bounded canonical JSON framing and a signed P-256 HELLO/CHALLENGE/AUTH/ACK exchange with pinned peer identities and replay protection.
- The existing handshake does **not** encrypt traffic.
- The current peer runtime and consensus implementation are not production-ready and do not establish canonical commit/finality.

## Non-negotiable compatibility rule

Keep the current loopback runtime unchanged as a test harness. Any future transport must be a separate implementation behind a narrow interface. No environment variable, command-line flag, or configuration option may silently relax the loopback address guard.

## Proposed transport layers

1. **Transport security:** TLS 1.3 with certificate verification on both ends (mutual TLS). Reject plaintext connections in the network transport.
2. **Peer identity:** bind the authenticated TLS certificate public key to the existing MG-CHAIN peer identity and an operator-managed allowlist. A successful TLS handshake alone is not sufficient authorization.
3. **Application authentication:** retain the versioned signed peer handshake, network/chain binding, fresh nonces, replay protection, and canonical message framing. TLS does not replace application-level peer authorization.
4. **Resource limits:** enforce connection quotas, handshake deadlines, idle deadlines, bounded frame sizes, bounded queues, rate limits, and graceful shutdown before accepting application messages.
5. **Separation of duties:** network identity keys must be distinct from validator signing keys. Never transmit private keys. Keep administrative/status endpoints off the peer listener.
6. **Mobile constraints:** document reconnect/backoff behavior, data use, battery use, and safe shutdown. Do not assume a mobile carrier address is publicly reachable.

## Certificate and trust policy

- Use a reviewed certificate issuance and rotation process before implementation.
- Require certificate-chain and hostname/SAN verification where a CA model is selected; for a private operator-managed PKI, require explicit trust anchors and peer identity binding.
- Reject expired, not-yet-valid, unknown, revoked (when revocation is supported by the chosen PKI), and identity-mismatched certificates.
- Do not disable certificate verification or accept arbitrary self-signed certificates.
- Keep trust-store updates auditable and fail closed if trust configuration is missing or malformed.

## Required tests before any multi-host trial

- TLS version and cipher policy tests.
- Unknown CA, expired certificate, wrong hostname/SAN, wrong peer identity, and certificate/key mismatch rejection.
- Application handshake replay, wrong chain ID, wrong protocol version, and untrusted peer rejection.
- Oversized/malformed frames, slow handshake, idle timeout, connection exhaustion, rate-limit, and shutdown tests.
- No plaintext fallback and no automatic downgrade.
- Confirm the loopback runtime remains loopback-only.
- Independent operators must demonstrate connectivity and identical verified data on separate networks before a limited testnet review.

## Deployment gates

1. Complete and review this design and a transport threat model.
2. Implement the new TLS transport in a separate module with no public bind default.
3. Add adversarial tests and CI coverage.
4. Conduct an independent security review.
5. Only then consider a supervised, limited multi-host test using non-value test assets and explicit operator allowlists.

## Current status statement

MG-CHAIN is not a public testnet or production network. A successful outbound HTTPS request from a phone proves only outbound web connectivity; it does not prove inbound reachability or public peer availability. Do not port-forward or expose the current experimental peer runtime.
