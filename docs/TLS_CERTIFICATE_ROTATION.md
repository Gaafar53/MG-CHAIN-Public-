# MG-CHAIN TLS Certificate Rotation (Experimental)

Status: **operational design for the loopback-only TLS adapter; not a public-network procedure**.

This note documents the pin-overlap capability already supported by `verify_peer_certificate`. It does not implement automatic issuance, online trust updates, certificate-authority governance, or public TLS ingress. The peer transport must remain loopback-only until the public-testnet security gates are met.

## Identity model

Each TLS certificate fingerprint is mapped out of band to one MG peer ID. TLS certificate identity and the signed MG peer identity are checked separately and must resolve to the same peer. The TLS private key is transport material; it is not a validator signing key and must not be reused as one.

A peer pin is the lowercase SHA-256 digest of the complete DER-encoded certificate. The trust map may temporarily contain both the old and replacement certificate fingerprints, each mapped to the same peer ID. A revoked fingerprint is rejected even if it is still present in the trust map.

## Manual rotation sequence

1. **Prepare a replacement identity.** Generate the replacement TLS private key and certificate using an approved local process. Keep the private key owner-restricted and transfer it only through the operator's protected secret-management channel. Never commit or message the private key.
2. **Verify the binding out of band.** Compute the replacement certificate's SHA-256 fingerprint locally. The operator controlling the peer must confirm that fingerprint and the intended MG peer ID through an authenticated channel independent of the peer connection being rotated.
3. **Stage overlap on every participant.** Add the new fingerprint to every relevant inbound and outbound pin map, mapping it to the existing peer ID. Do not remove the old pin yet. Ensure all peers have the staged trust configuration before the serving certificate changes.
4. **Switch the certificate.** Install the replacement certificate/key pair and recreate the TLS context and listener. Current contexts load certificate material at creation; they do not hot-reload it. Keep the application peer identity and validator keys unchanged.
5. **Verify both directions.** From each operator's environment, perform the TLS handshake and signed MG peer handshake. Confirm the certificate fingerprint and signed peer ID bind to the expected identity. Do not treat a TLS PING or successful handshake as consensus participation or finality.
6. **Retire the old pin.** After all operators confirm the new certificate, remove the old fingerprint from trusted maps and add it to the revoked set. Restart/reload each relevant transport and verify that the replacement certificate is still accepted while the old certificate is rejected.
7. **Record the change.** Preserve an operator audit record of approval, fingerprint, peer ID, activation time, revocation time, and the recovery contact. Do not include private key contents.

If a key is suspected compromised, do not use the overlap window: distribute revocation through an authenticated out-of-band channel, remove the old pin, add it to the revoked set, and coordinate replacement keys before reconnecting the peer.

## Important limitations and release gates

- Pin maps and revocation sets are currently supplied by the operator to each process; there is no signed registry, coordinated update protocol, rollback protection, or live rotation service.
- The current adapter only permits literal loopback addresses. Do not port-forward it or bind it to a public interface.
- A trust-map update is not proof of peer-key custody, certificate issuance governance, validator membership, block commitment, or finality.
- Public testnet use additionally requires reviewed certificate issuance/rotation/revocation, secure public ingress, rate and connection limits, peer bootstrap, multi-host tests, fuzzing, independent security review, and a complete consensus commit/finality path.
- Never reuse a validator signing key as a TLS private key. Never commit generated private keys or identity files.

The test `test_certificate_rotation_allows_overlap_then_revokes_old_pin` verifies only the local pinning behavior: old and new certificates can overlap for the same peer ID, and the old fingerprint can then be rejected while the new one remains accepted. It is not a deployment or security audit.
