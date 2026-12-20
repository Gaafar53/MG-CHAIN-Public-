"""TLS 1.3 mutual-authentication helpers for a future MG-CHAIN peer transport.

This module creates hardened SSL contexts and maps the authenticated TLS
certificate to an operator-pinned MG peer identity. It does not open sockets
or change the loopback-only experimental runtime.
"""
import hashlib
import re
import ssl

TLS_VERSION = ssl.TLSVersion.TLSv1_3
_FINGERPRINT_RE = re.compile(r"^[0-9a-f]{64}$")


class PeerTLSConfigError(ValueError):
    """Invalid TLS configuration or untrusted TLS peer certificate."""


def create_server_context(*, certfile, keyfile, client_ca_file):
    """Create a TLS 1.3 server context requiring a trusted client certificate."""
    if not certfile or not keyfile or not client_ca_file:
        raise PeerTLSConfigError("Server certificate, key, and client CA are required")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = TLS_VERSION
    context.maximum_version = TLS_VERSION
    context.options |= ssl.OP_NO_COMPRESSION
    context.verify_mode = ssl.CERT_REQUIRED
    try:
        context.load_cert_chain(certfile=certfile, keyfile=keyfile)
        context.load_verify_locations(cafile=client_ca_file)
    except (OSError, ssl.SSLError) as error:
        raise PeerTLSConfigError("Unable to load server TLS identity or client trust") from error
    return context


def create_client_context(*, certfile, keyfile, server_ca_file):
    """Create a TLS 1.3 client context requiring server CA and hostname checks."""
    if not certfile or not keyfile or not server_ca_file:
        raise PeerTLSConfigError("Client certificate, key, and server CA are required")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = TLS_VERSION
    context.maximum_version = TLS_VERSION
    context.options |= ssl.OP_NO_COMPRESSION
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    try:
        context.load_cert_chain(certfile=certfile, keyfile=keyfile)
        context.load_verify_locations(cafile=server_ca_file)
    except (OSError, ssl.SSLError) as error:
        raise PeerTLSConfigError("Unable to load client TLS identity or server trust") from error
    return context


def verify_peer_certificate(cert_der, trusted_fingerprints, revoked_fingerprints=None):
    """Return the pinned MG peer ID for a DER certificate, failing closed.

    trusted_fingerprints is an operator-managed mapping:
        lowercase_sha256_certificate_fingerprint -> mgp peer ID

    The mapping must be provisioned out of band. Certificate trust-chain
    validation is performed by the SSL context before this function is called.
    """
    if not isinstance(cert_der, bytes) or not cert_der:
        raise PeerTLSConfigError("A peer TLS certificate is required")
    if not isinstance(trusted_fingerprints, dict) or not trusted_fingerprints:
        raise PeerTLSConfigError("An explicit TLS peer fingerprint allowlist is required")
    if revoked_fingerprints is None:
        revoked_fingerprints = set()
    if (not isinstance(revoked_fingerprints, (set, frozenset, list, tuple))
            or any(not isinstance(value, str)
                   or not _FINGERPRINT_RE.fullmatch(value)
                   for value in revoked_fingerprints)):
        raise PeerTLSConfigError("Malformed TLS revoked-fingerprint set")
    for fingerprint, peer_id in trusted_fingerprints.items():
        if (not isinstance(fingerprint, str)
                or not _FINGERPRINT_RE.fullmatch(fingerprint)
                or not isinstance(peer_id, str)
                or not peer_id.startswith("mgp1-")):
            raise PeerTLSConfigError("Malformed TLS peer fingerprint allowlist")
    fingerprint = hashlib.sha256(cert_der).hexdigest()
    if fingerprint in revoked_fingerprints:
        raise PeerTLSConfigError("TLS certificate fingerprint is revoked")
    peer_id = trusted_fingerprints.get(fingerprint)
    if peer_id is None:
        raise PeerTLSConfigError("TLS certificate fingerprint is not trusted")
    return peer_id
