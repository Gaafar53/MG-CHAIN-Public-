"""Loopback-only TLS 1.3 adapter for the experimental MG peer runtime.

This adapter adds encrypted transport without changing the existing signed
application handshake. It deliberately accepts literal loopback addresses only.
It is a test integration boundary, not a public P2P service.
"""
import asyncio
import ipaddress

from mg_chain_tls_transport import (
    PeerTLSConfigError,
    verify_peer_certificate,
)


class TLSPeerTransportError(RuntimeError):
    """TLS peer transport configuration or authentication failure."""


def _loopback(host):
    try:
        address = ipaddress.ip_address(host)
    except ValueError as error:
        raise TLSPeerTransportError(
            "Only literal loopback IP addresses are allowed"
        ) from error
    if not address.is_loopback:
        raise TLSPeerTransportError(
            "TLS peer transport is restricted to loopback addresses"
        )
    return str(address)


def _validate_handler(runtime):
    handler = getattr(runtime, "_handle_connection", None)
    if not callable(handler):
        raise TLSPeerTransportError(
            "An existing peer runtime with a connection handler is required"
        )
    return handler


async def start_tls_peer_server(
    runtime, *, ssl_context, trusted_client_fingerprints,
    host="127.0.0.1", port=0, handshake_timeout=5,
):
    """Start a loopback TLS listener and pin the client cert before app frames."""
    host = _loopback(host)
    handler = _validate_handler(runtime)
    if not isinstance(trusted_client_fingerprints, dict) or not trusted_client_fingerprints:
        raise TLSPeerTransportError("An explicit client certificate allowlist is required")
    if type(port) is not int or not 0 <= port <= 65535:
        raise TLSPeerTransportError("port must be an integer from 0 to 65535")
    if type(handshake_timeout) not in (int, float) or not 0.5 <= handshake_timeout <= 30:
        raise TLSPeerTransportError("handshake_timeout must be between 0.5 and 30 seconds")

    async def authenticated_handler(reader, writer):
        try:
            tls_object = writer.get_extra_info("ssl_object")
            if tls_object is None:
                raise TLSPeerTransportError("TLS is required; plaintext is rejected")
            cert_der = tls_object.getpeercert(binary_form=True)
            tls_peer_id = verify_peer_certificate(cert_der, trusted_client_fingerprints)
            writer.mg_tls_peer_id = tls_peer_id
        except (PeerTLSConfigError, TLSPeerTransportError):
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass
            return
        await handler(reader, writer)

    return await asyncio.start_server(
        authenticated_handler,
        host=host,
        port=port,
        ssl=ssl_context,
        ssl_handshake_timeout=float(handshake_timeout),
        backlog=16,
        limit=65536,
    )


async def open_tls_peer_connection(
    host, port, *, ssl_context, server_hostname,
    trusted_server_fingerprints, timeout=5,
):
    """Open a pinned TLS connection to a loopback peer; caller runs app handshake."""
    host = _loopback(host)
    if type(port) is not int or not 1 <= port <= 65535:
        raise TLSPeerTransportError("port must be an integer from 1 to 65535")
    if not isinstance(server_hostname, str) or not server_hostname:
        raise TLSPeerTransportError("A TLS server hostname is required")
    if not isinstance(trusted_server_fingerprints, dict) or not trusted_server_fingerprints:
        raise TLSPeerTransportError("An explicit server certificate allowlist is required")
    if type(timeout) not in (int, float) or not 0.5 <= timeout <= 30:
        raise TLSPeerTransportError("timeout must be between 0.5 and 30 seconds")

    writer = None
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(
                host, port, ssl=ssl_context, server_hostname=server_hostname,
                limit=65536,
            ),
            timeout=float(timeout),
        )
        tls_object = writer.get_extra_info("ssl_object")
        if tls_object is None:
            raise TLSPeerTransportError("TLS is required; plaintext is rejected")
        cert_der = tls_object.getpeercert(binary_form=True)
        tls_peer_id = verify_peer_certificate(cert_der, trusted_server_fingerprints)
        writer.mg_tls_peer_id = tls_peer_id
        return reader, writer
    except (asyncio.TimeoutError, OSError, PeerTLSConfigError) as error:
        if writer is not None:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass
        raise TLSPeerTransportError("TLS peer connection or certificate pin failed") from error
