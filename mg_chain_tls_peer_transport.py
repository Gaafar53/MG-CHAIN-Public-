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

from mg_chain_peer_protocol import (
    PeerProtocolError, create_hello, verify_challenge, create_auth,
    verify_ack, read_frame, write_frame,
)
from mg_chain_peer_runtime import negotiate_client_version


class TLSPeerTransportError(RuntimeError):
    """TLS peer transport configuration or authentication failure."""


def _loopback(host):
    if not isinstance(host, str) or not host:
        raise TLSPeerTransportError("A literal loopback IP address is required")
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
    revoked_client_fingerprints=None, host="127.0.0.1", port=0,
    handshake_timeout=5,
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
            tls_peer_id = verify_peer_certificate(
                cert_der, trusted_client_fingerprints, revoked_client_fingerprints
            )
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
    trusted_server_fingerprints, revoked_server_fingerprints=None, timeout=5,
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
        tls_peer_id = verify_peer_certificate(
            cert_der, trusted_server_fingerprints, revoked_server_fingerprints
        )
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


async def ping_tls_peer(
    host, port, *, signing_key, trusted_servers, ssl_context,
    server_hostname, trusted_server_fingerprints, version_negotiation=None,
    revoked_server_fingerprints=None, timeout=5,
):
    """Perform TLS pinning and the signed MG peer handshake before PING."""
    reader = writer = None
    try:
        reader, writer = await open_tls_peer_connection(
            host, port, ssl_context=ssl_context,
            server_hostname=server_hostname,
            trusted_server_fingerprints=trusted_server_fingerprints,
            revoked_server_fingerprints=revoked_server_fingerprints,
            timeout=timeout,
        )
        hello = create_hello(signing_key)
        await asyncio.wait_for(write_frame(writer, hello), timeout=float(timeout))
        challenge = await asyncio.wait_for(read_frame(reader), timeout=float(timeout))
        verify_challenge(hello, challenge, trusted_servers)
        tls_peer_id = getattr(writer, "mg_tls_peer_id", None)
        if tls_peer_id != challenge.get("server_peer_id"):
            raise TLSPeerTransportError(
                "TLS certificate identity does not match signed server identity"
            )
        auth = create_auth(signing_key, hello, challenge)
        await asyncio.wait_for(write_frame(writer, auth), timeout=float(timeout))
        ack = await asyncio.wait_for(read_frame(reader), timeout=float(timeout))
        verify_ack(hello, challenge, ack, trusted_servers)
        negotiated_version = await negotiate_client_version(
            reader, writer, version_negotiation, timeout)
        await asyncio.wait_for(
            write_frame(writer, {"type": "PING"}), timeout=float(timeout)
        )
        pong = await asyncio.wait_for(read_frame(reader), timeout=float(timeout))
        if pong != {"type": "PONG"}:
            raise TLSPeerTransportError("Unexpected response to TLS peer PING")
        return {
            "authenticated": True,
            "server_peer_id": challenge["server_peer_id"],
            "ping": "PONG",
            "transport": "TLS1.3_LOOPBACK_ONLY",
            **({"protocol_version": negotiated_version}
               if negotiated_version is not None else {}),
        }
    except (asyncio.TimeoutError, OSError, PeerProtocolError) as error:
        raise TLSPeerTransportError(
            "TLS peer application authentication failed"
        ) from error
    finally:
        if writer is not None:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass



async def request_tls_block_batch(
    host, port, *, signing_key, trusted_servers, ssl_context,
    server_hostname, trusted_server_fingerprints, from_height,
    max_blocks=32, version_negotiation=None,
    revoked_server_fingerprints=None, timeout=5,
):
    """Fetch a bounded batch over pinned TLS; entries remain untrusted."""
    host = _loopback(host)
    if type(port) is not int or not 1 <= port <= 65535:
        raise TLSPeerTransportError("port must be an integer from 1 to 65535")
    if type(from_height) is not int or from_height < 1:
        raise TLSPeerTransportError("from_height must be a positive integer")
    if type(max_blocks) is not int or not 1 <= max_blocks <= 32:
        raise TLSPeerTransportError("max_blocks must be between 1 and 32")
    if type(timeout) not in (int, float) or not 0.5 <= timeout <= 30:
        raise TLSPeerTransportError("timeout must be between 0.5 and 30 seconds")

    reader = writer = None
    try:
        reader, writer = await open_tls_peer_connection(
            host, port, ssl_context=ssl_context,
            server_hostname=server_hostname,
            trusted_server_fingerprints=trusted_server_fingerprints,
            revoked_server_fingerprints=revoked_server_fingerprints,
            timeout=timeout,
        )
        hello = create_hello(signing_key)
        await asyncio.wait_for(write_frame(writer, hello), timeout=float(timeout))
        challenge = await asyncio.wait_for(read_frame(reader), timeout=float(timeout))
        verify_challenge(hello, challenge, trusted_servers)
        tls_peer_id = getattr(writer, "mg_tls_peer_id", None)
        if tls_peer_id != challenge.get("server_peer_id"):
            raise TLSPeerTransportError(
                "TLS certificate identity does not match signed server identity"
            )
        auth = create_auth(signing_key, hello, challenge)
        await asyncio.wait_for(write_frame(writer, auth), timeout=float(timeout))
        ack = await asyncio.wait_for(read_frame(reader), timeout=float(timeout))
        verify_ack(hello, challenge, ack, trusted_servers)
        negotiated_version = await negotiate_client_version(
            reader, writer, version_negotiation, timeout)
        await asyncio.wait_for(write_frame(writer, {
            "type": "SYNC_REQUEST",
            "from_height": from_height,
            "max_blocks": max_blocks,
        }), timeout=float(timeout))
        response = await asyncio.wait_for(read_frame(reader), timeout=float(timeout))
        if (not isinstance(response, dict)
                or set(response) != {
                    "type", "network", "chain_id", "from_height", "entries"
                }
                or response.get("type") != "SYNC_BATCH"
                or response.get("network") != "MG-CHAIN"
                or type(response.get("chain_id")) is not int
                or response.get("chain_id") != 7737005
                or type(response.get("from_height")) is not int
                or response.get("from_height") != from_height
                or not isinstance(response.get("entries"), list)
                or len(response["entries"]) > max_blocks):
            raise TLSPeerTransportError("Peer returned an invalid TLS sync batch")
        return {
            "authenticated": True,
            "server_peer_id": challenge["server_peer_id"],
            "from_height": from_height,
            "entries": response["entries"],
            "transport": "TLS1.3_LOOPBACK_ONLY",
            "validated": False,
            "committed": False,
            "finalized": False,
            **({"protocol_version": negotiated_version}
               if negotiated_version is not None else {}),
        }
    except (asyncio.TimeoutError, OSError, PeerProtocolError) as error:
        raise TLSPeerTransportError(
            "TLS peer synchronization request failed"
        ) from error
    finally:
        if writer is not None:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass


async def fetch_and_validate_tls_block_batch(
    host, port, *, signing_key, trusted_servers, ssl_context,
    server_hostname, trusted_server_fingerprints, validator_public_keys,
    parent_state, start_height, start_parent_hash, max_blocks=32,
    version_negotiation=None, revoked_server_fingerprints=None, timeout=5,
):
    """Fetch over pinned TLS, then verify quorum, continuity, and execution.

    The result is staged in memory only. This helper never persists, commits,
    finalizes, or changes a canonical chain tip.
    """
    from mg_chain_sync import BlockSyncError, validate_block_batch

    response = await request_tls_block_batch(
        host, port, signing_key=signing_key,
        trusted_servers=trusted_servers, ssl_context=ssl_context,
        server_hostname=server_hostname,
        trusted_server_fingerprints=trusted_server_fingerprints,
        from_height=start_height, max_blocks=max_blocks,
        version_negotiation=version_negotiation,
        revoked_server_fingerprints=revoked_server_fingerprints,
        timeout=timeout,
    )
    try:
        validation = validate_block_batch(
            response["entries"], validator_public_keys, parent_state,
            start_height=start_height,
            start_parent_hash=start_parent_hash,
        )
    except BlockSyncError as error:
        raise TLSPeerTransportError(
            "TLS peer supplied a block batch that failed local validation"
        ) from error

    return {
        "authenticated": True,
        "server_peer_id": response["server_peer_id"],
        "transport": response["transport"],
        "validation": validation,
        "validated": True,
        "persisted": False,
        "committed": False,
        "finalized": False,
        "canonical_chain_changed": False,
    }
