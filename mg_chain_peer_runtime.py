"""Loopback-only authenticated MG-CHAIN peer runtime.

This is a bounded integration harness for testing two nodes on one host.
It deliberately refuses non-loopback bind/connect addresses and only supports
PING/PONG and a read-only STATUS response. It is not a public P2P service.
"""
import asyncio
import ipaddress
import inspect
import json
from mg_chain_peer_protocol import MAX_FRAME_BYTES
from mg_chain_peer_limits_v2 import V2PeerAdmissionError
from mg_chain_protocol_negotiation_v2 import (
    VersionNegotiationError, create_version_hello, negotiate_version,
)

from mg_chain_peer_protocol import (
    PeerProtocolError, ReplayGuard, create_hello, verify_hello,
    create_challenge, verify_challenge, create_auth, verify_auth,
    create_ack, verify_ack, read_frame, write_frame,
)


class PeerRuntimeError(RuntimeError):
    """Runtime lifecycle or protocol failure."""


def _loopback_address(host):
    if not isinstance(host, str) or not host:
        raise PeerRuntimeError("A literal loopback IP address is required")
    try:
        address = ipaddress.ip_address(host)
    except ValueError as error:
        raise PeerRuntimeError("Only literal loopback IP addresses are allowed") from error
    if not address.is_loopback:
        raise PeerRuntimeError("Peer runtime is restricted to loopback addresses")
    return str(address)


class PeerNodeRuntime:
    def __init__(
        self, *, signing_key, trusted_peers, replay_guard,
        max_connections=8, handshake_timeout=5, idle_timeout=15,
        sync_provider=None, vote_handler=None, received_vote_store=None,
        received_vote_store_v3=None, validator_public_keys=None,
        admission_controller=None, version_negotiation=None,
    ):
        if type(max_connections) is not int or not 1 <= max_connections <= 32:
            raise PeerRuntimeError("max_connections must be between 1 and 32")
        for name, value in (("handshake_timeout", handshake_timeout),
                            ("idle_timeout", idle_timeout)):
            if type(value) not in (int, float) or not 0.5 <= value <= 60:
                raise PeerRuntimeError(f"{name} must be between 0.5 and 60 seconds")
        self.signing_key = signing_key
        self.trusted_peers = dict(trusted_peers)
        self.replay_guard = replay_guard
        self.max_connections = max_connections
        self.handshake_timeout = float(handshake_timeout)
        self.idle_timeout = float(idle_timeout)
        self.sync_provider = sync_provider
        self.vote_handler = vote_handler
        self.received_vote_store = received_vote_store
        self.received_vote_store_v3 = received_vote_store_v3
        if admission_controller is not None and not all(
            callable(getattr(admission_controller, name, None))
            for name in ("acquire_connection", "release_connection", "allow_message")
        ):
            raise PeerRuntimeError("admission_controller has an invalid interface")
        self.admission_controller = admission_controller
        if version_negotiation is not None:
            if (not isinstance(version_negotiation, dict)
                    or set(version_negotiation) != {
                        "active_version", "supported_versions"
                    }):
                raise PeerRuntimeError(
                    "version_negotiation must define active_version and supported_versions"
                )
            try:
                self.version_negotiation = create_version_hello(
                    active_version=version_negotiation["active_version"],
                    supported_versions=version_negotiation["supported_versions"],
                )
            except VersionNegotiationError as error:
                raise PeerRuntimeError("Invalid version_negotiation configuration") from error
        else:
            self.version_negotiation = None
        if sync_provider is not None and not callable(sync_provider):
            raise PeerRuntimeError("sync_provider must be callable")
        if vote_handler is not None and not callable(vote_handler):
            raise PeerRuntimeError("vote_handler must be callable")
        if received_vote_store is not None:
            from mg_chain_received_votes import ReceivedVoteStore
            if not isinstance(received_vote_store, ReceivedVoteStore):
                raise PeerRuntimeError("received_vote_store must be a durable ReceivedVoteStore")
            if vote_handler is not None:
                raise PeerRuntimeError("Configure either received_vote_store or vote_handler, not both")
        if received_vote_store_v3 is not None:
            from mg_chain_received_votes_v3 import V3ReceivedVoteStore
            if not isinstance(received_vote_store_v3, V3ReceivedVoteStore):
                raise PeerRuntimeError(
                    "received_vote_store_v3 must be a durable V3ReceivedVoteStore"
                )
        if validator_public_keys is not None and not isinstance(validator_public_keys, dict):
            raise PeerRuntimeError("validator_public_keys must be a mapping")
        if received_vote_store is not None:
            self.validator_public_keys = {
                identity: received_vote_store.validator_set.public_key(identity)
                for identity in received_vote_store.validator_set.validator_ids
            }
        else:
            self.validator_public_keys = dict(
                validator_public_keys if validator_public_keys is not None
                else trusted_peers
            )
        self._server = None
        self._active = 0
        self._closed = False

    @property
    def address(self):
        if self._server is None or not self._server.sockets:
            return None
        host, port = self._server.sockets[0].getsockname()[:2]
        return host, port

    @property
    def active_connections(self):
        return self._active

    async def start(self, host="127.0.0.1", port=0):
        host = _loopback_address(host)
        if self._server is not None:
            raise PeerRuntimeError("Peer runtime is already started")
        if type(port) is not int or not 0 <= port <= 65535:
            raise PeerRuntimeError("port must be an integer from 0 to 65535")
        self._closed = False
        self._server = await asyncio.start_server(
            self._handle_connection, host=host, port=port, backlog=16,
            limit=65536,
        )
        return self.address

    async def close(self):
        self._closed = True
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    async def _handle_connection(self, reader, writer):
        if self._closed or self._active >= self.max_connections:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass
            return
        self._active += 1
        try:
            await self._serve_authenticated_peer(reader, writer)
        except (PeerProtocolError, PeerRuntimeError, asyncio.TimeoutError,
                asyncio.IncompleteReadError, ConnectionError, OSError):
            pass
        finally:
            admission_peer_id = getattr(writer, "mg_admission_peer_id", None)
            if self.admission_controller is not None and admission_peer_id is not None:
                self.admission_controller.release_connection(admission_peer_id)
            self._active -= 1
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass

    async def _serve_authenticated_peer(self, reader, writer):
        hello = await asyncio.wait_for(
            read_frame(reader), timeout=self.handshake_timeout)
        peer_id = verify_hello(hello, self.trusted_peers)
        tls_peer_id = getattr(writer, "mg_tls_peer_id", None)
        if tls_peer_id is not None and tls_peer_id != peer_id:
            raise PeerProtocolError("TLS certificate identity does not match signed peer identity")
        if self.admission_controller is not None:
            try:
                self.admission_controller.acquire_connection(peer_id)
            except V2PeerAdmissionError as error:
                raise PeerProtocolError("Peer connection admission rejected") from error
            writer.mg_admission_peer_id = peer_id
        challenge = create_challenge(hello, self.signing_key)
        await asyncio.wait_for(
            write_frame(writer, challenge), timeout=self.handshake_timeout)
        auth = await asyncio.wait_for(
            read_frame(reader), timeout=self.handshake_timeout)
        verify_auth(
            hello, challenge, auth, self.trusted_peers, self.replay_guard)
        ack = create_ack(self.signing_key, hello, challenge, auth)
        await asyncio.wait_for(
            write_frame(writer, ack), timeout=self.handshake_timeout)

        if self.version_negotiation is not None:
            try:
                remote_version_hello = await asyncio.wait_for(
                    read_frame(reader), timeout=self.handshake_timeout
                )
                negotiated = negotiate_version(
                    local_active_version=self.version_negotiation["active_version"],
                    local_supported_versions=self.version_negotiation["supported_versions"],
                    remote_message=remote_version_hello,
                )
            except VersionNegotiationError as error:
                raise PeerProtocolError("Peer version negotiation rejected") from error
            await asyncio.wait_for(write_frame(writer, {
                "type": "VERSION_ACK",
                "network": negotiated["network"],
                "chain_id": negotiated["chain_id"],
                "protocol_version": negotiated["protocol_version"],
                "status": "NEGOTIATED",
            }), timeout=self.handshake_timeout)

        while not self._closed:
            message = await asyncio.wait_for(
                read_frame(reader), timeout=self.idle_timeout)
            if self.admission_controller is not None:
                try:
                    self.admission_controller.allow_message(peer_id)
                except V2PeerAdmissionError as error:
                    raise PeerProtocolError("Peer message admission rejected") from error
            if message == {"type": "PING"}:
                response = {"type": "PONG"}
            elif message == {"type": "STATUS"}:
                response = {
                    "type": "STATUS",
                    "network": "MG-CHAIN",
                    "chain_id": 7737005,
                    "protocol_version": 1,
                    "peer_id": self._local_peer_id(),
                    "authenticated_peer_id": peer_id,
                    "active_connections": self._active,
                    "runtime": "LOOPBACK_EXPERIMENTAL",
                }
            elif (isinstance(message, dict) and set(message) == {"type", "vote"}
                  and message.get("type") == "PHASE_VOTE"):
                if self.vote_handler is None and self.received_vote_store is None:
                    raise PeerProtocolError("Phase-vote relay is not configured")
                from mg_chain_consensus_votes import verify_phase_vote
                vote = message["vote"]
                if not isinstance(vote, dict):
                    raise PeerProtocolError("Malformed phase vote relay")
                validator_id = vote.get("validator_id")
                if self.received_vote_store is not None:
                    try:
                        outcome = self.received_vote_store.add_vote(
                            vote, authenticated_peer_id=peer_id)
                        matching_votes = self.received_vote_store.get_votes(
                            height=vote["height"], round_number=vote["round"],
                            phase=vote["phase"], block_hash=vote["block_hash"],
                            parent_hash=vote["parent_hash"],
                        )
                        outcome = {
                            **outcome,
                            "vote_count": len(matching_votes),
                            "quorum_required": self.received_vote_store.validator_set.quorum,
                            "quorum_reached": (
                                len(matching_votes)
                                >= self.received_vote_store.validator_set.quorum
                            ),
                        }
                    except Exception as error:
                        raise PeerProtocolError("Durable vote journal rejected the vote") from error
                else:
                    try:
                        verify_phase_vote(vote, self.validator_public_keys[validator_id])
                    except Exception as error:
                        raise PeerProtocolError("Relayed phase vote is not trusted or valid") from error
                    outcome = self.vote_handler(vote, authenticated_peer_id=peer_id)
                    if inspect.isawaitable(outcome):
                        outcome = await asyncio.wait_for(outcome, timeout=self.idle_timeout)
                    if outcome is False:
                        raise PeerProtocolError("Local vote handler rejected phase vote")
                details = outcome if isinstance(outcome, dict) else {}
                response = {
                    "type": "VOTE_ACK",
                    "accepted": True,
                    "validator_id": validator_id,
                    "phase": vote["phase"],
                    "duplicate": bool(details.get("duplicate", False)),
                    "vote_count": details.get("vote_count"),
                    "quorum_required": details.get("quorum_required"),
                    "quorum_reached": bool(details.get("quorum_reached", False)),
                    "finalized": False,
                }
            elif (isinstance(message, dict)
                  and set(message) == {"type", "vote"}
                  and message.get("type") == "PHASE_VOTE_V3"):
                if self.received_vote_store_v3 is None:
                    raise PeerProtocolError("V3 phase-vote relay is not configured")
                vote = message["vote"]
                if not isinstance(vote, dict):
                    raise PeerProtocolError("Malformed V3 phase vote relay")
                try:
                    outcome = self.received_vote_store_v3.add_vote(
                        vote, authenticated_peer_id=peer_id
                    )
                    matching_votes = self.received_vote_store_v3.get_votes(
                        height=vote["height"],
                        round_number=vote["round"],
                        phase=vote["phase"],
                        block_hash=vote["block_hash"],
                        parent_hash=vote["parent_hash"],
                    )
                except Exception as error:
                    raise PeerProtocolError(
                        "V3 durable vote journal rejected the vote"
                    ) from error

                response = {
                    "type": "VOTE_ACK_V3",
                    "accepted": True,
                    "validator_id": vote["validator_id"],
                    "phase": vote["phase"],
                    "duplicate": outcome["duplicate"],
                    "vote_count": len(matching_votes),
                    "quorum_required": self.received_vote_store_v3.quorum,
                    "quorum_reached": (
                        len(matching_votes)
                        >= self.received_vote_store_v3.quorum
                    ),
                    "validator_set_epoch": (
                        self.received_vote_store_v3.validator_set_epoch
                    ),
                    "validator_set_hash": (
                        self.received_vote_store_v3.validator_set_hash
                    ),
                    "committed": False,
                    "finalized": False,
                }
            elif (isinstance(message, dict) and set(message) == {"type", "from_height", "max_blocks"}
                  and message.get("type") == "SYNC_REQUEST"):
                if self.sync_provider is None:
                    raise PeerProtocolError("Block synchronization is not configured")
                start = message["from_height"]
                limit = message["max_blocks"]
                if type(start) is not int or start < 1:
                    raise PeerProtocolError("Invalid synchronization start height")
                if type(limit) is not int or not 1 <= limit <= 32:
                    raise PeerProtocolError("Invalid synchronization batch limit")
                batch = self.sync_provider(start, limit)
                if inspect.isawaitable(batch):
                    batch = await asyncio.wait_for(batch, timeout=self.idle_timeout)
                if not isinstance(batch, list) or len(batch) > limit:
                    raise PeerProtocolError("Sync provider returned an invalid batch")
                try:
                    encoded = json.dumps(batch, sort_keys=True, separators=(",", ":"),
                                         ensure_ascii=True, allow_nan=False).encode("ascii")
                except (TypeError, ValueError, RecursionError) as error:
                    raise PeerProtocolError("Sync provider returned invalid JSON") from error
                if len(encoded) > MAX_FRAME_BYTES - 256:
                    raise PeerProtocolError("Sync batch exceeds peer frame limit")
                response = {"type": "SYNC_BATCH", "network": "MG-CHAIN",
                            "chain_id": 7737005, "from_height": start, "entries": batch}
            else:
                raise PeerProtocolError("Unsupported peer runtime message")
            await asyncio.wait_for(
                write_frame(writer, response), timeout=self.idle_timeout)

    def _local_peer_id(self):
        import hashlib
        der = self.signing_key.get_verifying_key().to_der()
        return "mgp1-" + hashlib.sha256(der).hexdigest()


async def negotiate_client_version(reader, writer, version_negotiation, timeout):
    if version_negotiation is None:
        return None
    try:
        hello = create_version_hello(
            active_version=version_negotiation["active_version"],
            supported_versions=version_negotiation["supported_versions"],
        )
        await asyncio.wait_for(write_frame(writer, hello), timeout=float(timeout))
        ack = await asyncio.wait_for(read_frame(reader), timeout=float(timeout))
    except (KeyError, TypeError, VersionNegotiationError) as error:
        raise PeerProtocolError("Invalid local version-negotiation configuration") from error
    if (not isinstance(ack, dict)
            or set(ack) != {
                "type", "network", "chain_id", "protocol_version", "status"
            }
            or ack["type"] != "VERSION_ACK"
            or ack["network"] != "MG-CHAIN"
            or type(ack["chain_id"]) is not int or ack["chain_id"] != 7737005
            or ack["protocol_version"] != hello["active_version"]
            or ack["status"] != "NEGOTIATED"):
        raise PeerProtocolError("Peer returned an invalid version acknowledgement")
    return ack["protocol_version"]


async def ping_peer(
    host, port, *, signing_key, trusted_servers, version_negotiation=None,
    timeout=5,
):
    """Connect to a loopback test node, authenticate, then send one PING."""
    host = _loopback_address(host)
    if type(port) is not int or not 1 <= port <= 65535:
        raise PeerRuntimeError("port must be an integer from 1 to 65535")
    if type(timeout) not in (int, float) or not 0.5 <= timeout <= 60:
        raise PeerRuntimeError("timeout must be between 0.5 and 60 seconds")
    writer = None
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port, limit=65536),
            timeout=float(timeout),
        )
        hello = create_hello(signing_key)
        await asyncio.wait_for(write_frame(writer, hello), timeout=float(timeout))
        challenge = await asyncio.wait_for(
            read_frame(reader), timeout=float(timeout))
        verify_challenge(hello, challenge, trusted_servers)
        auth = create_auth(signing_key, hello, challenge)
        await asyncio.wait_for(write_frame(writer, auth), timeout=float(timeout))
        ack = await asyncio.wait_for(
            read_frame(reader), timeout=float(timeout))
        verify_ack(hello, challenge, ack, trusted_servers)
        negotiated_version = await negotiate_client_version(
            reader, writer, version_negotiation, timeout)
        await asyncio.wait_for(
            write_frame(writer, {"type": "PING"}), timeout=float(timeout))
        pong = await asyncio.wait_for(
            read_frame(reader), timeout=float(timeout))
        if pong != {"type": "PONG"}:
            raise PeerRuntimeError("Unexpected response to PING")
        return {
            "authenticated": True,
            "server_peer_id": challenge["server_peer_id"],
            "ping": "PONG",
            "transport": "LOOPBACK_ONLY",
            **({"protocol_version": negotiated_version}
               if negotiated_version is not None else {}),
        }
    except (asyncio.TimeoutError, OSError, PeerProtocolError) as error:
        raise PeerRuntimeError("Peer connection or authentication failed") from error
    finally:
        if writer is not None:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass


async def request_block_batch(
    host, port, *, signing_key, trusted_servers, from_height,
    max_blocks=32, version_negotiation=None, timeout=5,
):
    """Fetch a bounded batch; entries remain untrusted until locally validated."""
    host = _loopback_address(host)
    if type(port) is not int or not 1 <= port <= 65535:
        raise PeerRuntimeError("port must be an integer from 1 to 65535")
    if type(from_height) is not int or from_height < 1:
        raise PeerRuntimeError("from_height must be a positive integer")
    if type(max_blocks) is not int or not 1 <= max_blocks <= 32:
        raise PeerRuntimeError("max_blocks must be between 1 and 32")
    if type(timeout) not in (int, float) or not 0.5 <= timeout <= 60:
        raise PeerRuntimeError("timeout must be between 0.5 and 60 seconds")
    writer = None
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port, limit=65536), timeout=float(timeout))
        hello = create_hello(signing_key)
        await asyncio.wait_for(write_frame(writer, hello), timeout=float(timeout))
        challenge = await asyncio.wait_for(read_frame(reader), timeout=float(timeout))
        verify_challenge(hello, challenge, trusted_servers)
        auth = create_auth(signing_key, hello, challenge)
        await asyncio.wait_for(write_frame(writer, auth), timeout=float(timeout))
        ack = await asyncio.wait_for(read_frame(reader), timeout=float(timeout))
        verify_ack(hello, challenge, ack, trusted_servers)
        negotiated_version = await negotiate_client_version(
            reader, writer, version_negotiation, timeout)
        await asyncio.wait_for(write_frame(writer, {
            "type": "SYNC_REQUEST", "from_height": from_height,
            "max_blocks": max_blocks,
        }), timeout=float(timeout))
        response = await asyncio.wait_for(read_frame(reader), timeout=float(timeout))
        if (not isinstance(response, dict)
                or set(response) != {"type", "network", "chain_id", "from_height", "entries"}
                or response["type"] != "SYNC_BATCH"
                or response["network"] != "MG-CHAIN"
                or type(response["chain_id"]) is not int or response["chain_id"] != 7737005
                or type(response["from_height"]) is not int or response["from_height"] != from_height
                or not isinstance(response["entries"], list)
                or len(response["entries"]) > max_blocks):
            raise PeerRuntimeError("Peer returned an invalid synchronization batch")
        return {
            "authenticated": True,
            "server_peer_id": challenge["server_peer_id"],
            "from_height": from_height,
            "entries": response["entries"],
            "validated": False,
            **({"protocol_version": negotiated_version}
               if negotiated_version is not None else {}),
        }
    except (asyncio.TimeoutError, OSError, PeerProtocolError) as error:
        raise PeerRuntimeError("Peer synchronization request failed") from error
    finally:
        if writer is not None:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass


async def send_phase_vote(
    host, port, vote, *, signing_key, trusted_servers,
    version_negotiation=None, timeout=5,
):
    """Relay one signed phase vote to an authenticated loopback peer.

    The receiving node verifies the vote against its pinned validator keys.
    Acceptance means the local callback accepted the message, not consensus
    finality or block commitment.
    """
    host = _loopback_address(host)
    if type(port) is not int or not 1 <= port <= 65535:
        raise PeerRuntimeError("port must be an integer from 1 to 65535")
    if type(timeout) not in (int, float) or not 0.5 <= timeout <= 60:
        raise PeerRuntimeError("timeout must be between 0.5 and 60 seconds")
    if not isinstance(vote, dict):
        raise PeerRuntimeError("vote must be a signed phase-vote object")
    writer = None
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port, limit=65536), timeout=float(timeout))
        hello = create_hello(signing_key)
        await asyncio.wait_for(write_frame(writer, hello), timeout=float(timeout))
        challenge = await asyncio.wait_for(read_frame(reader), timeout=float(timeout))
        verify_challenge(hello, challenge, trusted_servers)
        auth = create_auth(signing_key, hello, challenge)
        await asyncio.wait_for(write_frame(writer, auth), timeout=float(timeout))
        ack = await asyncio.wait_for(read_frame(reader), timeout=float(timeout))
        verify_ack(hello, challenge, ack, trusted_servers)
        negotiated_version = await negotiate_client_version(
            reader, writer, version_negotiation, timeout)
        await asyncio.wait_for(write_frame(writer, {
            "type": "PHASE_VOTE", "vote": vote,
        }), timeout=float(timeout))
        response = await asyncio.wait_for(read_frame(reader), timeout=float(timeout))
        required_ack = {
            "type", "accepted", "validator_id", "phase", "duplicate",
            "vote_count", "quorum_required", "quorum_reached", "finalized",
        }
        if (not isinstance(response, dict)
                or set(response) != required_ack
                or response.get("type") != "VOTE_ACK"
                or response.get("accepted") is not True
                or response.get("validator_id") != vote.get("validator_id")
                or response.get("phase") != vote.get("phase")
                or response.get("finalized") is not False):
            raise PeerRuntimeError("Peer rejected or malformed phase-vote acknowledgement")
        return {
            "authenticated": True,
            "accepted": True,
            "server_peer_id": challenge["server_peer_id"],
            "validator_id": response["validator_id"],
            "phase": response["phase"],
            "duplicate": response["duplicate"],
            "vote_count": response["vote_count"],
            "quorum_required": response["quorum_required"],
            "quorum_reached": response["quorum_reached"],
            "finalized": False,
            **({"protocol_version": negotiated_version}
               if negotiated_version is not None else {}),
        }
    except (asyncio.TimeoutError, OSError, PeerProtocolError) as error:
        raise PeerRuntimeError("Peer phase-vote relay failed") from error
    finally:
        if writer is not None:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass

async def send_phase_vote_v3(
    host, port, vote, *, signing_key, trusted_servers, timeout=5,
):
    """Relay one signed V3 vote to an authenticated loopback peer.

    Acknowledgement reports durable evidence acceptance and quorum observation
    only. It never means that a block was committed or finalized.
    """
    host = _loopback_address(host)
    if type(port) is not int or not 1 <= port <= 65535:
        raise PeerRuntimeError("port must be an integer from 1 to 65535")
    if type(timeout) not in (int, float) or not 0.5 <= timeout <= 60:
        raise PeerRuntimeError("timeout must be between 0.5 and 60 seconds")
    if not isinstance(vote, dict):
        raise PeerRuntimeError("vote must be a signed V3 phase-vote object")

    writer = None
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port, limit=65536),
            timeout=float(timeout),
        )
        hello = create_hello(signing_key)
        await asyncio.wait_for(
            write_frame(writer, hello), timeout=float(timeout)
        )
        challenge = await asyncio.wait_for(
            read_frame(reader), timeout=float(timeout)
        )
        verify_challenge(hello, challenge, trusted_servers)
        auth = create_auth(signing_key, hello, challenge)
        await asyncio.wait_for(
            write_frame(writer, auth), timeout=float(timeout)
        )
        ack = await asyncio.wait_for(
            read_frame(reader), timeout=float(timeout)
        )
        verify_ack(hello, challenge, ack, trusted_servers)

        await asyncio.wait_for(write_frame(writer, {
            "type": "PHASE_VOTE_V3", "vote": vote,
        }), timeout=float(timeout))
        response = await asyncio.wait_for(
            read_frame(reader), timeout=float(timeout)
        )

        required_ack = {
            "type", "accepted", "validator_id", "phase", "duplicate",
            "vote_count", "quorum_required", "quorum_reached",
            "validator_set_epoch", "validator_set_hash",
            "committed", "finalized",
        }
        if (
            not isinstance(response, dict)
            or set(response) != required_ack
            or response.get("type") != "VOTE_ACK_V3"
            or response.get("accepted") is not True
            or response.get("validator_id") != vote.get("validator_id")
            or response.get("phase") != vote.get("phase")
            or type(response.get("duplicate")) is not bool
            or type(response.get("vote_count")) is not int
            or response["vote_count"] < 1
            or type(response.get("quorum_required")) is not int
            or response["quorum_required"] < 1
            or type(response.get("quorum_reached")) is not bool
            or type(response.get("validator_set_epoch")) is not int
            or response["validator_set_epoch"] != vote.get("validator_set_epoch")
            or response.get("validator_set_hash") != vote.get("validator_set_hash")
            or response.get("committed") is not False
            or response.get("finalized") is not False
        ):
            raise PeerRuntimeError(
                "Peer rejected or malformed V3 phase-vote acknowledgement"
            )

        return {
            "authenticated": True,
            "accepted": True,
            "server_peer_id": challenge["server_peer_id"],
            "validator_id": response["validator_id"],
            "phase": response["phase"],
            "duplicate": response["duplicate"],
            "vote_count": response["vote_count"],
            "quorum_required": response["quorum_required"],
            "quorum_reached": response["quorum_reached"],
            "validator_set_epoch": response["validator_set_epoch"],
            "validator_set_hash": response["validator_set_hash"],
            "committed": False,
            "finalized": False,
        }
    except (asyncio.TimeoutError, OSError, PeerProtocolError) as error:
        raise PeerRuntimeError("Peer V3 phase-vote relay failed") from error
    finally:
        if writer is not None:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass
