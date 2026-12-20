"""Authenticated MG-CHAIN peer handshake and bounded message framing.

Experimental protocol primitives only. This module does not open sockets,
discover peers, run a validator, or provide production networking.
"""
import asyncio
from contextlib import closing
import base64
import hashlib
import json
import math
import secrets
import sqlite3
import time
from pathlib import Path

from mg_chain_crypto import (
    BadSignatureError, NIST256p, SigningKey, VerifyingKey, util,
)
from mg_chain_crypto import UnexpectedDER
from mg_chain_crypto import MalformedPointError

NETWORK = "MG-CHAIN"
CHAIN_ID = 7737005
PROTOCOL_VERSION = 1
MAX_FRAME_BYTES = 64 * 1024
NONCE_BYTES = 32
DOMAIN = b"MG-CHAIN-PEER-HANDSHAKE-v1\x00"


class PeerProtocolError(ValueError):
    """Malformed, unauthenticated, or replayed peer protocol message."""


def _canonical(value):
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")


def _peer_id(public_der):
    return "mgp1-" + hashlib.sha256(public_der).hexdigest()


def _key_from_der(public_der):
    try:
        key = VerifyingKey.from_der(public_der)
        if key.curve != NIST256p or key.to_der() != public_der:
            raise PeerProtocolError("Peer public key must be canonical P-256 DER")
        return key
    except (UnexpectedDER, MalformedPointError, TypeError, ValueError) as error:
        if isinstance(error, PeerProtocolError):
            raise
        raise PeerProtocolError("Invalid peer public key") from error


def _key_details(signing_key):
    if not isinstance(signing_key, SigningKey) or signing_key.curve != NIST256p:
        raise PeerProtocolError("Peer identity must use P-256")
    public_der = signing_key.get_verifying_key().to_der()
    return _peer_id(public_der), public_der


def _trusted_key(trusted_peers, peer_id):
    try:
        public_der = trusted_peers[peer_id]
    except (KeyError, TypeError) as error:
        raise PeerProtocolError("Peer is not in the trusted peer set") from error
    if not isinstance(public_der, bytes):
        raise PeerProtocolError("Trusted peer keys must be DER bytes")
    key = _key_from_der(public_der)
    if _peer_id(public_der) != peer_id:
        raise PeerProtocolError("Trusted peer ID/public key mismatch")
    return key


def _check_context(message):
    if (message.get("network") != NETWORK
            or type(message.get("chain_id")) is not int
            or message.get("chain_id") != CHAIN_ID
            or type(message.get("protocol_version")) is not int
            or message.get("protocol_version") != PROTOCOL_VERSION):
        raise PeerProtocolError("Peer network, chain, or protocol mismatch")


def _nonce(value, field):
    if (not isinstance(value, str) or len(value) != NONCE_BYTES * 2
            or any(ch not in "0123456789abcdef" for ch in value)):
        raise PeerProtocolError(f"{field} must be a 32-byte lowercase hex nonce")


def create_hello(signing_key, *, client_nonce=None):
    """Create a client HELLO. The private key is never included."""
    peer_id, public_der = _key_details(signing_key)
    nonce = secrets.token_hex(NONCE_BYTES) if client_nonce is None else client_nonce
    _nonce(nonce, "client_nonce")
    return {
        "type": "HELLO",
        "network": NETWORK,
        "chain_id": CHAIN_ID,
        "protocol_version": PROTOCOL_VERSION,
        "peer_id": peer_id,
        "public_key_der_base64": base64.b64encode(public_der).decode("ascii"),
        "client_nonce": nonce,
    }


def verify_hello(hello, trusted_peers):
    """Authenticate HELLO identity against an out-of-band pinned peer set."""
    required = {
        "type", "network", "chain_id", "protocol_version", "peer_id",
        "public_key_der_base64", "client_nonce",
    }
    if not isinstance(hello, dict) or set(hello) != required:
        raise PeerProtocolError("Malformed HELLO")
    if hello["type"] != "HELLO":
        raise PeerProtocolError("Expected HELLO")
    _check_context(hello)
    _nonce(hello["client_nonce"], "client_nonce")
    try:
        public_der = base64.b64decode(
            hello["public_key_der_base64"], validate=True)
    except (ValueError, TypeError) as error:
        raise PeerProtocolError("Invalid HELLO public-key encoding") from error
    _key_from_der(public_der)
    if _peer_id(public_der) != hello["peer_id"]:
        raise PeerProtocolError("HELLO peer ID/public key mismatch")
    trusted = _trusted_key(trusted_peers, hello["peer_id"])
    if trusted.to_der() != public_der:
        raise PeerProtocolError("HELLO key differs from pinned peer key")
    return hello["peer_id"]


def _transcript(hello, challenge):
    return {
        "network": NETWORK,
        "chain_id": CHAIN_ID,
        "protocol_version": PROTOCOL_VERSION,
        "client_peer_id": hello["peer_id"],
        "server_peer_id": challenge["server_peer_id"],
        "client_nonce": hello["client_nonce"],
        "server_nonce": challenge["server_nonce"],
    }


def create_challenge(hello, server_signing_key, *, server_nonce=None):
    """Create server challenge after caller has checked HELLO against allowlist."""
    if not isinstance(hello, dict) or hello.get("type") != "HELLO":
        raise PeerProtocolError("Expected HELLO before CHALLENGE")
    _check_context(hello)
    _nonce(hello.get("client_nonce"), "client_nonce")
    server_id, _ = _key_details(server_signing_key)
    nonce = secrets.token_hex(NONCE_BYTES) if server_nonce is None else server_nonce
    _nonce(nonce, "server_nonce")
    challenge = {
        "type": "CHALLENGE",
        "network": NETWORK,
        "chain_id": CHAIN_ID,
        "protocol_version": PROTOCOL_VERSION,
        "client_peer_id": hello["peer_id"],
        "server_peer_id": server_id,
        "client_nonce": hello["client_nonce"],
        "server_nonce": nonce,
    }
    signature = server_signing_key.sign(
        DOMAIN + b"CHALLENGE\x00" + _canonical(challenge),
        hashfunc=hashlib.sha256, sigencode=util.sigencode_der,
    )
    challenge["signature"] = base64.b64encode(signature).decode("ascii")
    return challenge


def verify_challenge(hello, challenge, trusted_servers):
    """Verify server identity, signature, and binding to this client HELLO."""
    required = {
        "type", "network", "chain_id", "protocol_version",
        "client_peer_id", "server_peer_id", "client_nonce",
        "server_nonce", "signature",
    }
    if not isinstance(challenge, dict) or set(challenge) != required:
        raise PeerProtocolError("Malformed CHALLENGE")
    if challenge["type"] != "CHALLENGE":
        raise PeerProtocolError("Expected CHALLENGE")
    _check_context(challenge)
    _nonce(challenge["client_nonce"], "client_nonce")
    _nonce(challenge["server_nonce"], "server_nonce")
    if (challenge["client_peer_id"] != hello.get("peer_id")
            or challenge["client_nonce"] != hello.get("client_nonce")):
        raise PeerProtocolError("CHALLENGE is not bound to this HELLO")
    key = _trusted_key(trusted_servers, challenge["server_peer_id"])
    unsigned = {k: v for k, v in challenge.items() if k != "signature"}
    try:
        signature = base64.b64decode(challenge["signature"], validate=True)
        key.verify(
            signature, DOMAIN + b"CHALLENGE\x00" + _canonical(unsigned),
            hashfunc=hashlib.sha256, sigdecode=util.sigdecode_der,
        )
    except (ValueError, TypeError, BadSignatureError, UnexpectedDER) as error:
        raise PeerProtocolError("Invalid server challenge signature") from error
    return _transcript(hello, challenge)


def create_auth(client_signing_key, hello, challenge):
    """Sign the mutually bound nonce transcript as the connecting peer."""
    client_id, _ = _key_details(client_signing_key)
    if client_id != hello.get("peer_id"):
        raise PeerProtocolError("Client signing key does not match HELLO")
    transcript = _transcript(hello, challenge)
    digest = hashlib.sha256(_canonical(transcript)).hexdigest()
    signature = client_signing_key.sign(
        DOMAIN + b"AUTH\x00" + bytes.fromhex(digest),
        hashfunc=hashlib.sha256, sigencode=util.sigencode_der,
    )
    return {
        "type": "AUTH",
        "peer_id": client_id,
        "transcript_hash": digest,
        "signature": base64.b64encode(signature).decode("ascii"),
    }


class ReplayGuard:
    """Durably reject reuse of a client nonce for a pinned peer identity."""

    def __init__(self, path, *, ttl_seconds=86400):
        if path == ":memory:":
            raise PeerProtocolError("A durable replay database path is required")
        if type(ttl_seconds) is not int or ttl_seconds < 60:
            raise PeerProtocolError("Replay TTL must be an integer >= 60 seconds")
        self.path = str(Path(path))
        self.ttl_seconds = ttl_seconds
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        with closing(self._connect()) as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("""
                CREATE TABLE IF NOT EXISTS consumed_nonces (
                    peer_id TEXT NOT NULL,
                    client_nonce TEXT NOT NULL,
                    consumed_at INTEGER NOT NULL,
                    PRIMARY KEY(peer_id, client_nonce)
                )
            """)

    def _connect(self):
        db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        db.execute("PRAGMA busy_timeout=10000")
        db.execute("PRAGMA synchronous=FULL")
        return db

    def consume(self, peer_id, client_nonce, *, now=None):
        _nonce(client_nonce, "client_nonce")
        if (not isinstance(peer_id, str) or len(peer_id) != 69
                or not peer_id.startswith("mgp1-")
                or any(ch not in "0123456789abcdef" for ch in peer_id[5:])):
            raise PeerProtocolError("Invalid peer ID for replay guard")
        current = int(time.time()) if now is None else now
        if type(current) is not int or current < 0:
            raise PeerProtocolError("Invalid replay-guard timestamp")
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                "DELETE FROM consumed_nonces WHERE consumed_at < ?",
                (current - self.ttl_seconds,),
            )
            try:
                db.execute(
                    "INSERT INTO consumed_nonces(peer_id,client_nonce,consumed_at) "
                    "VALUES(?,?,?)", (peer_id, client_nonce, current))
            except sqlite3.IntegrityError as error:
                raise PeerProtocolError("Replayed client nonce rejected") from error
            db.execute("COMMIT")
            return True
        except Exception:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise
        finally:
            db.close()


def verify_auth(hello, challenge, auth, trusted_clients, replay_guard):
    """Verify client proof and consume its nonce atomically before acceptance."""
    required = {"type", "peer_id", "transcript_hash", "signature"}
    if not isinstance(auth, dict) or set(auth) != required:
        raise PeerProtocolError("Malformed AUTH")
    if auth["type"] != "AUTH" or auth["peer_id"] != hello.get("peer_id"):
        raise PeerProtocolError("AUTH identity mismatch")
    transcript = _transcript(hello, challenge)
    digest = hashlib.sha256(_canonical(transcript)).hexdigest()
    if auth["transcript_hash"] != digest:
        raise PeerProtocolError("AUTH transcript mismatch")
    key = _trusted_key(trusted_clients, auth["peer_id"])
    try:
        signature = base64.b64decode(auth["signature"], validate=True)
        key.verify(
            signature, DOMAIN + b"AUTH\x00" + bytes.fromhex(digest),
            hashfunc=hashlib.sha256, sigdecode=util.sigdecode_der,
        )
    except (ValueError, TypeError, BadSignatureError, UnexpectedDER) as error:
        raise PeerProtocolError("Invalid client authentication signature") from error
    replay_guard.consume(auth["peer_id"], hello["client_nonce"])
    return {"authenticated": True, "peer_id": auth["peer_id"]}


def create_ack(server_signing_key, hello, challenge, auth):
    """Return a signed server acknowledgement for the authenticated transcript."""
    server_id, _ = _key_details(server_signing_key)
    if server_id != challenge.get("server_peer_id"):
        raise PeerProtocolError("Server signing key does not match CHALLENGE")
    transcript = _transcript(hello, challenge)
    digest = hashlib.sha256(_canonical(transcript)).hexdigest()
    if auth.get("transcript_hash") != digest:
        raise PeerProtocolError("Cannot acknowledge a different transcript")
    ack = {
        "type": "ACK",
        "server_peer_id": server_id,
        "client_peer_id": hello["peer_id"],
        "transcript_hash": digest,
        "status": "AUTHENTICATED",
    }
    signature = server_signing_key.sign(
        DOMAIN + b"ACK\x00" + _canonical(ack),
        hashfunc=hashlib.sha256, sigencode=util.sigencode_der,
    )
    ack["signature"] = base64.b64encode(signature).decode("ascii")
    return ack


def verify_ack(hello, challenge, ack, trusted_servers):
    required = {
        "type", "server_peer_id", "client_peer_id",
        "transcript_hash", "status", "signature",
    }
    if not isinstance(ack, dict) or set(ack) != required:
        raise PeerProtocolError("Malformed ACK")
    transcript = _transcript(hello, challenge)
    digest = hashlib.sha256(_canonical(transcript)).hexdigest()
    if (ack["type"] != "ACK" or ack["status"] != "AUTHENTICATED"
            or ack["client_peer_id"] != hello["peer_id"]
            or ack["server_peer_id"] != challenge["server_peer_id"]
            or ack["transcript_hash"] != digest):
        raise PeerProtocolError("ACK transcript or identity mismatch")
    key = _trusted_key(trusted_servers, ack["server_peer_id"])
    unsigned = {k: v for k, v in ack.items() if k != "signature"}
    try:
        signature = base64.b64decode(ack["signature"], validate=True)
        key.verify(
            signature, DOMAIN + b"ACK\x00" + _canonical(unsigned),
            hashfunc=hashlib.sha256, sigdecode=util.sigdecode_der,
        )
    except (ValueError, TypeError, BadSignatureError, UnexpectedDER) as error:
        raise PeerProtocolError("Invalid server ACK signature") from error
    return True


def encode_frame(message):
    """Encode one canonical JSON object with a four-byte big-endian length."""
    if not isinstance(message, dict):
        raise PeerProtocolError("Peer frame must contain a JSON object")
    try:
        payload = _canonical(message)
    except (TypeError, ValueError) as error:
        raise PeerProtocolError("Message is not canonical JSON data") from error
    if not payload or len(payload) > MAX_FRAME_BYTES:
        raise PeerProtocolError("Peer frame exceeds the configured size limit")
    return len(payload).to_bytes(4, "big") + payload


def _unique_json_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise PeerProtocolError("Duplicate JSON object key")
        result[key] = value
    return result


def _reject_json_constant(value):
    raise PeerProtocolError("Non-finite JSON numbers are not allowed")


def _finite_json_float(value):
    number = float(value)
    if not math.isfinite(number):
        raise PeerProtocolError("Non-finite JSON numbers are not allowed")
    return number


def _validate_json_nesting(payload, *, max_depth=100):
    """Reject deeply nested JSON before invoking the recursive JSON parser."""
    depth = 0
    in_string = False
    escaped = False
    for byte in payload:
        if in_string:
            if escaped:
                escaped = False
            elif byte == 0x5C:
                escaped = True
            elif byte == 0x22:
                in_string = False
            continue
        if byte == 0x22:
            in_string = True
        elif byte in (0x7B, 0x5B):  # { or [
            depth += 1
            if depth > max_depth:
                raise PeerProtocolError("Peer frame JSON nesting limit exceeded")
        elif byte in (0x7D, 0x5D):  # } or ]
            depth = max(0, depth - 1)


def decode_frame(frame):
    """Decode exactly one complete bounded frame."""
    if not isinstance(frame, bytes) or len(frame) < 4:
        raise PeerProtocolError("Truncated peer frame header")
    length = int.from_bytes(frame[:4], "big")
    if length < 1 or length > MAX_FRAME_BYTES:
        raise PeerProtocolError("Invalid peer frame length")
    if len(frame) != length + 4:
        raise PeerProtocolError("Peer frame length mismatch")
    try:
        _validate_json_nesting(frame[4:])
        message = json.loads(
            frame[4:].decode("ascii"),
            object_pairs_hook=_unique_json_object,
            parse_constant=_reject_json_constant,
            parse_float=_finite_json_float,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as error:
        raise PeerProtocolError("Invalid peer frame JSON") from error
    if not isinstance(message, dict):
        raise PeerProtocolError("Peer frame must contain a JSON object")
    return message


async def read_frame(reader):
    """Read one bounded frame from an asyncio stream."""
    try:
        header = await reader.readexactly(4)
        length = int.from_bytes(header, "big")
        if length < 1 or length > MAX_FRAME_BYTES:
            raise PeerProtocolError("Invalid peer frame length")
        payload = await reader.readexactly(length)
    except asyncio.IncompleteReadError as error:
        raise PeerProtocolError("Truncated peer stream frame") from error
    return decode_frame(header + payload)


async def write_frame(writer, message):
    """Write one bounded frame to an asyncio stream."""
    writer.write(encode_frame(message))
    await writer.drain()
