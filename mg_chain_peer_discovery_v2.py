"""Signed, bounded bootstrap peer records for protocol-v2 discovery.

This module only creates and verifies records; it performs no DNS lookup,
network connection, or automatic peer trust. Operators must still configure
an explicit allowlist and secure transport before using a record.
"""
import base64
import hashlib
import ipaddress
import json
import re

from mg_chain_consensus_votes_v2 import validator_id_v2
from mg_chain_crypto import BadSignatureError, NIST256p, SigningKey, VerifyingKey, util
from mg_chain_crypto import MalformedPointError, UnexpectedDER

NETWORK = "MG-CHAIN"
CHAIN_ID = 7737005
PROTOCOL_VERSION = 2
DOMAIN = b"MG-CHAIN-BOOTSTRAP-PEER-v2\x00"
PEER_ID_RE = re.compile(r"^mgp1-[0-9a-f]{64}$")
RECORD_FIELDS = {
    "network", "chain_id", "protocol_version", "peer_id", "host", "port",
    "expires_at", "signature",
}


class V2PeerDiscoveryError(ValueError):
    """Invalid or unsafe signed bootstrap peer record."""


def _unsigned(record):
    return {key: record[key] for key in RECORD_FIELDS if key != "signature"}


def _payload(record):
    return DOMAIN + json.dumps(
        _unsigned(record), sort_keys=True, separators=(",", ":"), ensure_ascii=True,
    ).encode("ascii")


def _validate_endpoint(host, port):
    if not isinstance(host, str) or not 1 <= len(host) <= 255:
        raise V2PeerDiscoveryError("Peer host must be a bounded string")
    try:
        address = ipaddress.ip_address(host)
    except ValueError as error:
        raise V2PeerDiscoveryError("Bootstrap host must be a literal IP address") from error
    if address.is_loopback or address.is_private or address.is_unspecified or address.is_multicast:
        raise V2PeerDiscoveryError("Bootstrap host must be a public unicast IP")
    if type(port) is not int or not 1 <= port <= 65535:
        raise V2PeerDiscoveryError("Peer port must be between 1 and 65535")


def create_bootstrap_record(signing_key, *, host, port, expires_at):
    if not isinstance(signing_key, SigningKey) or signing_key.curve != NIST256p:
        raise V2PeerDiscoveryError("P-256 signing key required")
    _validate_endpoint(host, port)
    if type(expires_at) is not int or expires_at <= 0:
        raise V2PeerDiscoveryError("expires_at must be a positive integer")
    record = {
        "network": NETWORK, "chain_id": CHAIN_ID,
        "protocol_version": PROTOCOL_VERSION,
        "peer_id": validator_id_v2(signing_key.get_verifying_key().to_der()),
        "host": host, "port": port, "expires_at": expires_at,
    }
    record["signature"] = base64.b64encode(signing_key.sign(
        _payload(record), hashfunc=hashlib.sha256, sigencode=util.sigencode_der,
    )).decode("ascii")
    return record


def verify_bootstrap_record(record, public_key_der, *, now):
    if not isinstance(record, dict) or set(record) != RECORD_FIELDS:
        raise V2PeerDiscoveryError("Malformed bootstrap peer record")
    if (record["network"] != NETWORK or record["chain_id"] != CHAIN_ID
            or record["protocol_version"] != PROTOCOL_VERSION
            or not isinstance(record["peer_id"], str)
            or not PEER_ID_RE.fullmatch(record["peer_id"])):
        raise V2PeerDiscoveryError("Bootstrap record protocol or identity mismatch")
    _validate_endpoint(record["host"], record["port"])
    if type(record["expires_at"]) is not int or type(now) is not int:
        raise V2PeerDiscoveryError("Bootstrap timestamps must be integers")
    if record["expires_at"] <= now:
        raise V2PeerDiscoveryError("Bootstrap peer record has expired")
    try:
        key = VerifyingKey.from_der(public_key_der)
        if key.curve != NIST256p or key.to_der() != public_key_der:
            raise V2PeerDiscoveryError("Canonical P-256 public key required")
        if validator_id_v2(public_key_der) != record["peer_id"]:
            raise V2PeerDiscoveryError("Peer ID does not match signing key")
        signature = base64.b64decode(record["signature"], validate=True)
        key.verify(signature, _payload(record), hashfunc=hashlib.sha256,
                   sigdecode=util.sigdecode_der)
    except (UnexpectedDER, MalformedPointError, ValueError, TypeError,
            BadSignatureError) as error:
        if isinstance(error, V2PeerDiscoveryError):
            raise
        raise V2PeerDiscoveryError("Invalid bootstrap peer signature") from error
    return {"valid": True, "peer_id": record["peer_id"],
            "host": record["host"], "port": record["port"],
            "expires_at": record["expires_at"], "trusted": False}
