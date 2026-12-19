"""Loopback-only HTTP adapter for one local V2 witness journal.

This is a development adapter, not a remotely deployable witness service.
It binds only to 127.0.0.1 and uses the existing signed SQLite journal.
"""
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from mg_chain_witness_journal_v2 import (
    SQLiteWitnessJournalV2,
    V2WitnessJournalError,
)

MAX_BODY_BYTES = 16 * 1024
LOOPBACK_HOST = "127.0.0.1"


def _json_bytes(value):
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode("utf-8")


def make_handler(journal):
    """Create a strict JSON handler around one already-configured journal."""

    class WitnessHandler(BaseHTTPRequestHandler):
        server_version = "MG-CHAIN-Local-Witness/0.1"

        def log_message(self, format_string, *args):
            # Avoid logging request bodies or potentially sensitive values.
            return

        def _send(self, status, value):
            payload = _json_bytes(value)
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(payload)

        def _read_json(self):
            raw_length = self.headers.get("Content-Length")
            if raw_length is None or not raw_length.isdecimal():
                raise ValueError("A valid Content-Length is required")
            length = int(raw_length)
            if length <= 0 or length > MAX_BODY_BYTES:
                raise ValueError("Request body size is invalid")
            raw = self.rfile.read(length)
            if len(raw) != length:
                raise ValueError("Request body is incomplete")
            try:
                value = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as error:
                raise ValueError("Request body must be UTF-8 JSON") from error
            if not isinstance(value, dict):
                raise ValueError("Request body must be a JSON object")
            return value

        def do_GET(self):
            if self.path == "/health":
                self._send(200, {
                    "status": "ok",
                    "service": "local-witness",
                    "network_access": "loopback-only",
                    "finalized": False,
                })
                return
            if self.path == "/v2/witness/head":
                try:
                    history = journal.read_journal_authenticated()
                    if not history:
                        self._send(404, {"error": "witness journal is not bootstrapped"})
                        return
                    self._send(200, journal.current_anchor())
                except V2WitnessJournalError:
                    self._send(409, {"error": "witness journal verification failed"})
                return
            self._send(404, {"error": "not found"})

        def do_POST(self):
            if self.path != "/v2/witness/append":
                self._send(404, {"error": "not found"})
                return
            try:
                body = self._read_json()
                if set(body) != {
                    "pin", "expected_journal_sequence", "expected_entry_hash"
                }:
                    raise ValueError("request schema is invalid")
                receipt = journal.append_pin(
                    body["pin"],
                    expected_journal_sequence=body["expected_journal_sequence"],
                    expected_entry_hash=body["expected_entry_hash"],
                )
                self._send(201, receipt)
            except ValueError as error:
                self._send(400, {"error": str(error)})
            except V2WitnessJournalError:
                self._send(409, {"error": "witness append rejected"})
        \
    return WitnessHandler


def create_loopback_server(journal, *, port=0):
    """Create an unstarted server bound strictly to IPv4 loopback."""
    if type(port) is not int or not 0 <= port <= 65535:
        raise ValueError("port must be an integer from 0 to 65535")
    return ThreadingHTTPServer(
        (LOOPBACK_HOST, port), make_handler(journal)
    )


def journal_from_environment(*, db_path, witness_id, chain_id, genesis_hash):
    """Build a journal from a raw 32-byte Ed25519 key in the process environment."""
    encoded = os.environ.get("MG_CHAIN_WITNESS_PRIVATE_KEY_HEX", "")
    if len(encoded) != 64:
        raise ValueError("MG_CHAIN_WITNESS_PRIVATE_KEY_HEX must contain 32-byte hex")
    try:
        raw_key = bytes.fromhex(encoded)
        private_key = Ed25519PrivateKey.from_private_bytes(raw_key)
    except ValueError as error:
        raise ValueError("witness private key encoding is invalid") from error
    return SQLiteWitnessJournalV2(
        db_path,
        witness_id=witness_id,
        private_key=private_key,
        expected_chain_id=chain_id,
        expected_genesis_hash=genesis_hash,
    )


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(
        description="Run one MG-CHAIN V2 witness on loopback for local testing."
    )
    parser.add_argument("--db", required=True)
    parser.add_argument("--witness-id", required=True)
    parser.add_argument("--chain-id", type=int, default=7737005)
    parser.add_argument("--genesis-hash", required=True)
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()

    witness = journal_from_environment(
        db_path=args.db,
        witness_id=args.witness_id,
        chain_id=args.chain_id,
        genesis_hash=args.genesis_hash,
    )
    server = create_loopback_server(witness, port=args.port)
    print(f"Local witness listening on http://{LOOPBACK_HOST}:{server.server_port}")
    print("Loopback only; not a public network service.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
