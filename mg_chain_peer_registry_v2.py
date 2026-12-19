"""Durable operator-controlled registry for signed v2 bootstrap peers."""
import json
import sqlite3
from contextlib import contextmanager
from pathlib import Path

from mg_chain_peer_discovery_v2 import (
    V2PeerDiscoveryError, verify_bootstrap_record,
)


class V2PeerRegistryError(ValueError):
    """Invalid registry operation or untrusted peer record."""


class V2PeerRegistry:
    def __init__(self, path):
        self.path = str(Path(path))
        if self.path == ":memory:":
            raise V2PeerRegistryError("A durable registry path is required")
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS peers_v2 (
                    peer_id TEXT PRIMARY KEY,
                    host TEXT NOT NULL,
                    port INTEGER NOT NULL,
                    expires_at INTEGER NOT NULL,
                    record_json BLOB NOT NULL,
                    approved INTEGER NOT NULL DEFAULT 0,
                    revoked INTEGER NOT NULL DEFAULT 0
                )
            """)
            columns = {row[1] for row in db.execute("PRAGMA table_info(peers_v2)")}
            if "revoked" not in columns:
                db.execute("ALTER TABLE peers_v2 ADD COLUMN revoked INTEGER NOT NULL DEFAULT 0")

    @contextmanager
    def _connect(self):
        db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        try:
            db.execute("PRAGMA busy_timeout=10000")
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=FULL")
            yield db
        finally:
            db.close()

    def add_signed_record(self, record, public_key_der, *, now):
        try:
            verified = verify_bootstrap_record(record, public_key_der, now=now)
        except V2PeerDiscoveryError as error:
            raise V2PeerRegistryError(str(error)) from error
        encoded = json.dumps(record, sort_keys=True, separators=(",", ":"))
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("""INSERT INTO peers_v2
                (peer_id,host,port,expires_at,record_json,approved,revoked)
                VALUES (?,?,?,?,?,0,0)
                ON CONFLICT(peer_id) DO UPDATE SET
                    host=excluded.host, port=excluded.port,
                    expires_at=excluded.expires_at, record_json=excluded.record_json
            """, (verified["peer_id"], verified["host"], verified["port"],
                  verified["expires_at"], encoded))
            db.execute("COMMIT")
        return {"stored": True, "peer_id": verified["peer_id"], "approved": False,
                "revoked": False}

    def approve_peer(self, peer_id):
        if not isinstance(peer_id, str) or not peer_id.startswith("mgp1-"):
            raise V2PeerRegistryError("Invalid peer ID")
        with self._connect() as db:
            cursor = db.execute(
                "UPDATE peers_v2 SET approved=1 WHERE peer_id=? AND revoked=0", (peer_id,)
            )
        if cursor.rowcount != 1:
            raise V2PeerRegistryError("Peer record does not exist")
        return {"peer_id": peer_id, "approved": True}

    def revoke_peer(self, peer_id):
        if not isinstance(peer_id, str) or not peer_id.startswith("mgp1-"):
            raise V2PeerRegistryError("Invalid peer ID")
        with self._connect() as db:
            cursor = db.execute(
                "UPDATE peers_v2 SET revoked=1, approved=0 WHERE peer_id=?",
                (peer_id,),
            )
        if cursor.rowcount != 1:
            raise V2PeerRegistryError("Peer record does not exist")
        return {"peer_id": peer_id, "approved": False, "revoked": True}

    def unrevoke_peer(self, peer_id):
        if not isinstance(peer_id, str) or not peer_id.startswith("mgp1-"):
            raise V2PeerRegistryError("Invalid peer ID")
        with self._connect() as db:
            cursor = db.execute(
                "UPDATE peers_v2 SET revoked=0 WHERE peer_id=?", (peer_id,)
            )
        if cursor.rowcount != 1:
            raise V2PeerRegistryError("Peer record does not exist")
        return {"peer_id": peer_id, "revoked": False, "approved": False}

    def list_approved(self, *, now):
        with self._connect() as db:
            rows = db.execute(
                "SELECT peer_id,host,port,expires_at,record_json FROM peers_v2 "
                "WHERE approved=1 AND revoked=0 AND expires_at>? ORDER BY peer_id", (now,)
            ).fetchall()
        return [
            {"peer_id": row[0], "host": row[1], "port": row[2],
             "expires_at": row[3], "record": json.loads(row[4])}
            for row in rows
        ]

    def purge_expired(self, *, now):
        with self._connect() as db:
            cursor = db.execute("DELETE FROM peers_v2 WHERE expires_at<=?", (now,))
        return {"deleted": cursor.rowcount}
