"""Durable experimental round coordinator for MG-CHAIN.

A verified round-change quorum advances the local round counter only.
It never unlocks a validator, authorizes a proposal, or finalizes a block.
"""
from contextlib import closing
import json
import sqlite3
from pathlib import Path

from mg_chain_consensus import ValidatorSet
from mg_chain_round_change import (
    RoundChangeError, verify_round_change_certificate,
)


class RoundManagerError(ValueError):
    """Invalid or unsafe local round transition."""


class RoundManager:
    def __init__(self, path, validator_set, lock_store=None):
        if path == ":memory:":
            raise RoundManagerError("A durable database path is required")
        if not isinstance(validator_set, ValidatorSet):
            raise RoundManagerError("A validated fixed validator set is required")
        self.path = str(Path(path))
        self.validator_set = validator_set
        self.lock_store = lock_store
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        with closing(self._connect()) as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("""
                CREATE TABLE IF NOT EXISTS round_state (
                    height INTEGER PRIMARY KEY,
                    current_round INTEGER NOT NULL,
                    certificate_json BLOB NOT NULL
                )
            """)

    def _connect(self):
        db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        db.execute("PRAGMA busy_timeout=10000")
        db.execute("PRAGMA synchronous=FULL")
        return db

    def current_round(self, height):
        if type(height) is not int or height < 1:
            raise RoundManagerError("Height must be a positive integer")
        with closing(self._connect()) as db:
            row = db.execute(
                "SELECT current_round FROM round_state WHERE height=?",
                (height,),
            ).fetchone()
        return 0 if row is None else row[0]

    def advance(self, messages, *, height, new_round):
        """Advance only with a valid signed quorum certificate.

        The lock store is deliberately not modified. A timeout, local timer,
        or unsigned round-change notice cannot advance this state.
        """
        try:
            certificate = verify_round_change_certificate(
                messages, self.validator_set,
                height=height, new_round=new_round,
            )
        except RoundChangeError as error:
            raise RoundManagerError(str(error)) from error
        encoded = json.dumps(messages, sort_keys=True, separators=(",", ":"))
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT current_round FROM round_state WHERE height=?",
                (height,),
            ).fetchone()
            old_round = 0 if row is None else row[0]
            if new_round <= old_round:
                raise RoundManagerError("Round must advance monotonically")
            db.execute("""
                INSERT INTO round_state(height,current_round,certificate_json)
                VALUES(?,?,?)
                ON CONFLICT(height) DO UPDATE SET
                    current_round=excluded.current_round,
                    certificate_json=excluded.certificate_json
            """, (height, new_round, encoded))
            db.execute("COMMIT")
        except Exception:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise
        finally:
            db.close()
        lock = None if self.lock_store is None else self.lock_store.get_lock(height)
        return {
            "height": height,
            "previous_round": old_round,
            "current_round": new_round,
            "proposer": self.validator_set.proposer_for(
                height=height, round_number=new_round),
            "certificate_valid": True,
            "lock_preserved": lock,
            "unlocked": False,
            "finalized": False,
            "status": "ROUND_ADVANCED_ONLY",
        }
