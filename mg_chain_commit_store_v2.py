"""Durable protocol-v2 canonical commit store.

A commit is accepted only after independent revalidation of the v2 staged
candidate and a matching PRECOMMIT quorum. The SQLite transaction atomically
writes the block, resulting state, certificates, and canonical tip. This is a
local durability primitive, not a complete distributed consensus state machine:
round-change safety and validator operation independence remain external gates.
"""
import json
import sqlite3
from contextlib import contextmanager
from pathlib import Path

from mg_chain_finality_v2 import (
    V2FinalityEvidenceError, verify_precommit_certificate_v2,
)
from mg_chain_pipeline_v2 import V2PipelineError, validate_and_stage_block_v2
from mg_chain_safe_proposal_v2 import (
    V2ProposalSelectionError, select_locked_proposal_target_v2,
)
from mg_chain_state_v2 import V2ValidationError, state_root_v2, validate_block_v2, validate_state_v2

MAX_RECORD_BYTES = 16 * 1024 * 1024


class V2CommitStoreError(ValueError):
    """Raised when a canonical v2 commit is invalid or conflicts with the tip."""


def _json_bytes(value):
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=True, allow_nan=False).encode("ascii")
    except (TypeError, ValueError, RecursionError) as error:
        raise V2CommitStoreError("Commit contains invalid canonical JSON") from error


class V2CommitStore:
    """SQLite-backed canonical v2 chain with atomic tip advancement."""

    def __init__(self, path):
        self.path = str(Path(path))
        if self.path == ":memory:":
            raise V2CommitStoreError("A durable file path is required")
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS v2_blocks (
                    height INTEGER PRIMARY KEY,
                    block_hash TEXT UNIQUE NOT NULL,
                    parent_hash TEXT NOT NULL,
                    state_root TEXT NOT NULL,
                    block_json BLOB NOT NULL,
                    state_json BLOB NOT NULL,
                    prevotes_json BLOB NOT NULL,
                    precommits_json BLOB NOT NULL
                )
            """)
            db.execute("""
                CREATE TABLE IF NOT EXISTS v2_tip (
                    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                    height INTEGER NOT NULL,
                    block_hash TEXT NOT NULL
                )
            """)

    @contextmanager
    def _connect(self):
        db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        try:
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("PRAGMA busy_timeout=10000")
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=FULL")
            yield db
        finally:
            db.close()

    def commit_block_v2(
        self, block, prevote_votes, precommit_votes, validator_public_keys,
        parent_state, *, expected_height, expected_parent_hash, round_number,
        round_change_evidence=None,
    ):
        """Revalidate and atomically commit one exact next canonical block."""
        if type(round_number) is not int or round_number < 0:
            raise V2CommitStoreError("Round must be a non-negative integer")
        if round_number != 0:
            if round_change_evidence is None:
                raise V2CommitStoreError(
                    "Higher-round commit requires reviewed v2 round-change lock evidence"
                )
            try:
                selection = select_locked_proposal_target_v2(
                    round_change_evidence,
                    proposed_block_hash=block.get("block_hash"),
                    parent_hash=block.get("parent_hash"),
                )
            except V2ProposalSelectionError as error:
                raise V2CommitStoreError(str(error)) from error
            if (selection["height"] != block.get("height")
                    or selection["round"] != round_number):
                raise V2CommitStoreError("Round-change evidence target mismatch")
        try:
            candidate = validate_and_stage_block_v2(
                block, prevote_votes, validator_public_keys, parent_state,
                expected_height=expected_height,
                expected_parent_hash=expected_parent_hash,
                round_number=round_number,
            )
            precommit = verify_precommit_certificate_v2(
                precommit_votes, validator_public_keys,
                height=block["height"], round_number=round_number,
                block_hash=block["block_hash"], parent_hash=block["parent_hash"],
            )
            validate_block_v2(
                block, expected_height=expected_height,
                expected_parent_hash=expected_parent_hash,
            )
            validate_state_v2(candidate["candidate_state"])
            calculated_root = state_root_v2(candidate["candidate_state"])
        except (V2PipelineError, V2FinalityEvidenceError, V2ValidationError) as error:
            raise V2CommitStoreError(str(error)) from error

        if calculated_root != candidate["candidate_state_root"]:
            raise V2CommitStoreError("Candidate state root mismatch")
        records = [
            _json_bytes(block), _json_bytes(candidate["candidate_state"]),
            _json_bytes(prevote_votes), _json_bytes(precommit_votes),
        ]
        if max(map(len, records)) > MAX_RECORD_BYTES:
            raise V2CommitStoreError("Commit record exceeds size limit")

        try:
            with self._connect() as db:
                db.execute("BEGIN IMMEDIATE")
                # An exact retry must be recognized before comparing the caller's
                # parent state with the already-advanced canonical tip state.
                existing = db.execute(
                    "SELECT block_hash, block_json, state_json, state_root "
                    "FROM v2_blocks WHERE height=?", (block["height"],)
                ).fetchone()
                if existing is not None and existing[0] == block["block_hash"]:
                    if (bytes(existing[1]) != records[0]
                            or bytes(existing[2]) != records[1]
                            or existing[3] != calculated_root):
                        raise V2CommitStoreError(
                            "Stored block does not match the revalidated commit candidate"
                        )
                    tip_retry = db.execute(
                        "SELECT height, block_hash FROM v2_tip WHERE singleton=1"
                    ).fetchone()
                    if (tip_retry is None or tip_retry[0] < block["height"]
                            or (tip_retry[0] == block["height"]
                                and tip_retry[1] != block["block_hash"])):
                        raise V2CommitStoreError(
                            "Idempotent block exists outside the canonical tip"
                        )
                    db.execute("COMMIT")
                    return self.get_tip()

                tip = db.execute(
                    "SELECT height, block_hash FROM v2_tip WHERE singleton=1"
                ).fetchone()
                if tip is not None:
                    previous = db.execute(
                        "SELECT state_json, state_root FROM v2_blocks WHERE height=? AND block_hash=?",
                        (tip[0], tip[1]),
                    ).fetchone()
                    if previous is None:
                        raise V2CommitStoreError("Canonical tip has no matching stored block")
                    try:
                        previous_state = json.loads(previous[0])
                        validate_state_v2(previous_state)
                    except (ValueError, TypeError, V2ValidationError) as error:
                        raise V2CommitStoreError("Stored parent state failed validation") from error
                    if state_root_v2(previous_state) != previous[1]:
                        raise V2CommitStoreError("Stored parent state root mismatch")
                    if _json_bytes(parent_state) != _json_bytes(previous_state):
                        raise V2CommitStoreError("Supplied parent state does not match canonical tip state")
                    if tip[0] + 1 != block["height"] or tip[1] != block["parent_hash"]:
                        existing = db.execute(
                            "SELECT block_hash FROM v2_blocks WHERE height=?",
                            (block["height"],),
                        ).fetchone()
                        if existing is not None and existing[0] == block["block_hash"]:
                            db.execute("COMMIT")
                            return self.get_tip()
                        raise V2CommitStoreError("Block does not extend the canonical tip")
                elif block["height"] != expected_height:
                    raise V2CommitStoreError("First commit height does not match expectation")

                existing = db.execute(
                    "SELECT block_hash FROM v2_blocks WHERE height=?", (block["height"],)
                ).fetchone()
                if existing is not None:
                    raise V2CommitStoreError("Different block already committed at this height")

                db.execute(
                    """INSERT INTO v2_blocks
                    (height, block_hash, parent_hash, state_root, block_json,
                     state_json, prevotes_json, precommits_json)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                    (block["height"], block["block_hash"], block["parent_hash"],
                     calculated_root, records[0], records[1], records[2], records[3]),
                )
                db.execute(
                    """INSERT INTO v2_tip(singleton,height,block_hash) VALUES (1,?,?)
                       ON CONFLICT(singleton) DO UPDATE SET
                           height=excluded.height,
                           block_hash=excluded.block_hash""",
                    (block["height"], block["block_hash"]),
                )
                db.execute("COMMIT")
        except V2CommitStoreError:
            raise
        except sqlite3.IntegrityError as error:
            raise V2CommitStoreError("Canonical commit conflicts with stored chain") from error
        except sqlite3.Error as error:
            raise V2CommitStoreError("Canonical commit transaction failed") from error

        return {
            "committed": True, "finalized": False,
            "canonical_chain_changed": True, "height": block["height"],
            "block_hash": block["block_hash"], "state_root": calculated_root,
            "precommit_quorum_verified": True,
        }

    def verify_recovery(self):
        """Fail closed unless every stored block and the tip form one valid chain."""
        with self._connect() as db:
            rows = db.execute(
                "SELECT height,block_hash,parent_hash,state_root,block_json,state_json "
                "FROM v2_blocks ORDER BY height"
            ).fetchall()
            tip = db.execute(
                "SELECT height,block_hash FROM v2_tip WHERE singleton=1"
            ).fetchone()

        if not rows:
            if tip is not None:
                raise V2CommitStoreError("Canonical tip exists without stored blocks")
            return {"ok": True, "height": 0, "block_count": 0}
        if tip is None:
            raise V2CommitStoreError("Stored blocks exist without a canonical tip")

        previous_hash = None
        expected_height = 1
        for row in rows:
            height, stored_hash, stored_parent, stored_root = row[:4]
            try:
                block = json.loads(row[4])
                state = json.loads(row[5])
                validate_block_v2(
                    block, expected_height=expected_height,
                    expected_parent_hash=stored_parent,
                )
                validate_state_v2(state)
                calculated_root = state_root_v2(state)
            except (ValueError, TypeError, KeyError, V2ValidationError) as error:
                raise V2CommitStoreError(
                    "Stored chain record failed recovery validation"
                ) from error
            if (block.get("block_hash") != stored_hash
                    or block.get("parent_hash") != stored_parent
                    or calculated_root != stored_root):
                raise V2CommitStoreError(
                    "Stored block metadata or state root mismatch"
                )
            if expected_height > 1 and stored_parent != previous_hash:
                raise V2CommitStoreError("Stored chain has a parent-link discontinuity")
            previous_hash = stored_hash
            expected_height += 1

        last_height = expected_height - 1
        if tip != (last_height, previous_hash):
            raise V2CommitStoreError("Canonical tip does not match recovered chain")
        return {"ok": True, "height": last_height, "block_count": len(rows)}

    def get_tip(self):
        self.verify_recovery()
        with self._connect() as db:
            tip = db.execute(
                "SELECT height, block_hash FROM v2_tip WHERE singleton=1"
            ).fetchone()
        if tip is None:
            return {"height": 0, "block_hash": None, "committed": False}
        return {"height": tip[0], "block_hash": tip[1], "committed": True}

    def get_block(self, height):
        with self._connect() as db:
            row = db.execute(
                "SELECT block_hash,parent_hash,block_json,state_json,state_root,prevotes_json,precommits_json "
                "FROM v2_blocks WHERE height=?", (height,)
            ).fetchone()
        if row is None:
            return None
        try:
            stored_hash, stored_parent = row[0], row[1]
            block, state = json.loads(row[2]), json.loads(row[3])
            state_root, prevotes, precommits = row[4], json.loads(row[5]), json.loads(row[6])
            validate_block_v2(
                block, expected_height=height,
                expected_parent_hash=stored_parent,
            )
            validate_state_v2(state)
            if (block.get("block_hash") != stored_hash
                    or block.get("parent_hash") != stored_parent):
                raise V2CommitStoreError("Stored block metadata mismatch")
            if state_root_v2(state) != state_root:
                raise V2CommitStoreError("Recovered state root mismatch")
        except (ValueError, TypeError, KeyError, V2ValidationError) as error:
            raise V2CommitStoreError("Stored block failed recovery validation") from error
        return {
            "block": block, "state": state, "state_root": state_root,
            "prevotes": prevotes, "precommits": precommits,
            "committed": True, "finalized": False,
        }

    def integrity_check(self):
        with self._connect() as db:
            result = db.execute("PRAGMA integrity_check").fetchone()[0]
        if result != "ok":
            raise V2CommitStoreError("SQLite integrity check failed")
        return {"ok": True}
