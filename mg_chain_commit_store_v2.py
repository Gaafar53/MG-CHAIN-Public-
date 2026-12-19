"""Durable protocol-v2 canonical commit store.

A commit is accepted only after independent revalidation of the v2 staged
candidate and a matching PRECOMMIT quorum. The SQLite transaction atomically
writes the block, resulting state, certificates, and canonical tip. This is a
local durability primitive, not a complete distributed consensus state machine:
higher-round commits require signed round-change evidence to be persisted and
independently reverified during trusted recovery.
"""
import json
import sqlite3
from contextlib import contextmanager
from pathlib import Path

from mg_chain_finality_v2 import (
    V2FinalityEvidenceError, verify_precommit_certificate_v2,
)
from mg_chain_pipeline_v2 import V2PipelineError, validate_and_stage_block_v2
from mg_chain_state_v2 import V2ValidationError, state_root_v2, validate_block_v2, validate_state_v2
from mg_chain_round_change_v2 import (
    V2RoundChangeError, verify_v2_round_change_certificate,
)
from mg_chain_safe_proposal_v2 import (
    V2ProposalSelectionError, select_locked_proposal_target_v2,
)

MAX_RECORD_BYTES = 16 * 1024 * 1024


class V2CommitStoreError(ValueError):
    """Raised when a canonical v2 commit is invalid or conflicts with the tip."""


def _json_bytes(value):
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=True, allow_nan=False).encode("ascii")
    except (TypeError, ValueError, RecursionError) as error:
        raise V2CommitStoreError("Commit contains invalid canonical JSON") from error


def _evidence_identity_bytes(value):
    """Canonicalize evidence semantics while ignoring ECDSA signature randomness."""
    def normalize(item):
        if isinstance(item, dict):
            return {key: normalize(child) for key, child in item.items()
                    if key != "signature"}
        if isinstance(item, list):
            normalized = [normalize(child) for child in item]
            return sorted(normalized, key=_json_bytes)
        return item

    return _json_bytes(normalize(value))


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
                    precommits_json BLOB NOT NULL,
                    round_change_json BLOB NOT NULL DEFAULT '{}'
                )
            """)
            columns = {
                row[1] for row in db.execute("PRAGMA table_info(v2_blocks)")
            }
            if "round_change_json" not in columns:
                db.execute(
                    "ALTER TABLE v2_blocks ADD COLUMN round_change_json BLOB NOT NULL DEFAULT '{}'"
                )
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
        round_change_evidence = round_change_evidence or {}
        if not isinstance(round_change_evidence, dict):
            raise V2CommitStoreError("Round-change evidence bundle must be an object")
        if round_number == 0:
            if round_change_evidence:
                raise V2CommitStoreError("Round zero must not carry round-change evidence")
            verified_round_change = None
        else:
            if set(round_change_evidence) != {"messages", "lock_proofs_by_validator"}:
                raise V2CommitStoreError("Higher-round commits require complete signed round-change evidence")
            try:
                verified_round_change = verify_v2_round_change_certificate(
                    round_change_evidence["messages"], validator_public_keys,
                    height=expected_height, new_round=round_number,
                    lock_proofs_by_validator=round_change_evidence["lock_proofs_by_validator"],
                )
                select_locked_proposal_target_v2(
                    verified_round_change,
                    proposed_block_hash=block["block_hash"],
                    parent_hash=block["parent_hash"],
                )
            except (V2RoundChangeError, V2ProposalSelectionError, KeyError, TypeError) as error:
                raise V2CommitStoreError("Invalid higher-round safe-value evidence") from error
        try:
            candidate = validate_and_stage_block_v2(
                block, prevote_votes, validator_public_keys, parent_state,
                expected_height=expected_height,
                expected_parent_hash=expected_parent_hash,
                round_number=round_number,
            )
            verify_precommit_certificate_v2(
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
            _json_bytes(round_change_evidence),
        ]
        if max(map(len, records)) > MAX_RECORD_BYTES:
            raise V2CommitStoreError("Commit record exceeds size limit")

        try:
            with self._connect() as db:
                db.execute("BEGIN IMMEDIATE")
                existing = db.execute(
                    "SELECT block_hash, block_json, state_json, state_root, "
                    "prevotes_json, precommits_json, round_change_json "
                    "FROM v2_blocks WHERE height=?", (block["height"],)
                ).fetchone()
                if existing is not None and existing[0] == block["block_hash"]:
                    if (bytes(existing[1]) != records[0]
                            or bytes(existing[2]) != records[1]
                            or existing[3] != calculated_root
                            or _evidence_identity_bytes(json.loads(existing[4]))
                                != _evidence_identity_bytes(prevote_votes)
                            or _evidence_identity_bytes(json.loads(existing[5]))
                                != _evidence_identity_bytes(precommit_votes)
                            or _evidence_identity_bytes(json.loads(existing[6]))
                                != _evidence_identity_bytes(round_change_evidence)):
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
                     state_json, prevotes_json, precommits_json, round_change_json)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (block["height"], block["block_hash"], block["parent_hash"],
                     calculated_root, records[0], records[1], records[2], records[3], records[4]),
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
            "round_change_verified": round_number > 0,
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
                "SELECT block_hash,parent_hash,block_json,state_json,state_root,prevotes_json,precommits_json,round_change_json "
                "FROM v2_blocks WHERE height=?", (height,)
            ).fetchone()
        if row is None:
            return None
        try:
            stored_hash, stored_parent = row[0], row[1]
            block, state = json.loads(row[2]), json.loads(row[3])
            state_root, prevotes, precommits = row[4], json.loads(row[5]), json.loads(row[6])
            round_change_evidence = json.loads(row[7])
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
            "round_change_evidence": round_change_evidence,
            "committed": True, "finalized": False,
        }

    def integrity_check(self):
        with self._connect() as db:
            result = db.execute("PRAGMA integrity_check").fetchone()[0]
        if result != "ok":
            raise V2CommitStoreError("SQLite integrity check failed")
        return {"ok": True}
