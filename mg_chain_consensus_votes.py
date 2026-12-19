"""Phase-specific MG-CHAIN vote signing with durable anti-equivocation.

Experimental phase-vote journal and local PRECOMMIT gate only. It does not
implement networking, formal lock/unlock proofs, round changes, block commit,
or consensus finality.
"""
import base64
from contextlib import closing
import hashlib
import json
import re
import sqlite3
from pathlib import Path

from mg_chain_crypto import BadSignatureError, NIST256p, SigningKey, VerifyingKey, util
from mg_chain_crypto import UnexpectedDER
from mg_chain_crypto import MalformedPointError

NETWORK = "MG-CHAIN"
CHAIN_ID = 7737005
PROTOCOL_VERSION = 1
DOMAIN = b"MG-CHAIN-PHASE-VOTE-v1\x00"
HASH_RE = re.compile(r"^[0-9a-f]{64}$")
PHASES = {"PREVOTE", "PRECOMMIT"}


class PhaseVoteError(ValueError):
    """Invalid phase vote, signature, or anti-equivocation operation."""


def _validate_target(*, height, round_number, phase, block_hash, parent_hash):
    if type(height) is not int or height < 1:
        raise PhaseVoteError("Height must be a positive integer")
    if type(round_number) is not int or round_number < 0:
        raise PhaseVoteError("Round must be a non-negative integer")
    if phase not in PHASES:
        raise PhaseVoteError("Unsupported vote phase")
    if not isinstance(block_hash, str) or not HASH_RE.fullmatch(block_hash):
        raise PhaseVoteError("Block hash must be 32-byte lowercase hexadecimal")
    if not isinstance(parent_hash, str) or not HASH_RE.fullmatch(parent_hash):
        raise PhaseVoteError("Parent hash must be 32-byte lowercase hexadecimal")


def _identity(signing_key):
    if not isinstance(signing_key, SigningKey) or signing_key.curve != NIST256p:
        raise PhaseVoteError("Validator signing key must use P-256")
    der = signing_key.get_verifying_key().to_der()
    return "mgp1-" + hashlib.sha256(der).hexdigest()


def _payload(vote):
    body = {
        "network": NETWORK,
        "chain_id": CHAIN_ID,
        "protocol_version": PROTOCOL_VERSION,
        "height": vote["height"],
        "round": vote["round"],
        "phase": vote["phase"],
        "block_hash": vote["block_hash"],
        "parent_hash": vote["parent_hash"],
        "validator_id": vote["validator_id"],
    }
    return DOMAIN + json.dumps(
        body, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("ascii")


def verify_phase_vote(vote, public_key_der):
    """Verify one phase-bound vote against its validator public key."""
    required = {
        "network", "chain_id", "protocol_version", "height", "round",
        "phase", "block_hash", "parent_hash", "validator_id", "signature",
    }
    if not isinstance(vote, dict) or set(vote) != required:
        raise PhaseVoteError("Malformed phase vote")
    _validate_target(
        height=vote["height"], round_number=vote["round"],
        phase=vote["phase"], block_hash=vote["block_hash"],
        parent_hash=vote["parent_hash"],
    )
    if (vote["network"] != NETWORK or type(vote["chain_id"]) is not int
            or vote["chain_id"] != CHAIN_ID
            or type(vote["protocol_version"]) is not int
            or vote["protocol_version"] != PROTOCOL_VERSION):
        raise PhaseVoteError("Vote network or protocol version mismatch")
    try:
        key = VerifyingKey.from_der(public_key_der)
        if key.curve != NIST256p or key.to_der() != public_key_der:
            raise PhaseVoteError("Public key must be canonical P-256 DER")
        expected_id = "mgp1-" + hashlib.sha256(public_key_der).hexdigest()
        if vote["validator_id"] != expected_id:
            raise PhaseVoteError("Validator identity/public key mismatch")
        signature = base64.b64decode(vote["signature"], validate=True)
        key.verify(
            signature, _payload(vote), hashfunc=hashlib.sha256,
            sigdecode=util.sigdecode_der,
        )
    except (UnexpectedDER, MalformedPointError, ValueError, TypeError,
            BadSignatureError) as error:
        if isinstance(error, PhaseVoteError):
            raise
        raise PhaseVoteError("Invalid phase vote signature or encoding") from error
    return {"valid": True, "phase": vote["phase"],
            "validator_id": expected_id, "height": vote["height"],
            "round": vote["round"]}


class PhaseVoteJournal:
    """Durably sign once per vote slot; fail closed on conflicting precommits.

    Until formal lock/unlock proofs are implemented, this conservative journal
    refuses a different PRECOMMIT target at any round of the same height.
    The database stores public vote evidence, never private keys.
    """

    def __init__(self, path):
        self.path = str(Path(path))
        if self.path == ":memory:":
            raise PhaseVoteError("A durable file path is required")
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        with closing(self._connect()) as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("""
                CREATE TABLE IF NOT EXISTS phase_votes (
                    validator_id TEXT NOT NULL,
                    height INTEGER NOT NULL,
                    round INTEGER NOT NULL,
                    phase TEXT NOT NULL,
                    block_hash TEXT NOT NULL,
                    parent_hash TEXT NOT NULL,
                    vote_json BLOB NOT NULL,
                    PRIMARY KEY (validator_id, height, round, phase)
                )
            """)
            db.execute("""
                CREATE INDEX IF NOT EXISTS phase_votes_precommit_height_idx
                ON phase_votes (validator_id, height, phase)
            """)

    def _connect(self):
        db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        db.execute("PRAGMA busy_timeout=10000")
        db.execute("PRAGMA synchronous=FULL")
        return db

    def sign_once(self, signing_key, *, height, round_number, phase,
                  block_hash, parent_hash, prevote_evidence=None,
                  validator_public_keys=None, lock_store=None):
        _validate_target(height=height, round_number=round_number,
                         phase=phase, block_hash=block_hash,
                         parent_hash=parent_hash)
        identity = _identity(signing_key)
        if phase == "PRECOMMIT":
            if not isinstance(validator_public_keys, dict) or not isinstance(prevote_evidence, list):
                raise PhaseVoteError("PRECOMMIT requires verified PREVOTE quorum evidence")
            from mg_chain_consensus import ValidatorSet
            try:
                validator_set = ValidatorSet(validator_public_keys)
            except Exception as error:
                raise PhaseVoteError("Invalid PRECOMMIT validator set") from error
            if identity not in validator_set.validator_ids:
                raise PhaseVoteError("Local signer is not in the validator set")
            seen = set()
            for evidence in prevote_evidence:
                if not isinstance(evidence, dict) or evidence.get("phase") != "PREVOTE":
                    raise PhaseVoteError("PRECOMMIT evidence must contain PREVOTE messages only")
                voter = evidence.get("validator_id")
                try:
                    key_der = validator_set.public_key(voter)
                    verify_phase_vote(evidence, key_der)
                except Exception as error:
                    raise PhaseVoteError("Invalid PREVOTE quorum evidence") from error
                if (evidence["height"] != height or evidence["round"] != round_number
                        or evidence["block_hash"] != block_hash
                        or evidence["parent_hash"] != parent_hash):
                    raise PhaseVoteError("PREVOTE evidence target mismatch")
                if voter in seen:
                    raise PhaseVoteError("Duplicate PREVOTE evidence")
                seen.add(voter)
            if len(seen) < validator_set.quorum:
                raise PhaseVoteError("PREVOTE quorum not reached; PRECOMMIT refused")
            if identity not in seen:
                raise PhaseVoteError("Local validator must PREVOTE before PRECOMMIT")
            from mg_chain_locking import LockStateStore
            if not isinstance(lock_store, LockStateStore):
                raise PhaseVoteError("PRECOMMIT requires a real durable validator lock store")
            if (lock_store.validator_set.validator_ids != validator_set.validator_ids
                    or any(
                        lock_store.validator_set.public_key(validator_id)
                        != validator_set.public_key(validator_id)
                        for validator_id in validator_set.validator_ids
                    )):
                raise PhaseVoteError("Lock store validator set does not match PRECOMMIT validator set")
            try:
                lock = lock_store.apply_prevote_quorum(
                    prevote_evidence, height=height, round_number=round_number,
                    block_hash=block_hash, parent_hash=parent_hash,
                )
            except Exception as error:
                raise PhaseVoteError("PRECOMMIT refused because durable lock transition failed") from error
            if (not lock.get("locked") or lock.get("height") != height
                    or lock.get("round") != round_number
                    or lock.get("block_hash") != block_hash
                    or lock.get("parent_hash") != parent_hash):
                raise PhaseVoteError("PRECOMMIT refused because durable lock does not match target")
        unsigned = {
            "network": NETWORK, "chain_id": CHAIN_ID,
            "protocol_version": PROTOCOL_VERSION,
            "height": height, "round": round_number, "phase": phase,
            "block_hash": block_hash, "parent_hash": parent_hash,
            "validator_id": identity,
        }
        encoded_unsigned = json.dumps(
            unsigned, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        )
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            existing = db.execute(
                """SELECT block_hash, parent_hash, vote_json FROM phase_votes
                   WHERE validator_id=? AND height=? AND round=? AND phase=?""",
                (identity, height, round_number, phase),
            ).fetchone()
            if existing:
                if existing[0] != block_hash or existing[1] != parent_hash:
                    raise PhaseVoteError("Conflicting vote refused for this height/round/phase")
                db.execute("COMMIT")
                return json.loads(existing[2])

            if phase == "PRECOMMIT":
                prior = db.execute(
                    """SELECT block_hash, parent_hash FROM phase_votes
                       WHERE validator_id=? AND height=? AND phase='PRECOMMIT'
                       LIMIT 1""", (identity, height)
                ).fetchone()
                if prior and (prior[0] != block_hash or prior[1] != parent_hash):
                    raise PhaseVoteError(
                        "Conflicting PRECOMMIT refused until a reviewed lock/unlock protocol exists"
                    )

            signature = signing_key.sign(
                DOMAIN + encoded_unsigned.encode("ascii"),
                hashfunc=hashlib.sha256, sigencode=util.sigencode_der,
            )
            vote = dict(unsigned)
            vote["signature"] = base64.b64encode(signature).decode("ascii")
            db.execute(
                """INSERT INTO phase_votes
                   (validator_id,height,round,phase,block_hash,parent_hash,vote_json)
                   VALUES (?,?,?,?,?,?,?)""",
                (identity, height, round_number, phase, block_hash,
                 parent_hash, json.dumps(vote, sort_keys=True,
                                         separators=(",", ":")).encode("ascii")),
            )
            db.execute("COMMIT")
            return vote
        except Exception:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise
        finally:
            db.close()


class PrecommitGate:
    """Collect a PREVOTE quorum before allowing the local PRECOMMIT signature.

    This is a single-process phase gate, not a full network consensus engine.
    It uses a fixed validator set and conservative no-unlock rule.
    """

    def __init__(self, validator_set, journal, *, height, round_number,
                 block_hash, parent_hash, lock_store=None):
        from mg_chain_consensus import ValidatorSet
        if not isinstance(validator_set, ValidatorSet):
            raise PhaseVoteError("A validated fixed validator set is required")
        _validate_target(height=height, round_number=round_number,
                         phase="PREVOTE", block_hash=block_hash,
                         parent_hash=parent_hash)
        self.validator_set = validator_set
        self.journal = journal
        self.lock_store = lock_store
        self.height = height
        self.round_number = round_number
        self.block_hash = block_hash
        self.parent_hash = parent_hash
        self._prevotes = {}

    def add_prevote(self, vote):
        """Accept one valid PREVOTE for this exact height/round/block target."""
        if not isinstance(vote, dict) or vote.get("phase") != "PREVOTE":
            raise PhaseVoteError("Only PREVOTE messages are accepted")
        identity = vote.get("validator_id")
        try:
            public_key = self.validator_set.public_key(identity)
        except Exception as error:
            raise PhaseVoteError("PREVOTE from an unconfigured validator") from error
        verify_phase_vote(vote, public_key)
        if (vote["height"] != self.height
                or vote["round"] != self.round_number
                or vote["block_hash"] != self.block_hash
                or vote["parent_hash"] != self.parent_hash):
            raise PhaseVoteError("PREVOTE does not match the active round target")
        existing = self._prevotes.get(identity)
        if existing is not None:
            # ECDSA signatures need not be deterministic. Compare the signed
            # fields, not DER signature bytes, for identical retransmissions.
            signed_fields = (
                "network", "chain_id", "protocol_version", "height", "round",
                "phase", "block_hash", "parent_hash", "validator_id",
            )
            if any(existing.get(field) != vote.get(field) for field in signed_fields):
                raise PhaseVoteError("Conflicting PREVOTE from validator")
        else:
            self._prevotes[identity] = vote
        prevote_quorum = len(self._prevotes) >= self.validator_set.quorum
        lock_store_ready = False
        if prevote_quorum and self.lock_store is not None:
            from mg_chain_locking import LockStateStore
            lock_store_ready = (
                isinstance(self.lock_store, LockStateStore)
                and self.lock_store.validator_set.validator_ids
                    == self.validator_set.validator_ids
                and all(
                    self.lock_store.validator_set.public_key(validator_id)
                    == self.validator_set.public_key(validator_id)
                    for validator_id in self.validator_set.validator_ids
                )
            )
        return {
            "accepted": True,
            "prevote_count": len(self._prevotes),
            "quorum_required": self.validator_set.quorum,
            "prevote_quorum": prevote_quorum,
            "lock_store_ready": lock_store_ready,
            "precommit_allowed": prevote_quorum and lock_store_ready,
        }

    def make_precommit(self, signing_key):
        """Sign PRECOMMIT only after quorum and the local matching PREVOTE."""
        identity = _identity(signing_key)
        try:
            self.validator_set.public_key(identity)
        except Exception as error:
            raise PhaseVoteError("Local signer is not in the validator set") from error
        if len(self._prevotes) < self.validator_set.quorum:
            raise PhaseVoteError("PREVOTE quorum not reached; PRECOMMIT refused")
        if identity not in self._prevotes:
            raise PhaseVoteError("Local validator must PREVOTE this target before PRECOMMIT")
        return self.journal.sign_once(
            signing_key, height=self.height, round_number=self.round_number,
            phase="PRECOMMIT", block_hash=self.block_hash,
            parent_hash=self.parent_hash,
            prevote_evidence=list(self._prevotes.values()),
            validator_public_keys={
                identity: self.validator_set.public_key(identity)
                for identity in self.validator_set.validator_ids
            },
            lock_store=self.lock_store,
        )

    @property
    def prevote_count(self):
        return len(self._prevotes)



def verify_precommit_certificate(votes, validator_set, *, height,
                                  round_number, block_hash, parent_hash):
    """Verify a same-target PRECOMMIT quorum; does not finalize a block."""
    from mg_chain_consensus import ValidatorSet
    if not isinstance(validator_set, ValidatorSet):
        raise PhaseVoteError("A validated fixed validator set is required")
    _validate_target(height=height, round_number=round_number,
                     phase="PRECOMMIT", block_hash=block_hash,
                     parent_hash=parent_hash)
    if not isinstance(votes, list):
        raise PhaseVoteError("PRECOMMIT certificate must be a list")
    seen = set()
    for vote in votes:
        if not isinstance(vote, dict) or vote.get("phase") != "PRECOMMIT":
            raise PhaseVoteError("Certificate contains a non-PRECOMMIT vote")
        identity = vote.get("validator_id")
        try:
            public_key = validator_set.public_key(identity)
            verify_phase_vote(vote, public_key)
        except Exception as error:
            raise PhaseVoteError("Invalid PRECOMMIT certificate signature") from error
        if (vote["height"] != height or vote["round"] != round_number
                or vote["block_hash"] != block_hash
                or vote["parent_hash"] != parent_hash):
            raise PhaseVoteError("PRECOMMIT certificate target mismatch")
        if identity in seen:
            raise PhaseVoteError("Duplicate validator in PRECOMMIT certificate")
        seen.add(identity)
    if len(seen) < validator_set.quorum:
        raise PhaseVoteError("PRECOMMIT quorum not reached")
    return {"valid": True, "precommit_count": len(seen),
            "quorum_required": validator_set.quorum, "height": height,
            "round": round_number, "block_hash": block_hash,
            "parent_hash": parent_hash, "finalized": False,
            "status": "VERIFIED_PRECOMMIT_CERTIFICATE_ONLY"}
