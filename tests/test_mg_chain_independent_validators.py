"""Multi-process integration test for independent MG-CHAIN validators.

Each validator runs in its own spawned OS process with its own vote journal
and durable lock database. This is a local integration test, not a public
network deployment or a proof of production BFT safety.
"""
import hashlib
import multiprocessing
import tempfile
import unittest
from pathlib import Path

from mg_chain_crypto import NIST256p, SigningKey

from mg_chain_consensus import ValidatorSet
from mg_chain_consensus_votes import verify_precommit_certificate


def _validator_process(connection, private_key_der, public_keys, base_path,
                       height, block_hash, parent_hash):
    """Run one validator's independent durable state in a child process."""
    try:
        from mg_chain_crypto import SigningKey
        from mg_chain_consensus import ValidatorSet
        from mg_chain_consensus_votes import PhaseVoteJournal, PrecommitGate
        from mg_chain_locking import LockStateStore

        key = SigningKey.from_der(private_key_der)
        validator_set = ValidatorSet(public_keys)
        journal = PhaseVoteJournal(str(Path(base_path) / "votes.sqlite"))
        prevote = journal.sign_once(
            key, height=height, round_number=0, phase="PREVOTE",
            block_hash=block_hash, parent_hash=parent_hash,
        )
        connection.send({"ok": True, "phase": "PREVOTE", "vote": prevote})

        evidence = connection.recv()
        gate = PrecommitGate(
            validator_set, journal, height=height, round_number=0,
            block_hash=block_hash, parent_hash=parent_hash,
            lock_store=LockStateStore(
                str(Path(base_path) / "locks.sqlite"), validator_set),
        )
        for vote in evidence:
            gate.add_prevote(vote)
        precommit = gate.make_precommit(key)
        lock = gate.lock_store.get_lock(height)
        connection.send({
            "ok": True, "phase": "PRECOMMIT", "vote": precommit,
            "lock": lock,
        })
    except Exception as error:
        try:
            connection.send({"ok": False, "error": type(error).__name__ + ": " + str(error)})
        except Exception:
            pass
    finally:
        connection.close()


class IndependentValidatorProcessTests(unittest.TestCase):
    def test_four_independent_processes_exchange_votes_and_lock_before_precommit(self):
        context = multiprocessing.get_context("spawn")
        with tempfile.TemporaryDirectory() as temporary:
            keys = [SigningKey.generate(curve=NIST256p) for _ in range(4)]
            public_keys = {
                "mgp1-" + hashlib.sha256(key.get_verifying_key().to_der()).hexdigest():
                    key.get_verifying_key().to_der()
                for key in keys
            }
            validator_set = ValidatorSet(public_keys)
            block_hash = "a" * 64
            parent_hash = "b" * 64
            height = 77
            processes = []
            parents = []
            children = []
            try:
                for index, key in enumerate(keys):
                    parent, child = context.Pipe(duplex=True)
                    process = context.Process(
                        target=_validator_process,
                        args=(
                            child, key.to_der(), public_keys,
                            str(Path(temporary) / f"validator-{index}"),
                            height, block_hash, parent_hash,
                        ),
                    )
                    process.start()
                    child.close()
                    processes.append(process)
                    parents.append(parent)
                    children.append(child)

                prevotes = []
                for connection in parents:
                    self.assertTrue(connection.poll(20), "validator did not publish PREVOTE")
                    message = connection.recv()
                    self.assertTrue(message["ok"], message.get("error"))
                    self.assertEqual(message["phase"], "PREVOTE")
                    prevotes.append(message["vote"])

                self.assertEqual(len(prevotes), validator_set.validator_count)
                for connection in parents:
                    connection.send(prevotes)

                precommits = []
                for connection in parents:
                    self.assertTrue(connection.poll(20), "validator did not publish PRECOMMIT")
                    message = connection.recv()
                    self.assertTrue(message["ok"], message.get("error"))
                    self.assertEqual(message["phase"], "PRECOMMIT")
                    self.assertTrue(message["lock"]["locked"])
                    self.assertEqual(message["lock"]["height"], height)
                    self.assertEqual(message["lock"]["block_hash"], block_hash)
                    precommits.append(message["vote"])

                certificate = verify_precommit_certificate(
                    precommits, validator_set, height=height, round_number=0,
                    block_hash=block_hash, parent_hash=parent_hash,
                )
                self.assertTrue(certificate["valid"])
                self.assertEqual(certificate["precommit_count"], 4)
                self.assertFalse(certificate["finalized"])
            finally:
                for connection in parents:
                    connection.close()
                for process in processes:
                    process.join(timeout=5)
                    if process.is_alive():
                        process.terminate()
                        process.join(timeout=5)
                self.assertTrue(all(not process.is_alive() for process in processes))


if __name__ == "__main__":
    unittest.main()
