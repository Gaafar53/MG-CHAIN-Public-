"""Authenticated V3 vote exchange across independent loopback runtimes."""
import tempfile
import unittest
from pathlib import Path

from mg_chain_crypto import NIST256p, SigningKey
from mg_chain_consensus_votes_v3 import create_vote_v3, validator_id_v3
from mg_chain_finality_v3 import verify_v3_precommit_certificate
from mg_chain_peer_protocol import ReplayGuard
from mg_chain_peer_runtime import PeerNodeRuntime, send_phase_vote_v3
from mg_chain_received_votes_v3 import V3ReceivedVoteStore


class IndependentPeerVoteNetworkV3Tests(unittest.IsolatedAsyncioTestCase):
    async def test_three_validators_reach_v3_quorum_without_finality(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            keys = [SigningKey.generate(curve=NIST256p) for _ in range(4)]
            public = {
                validator_id_v3(key.get_verifying_key().to_der()):
                key.get_verifying_key().to_der()
                for key in keys
            }

            receiver_id = validator_id_v3(
                keys[3].get_verifying_key().to_der()
            )
            receiver_store = V3ReceivedVoteStore(
                root / "receiver-v3.sqlite",
                public,
                validator_set_epoch=7,
            )

            runtimes = []
            addresses = []
            try:
                for index, key in enumerate(keys):
                    runtime = PeerNodeRuntime(
                        signing_key=key,
                        trusted_peers=public,
                        replay_guard=ReplayGuard(
                            str(root / f"replay-v3-{index}.sqlite")
                        ),
                        received_vote_store_v3=(
                            receiver_store if index == 3 else None
                        ),
                    )
                    runtimes.append(runtime)
                    addresses.append(await runtime.start())

                target = {
                    "height": 101,
                    "round_number": 0,
                    "phase": "PRECOMMIT",
                    "block_hash": "a" * 64,
                    "parent_hash": "b" * 64,
                }
                acknowledgements = []
                votes = []

                for index in range(3):
                    vote = create_vote_v3(
                        keys[index], public,
                        validator_set_epoch=7,
                        **target,
                    )
                    votes.append(vote)
                    host, port = addresses[3]
                    ack = await send_phase_vote_v3(
                        host, port, vote,
                        signing_key=keys[index],
                        trusted_servers={receiver_id: public[receiver_id]},
                    )
                    acknowledgements.append(ack)

                self.assertEqual(
                    [ack["vote_count"] for ack in acknowledgements],
                    [1, 2, 3],
                )
                self.assertEqual(
                    [ack["quorum_reached"] for ack in acknowledgements],
                    [False, False, True],
                )
                self.assertTrue(
                    all(ack["committed"] is False for ack in acknowledgements)
                )
                self.assertTrue(
                    all(ack["finalized"] is False for ack in acknowledgements)
                )

                # A retransmission must not increase the distinct vote count.
                duplicate = await send_phase_vote_v3(
                    addresses[3][0], addresses[3][1], votes[0],
                    signing_key=keys[0],
                    trusted_servers={receiver_id: public[receiver_id]},
                )
                self.assertTrue(duplicate["duplicate"])
                self.assertEqual(duplicate["vote_count"], 3)

                persisted = receiver_store.get_votes(
                    height=target["height"],
                    round_number=target["round_number"],
                    phase=target["phase"],
                    block_hash=target["block_hash"],
                    parent_hash=target["parent_hash"],
                )
                self.assertEqual(len(persisted), 3)

                certificate = verify_v3_precommit_certificate(
                    persisted, public,
                    expected_validator_set_epoch=7,
                    height=target["height"],
                    round_number=target["round_number"],
                    block_hash=target["block_hash"],
                    parent_hash=target["parent_hash"],
                )
                self.assertTrue(certificate["valid"])
                self.assertEqual(certificate["valid_votes"], 3)
                self.assertEqual(
                    certificate["status"],
                    "VERIFIED_V3_CERTIFICATE_EVIDENCE_ONLY",
                )
                self.assertFalse(certificate["unlock_authorized"])
                self.assertFalse(certificate["committed"])
                self.assertFalse(certificate["finalized"])
                self.assertFalse(certificate["canonical_chain_changed"])
            finally:
                for runtime in reversed(runtimes):
                    await runtime.close()


if __name__ == "__main__":
    unittest.main()
