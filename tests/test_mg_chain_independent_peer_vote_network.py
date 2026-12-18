"""End-to-end authenticated vote exchange between independent peer runtimes.

All sockets bind to loopback for CI safety. Each validator runs its own
PeerNodeRuntime and signing journal; a receiver persists votes in its own DB.
"""
import asyncio
import hashlib
import tempfile
import unittest
from pathlib import Path

from mg_chain_crypto import NIST256p, SigningKey

from mg_chain_consensus import ValidatorSet
from mg_chain_consensus_votes import PhaseVoteJournal
from mg_chain_peer_protocol import ReplayGuard
from mg_chain_peer_runtime import PeerNodeRuntime, send_phase_vote
from mg_chain_received_votes import ReceivedVoteStore


class IndependentPeerVoteNetworkTests(unittest.IsolatedAsyncioTestCase):
    async def test_three_independent_peers_reach_durable_prevote_quorum(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            keys = [SigningKey.generate(curve=NIST256p) for _ in range(4)]
            public = {}
            identities = []
            for key in keys:
                der = key.get_verifying_key().to_der()
                identity = "mgp1-" + hashlib.sha256(der).hexdigest()
                identities.append(identity)
                public[identity] = der

            validator_set = ValidatorSet(public)
            receiver_store = ReceivedVoteStore(
                str(root / "receiver-votes.sqlite"), validator_set
            )
            runtimes = []
            addresses = []
            try:
                # Each validator is an independent runtime with its own replay DB.
                for index, key in enumerate(keys):
                    runtime = PeerNodeRuntime(
                        signing_key=key,
                        trusted_peers=public,
                        replay_guard=ReplayGuard(
                            str(root / f"replay-{index}.sqlite")
                        ),
                        received_vote_store=(
                            receiver_store if index == 0 else None
                        ),
                    )
                    runtimes.append(runtime)
                    addresses.append(await runtime.start())

                target = {
                    "height": 101,
                    "round_number": 0,
                    "phase": "PREVOTE",
                    "block_hash": "a" * 64,
                    "parent_hash": "b" * 64,
                }
                acknowledgements = []
                # Three distinct validators send signed votes over TCP sockets.
                for index in range(3):
                    journal = PhaseVoteJournal(
                        str(root / f"validator-{index}-votes.sqlite")
                    )
                    vote = journal.sign_once(
                        keys[index],
                        height=target["height"],
                        round_number=target["round_number"],
                        phase=target["phase"],
                        block_hash=target["block_hash"],
                        parent_hash=target["parent_hash"],
                    )
                    host, port = addresses[0]
                    ack = await send_phase_vote(
                        host, port, vote,
                        signing_key=keys[index],
                        trusted_servers=public,
                    )
                    acknowledgements.append(ack)

                self.assertEqual(
                    [ack["vote_count"] for ack in acknowledgements], [1, 2, 3]
                )
                self.assertFalse(acknowledgements[0]["quorum_reached"])
                self.assertFalse(acknowledgements[1]["quorum_reached"])
                self.assertTrue(acknowledgements[2]["quorum_reached"])
                self.assertTrue(all(not ack["finalized"] for ack in acknowledgements))

                persisted = receiver_store.get_votes(
                    height=target["height"],
                    round_number=target["round_number"],
                    phase=target["phase"],
                    block_hash=target["block_hash"],
                    parent_hash=target["parent_hash"],
                )
                self.assertEqual(len(persisted), validator_set.quorum)
                self.assertEqual(
                    {vote["validator_id"] for vote in persisted},
                    set(identities[:3]),
                )
            finally:
                for runtime in reversed(runtimes):
                    await runtime.close()


if __name__ == "__main__":
    unittest.main()
