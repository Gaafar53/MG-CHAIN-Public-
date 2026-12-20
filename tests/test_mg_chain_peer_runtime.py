import asyncio
import tempfile
import unittest
from pathlib import Path

from mg_chain_crypto import NIST256p, SigningKey

from mg_chain_peer_protocol import ReplayGuard
from mg_chain_peer_runtime import (
    PeerNodeRuntime, PeerRuntimeError, ping_peer, request_block_batch,
    send_phase_vote,
)


class PeerRuntimeTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.client = SigningKey.generate(curve=NIST256p)
        self.server = SigningKey.generate(curve=NIST256p)
        self.client_id, self.client_der = self._details(self.client)
        self.server_id, self.server_der = self._details(self.server)
        self.trusted = {
            self.client_id: self.client_der,
            self.server_id: self.server_der,
        }
        self.sync_entries = [
            {"block": {"height": 2}, "votes": [], "round": 0},
            {"block": {"height": 3}, "votes": [], "round": 0},
        ]
        import hashlib
        from mg_chain_consensus import ValidatorSet
        from mg_chain_received_votes import ReceivedVoteStore
        validator_keys = [self.client] + [
            SigningKey.generate(curve=NIST256p) for _ in range(3)
        ]
        validator_public = {
            "mgp1-" + hashlib.sha256(key.get_verifying_key().to_der()).hexdigest():
                key.get_verifying_key().to_der()
            for key in validator_keys
        }
        self.validator_set = ValidatorSet(validator_public)
        self.received_vote_store = ReceivedVoteStore(
            str(Path(self.tmp.name) / "received-votes.sqlite"),
            self.validator_set,
        )
        self.runtime = PeerNodeRuntime(
            signing_key=self.server,
            trusted_peers=self.trusted,
            replay_guard=ReplayGuard(str(Path(self.tmp.name) / "replay.sqlite")),
            max_connections=2,
            sync_provider=lambda start, limit: self.sync_entries[
                max(0, start - 2):max(0, start - 2) + limit
            ],
            received_vote_store=self.received_vote_store,
        )
        self.host, self.port = await self.runtime.start()

    async def asyncTearDown(self):
        await self.runtime.close()
        self.tmp.cleanup()

    @staticmethod
    def _details(key):
        import hashlib
        der = key.get_verifying_key().to_der()
        return "mgp1-" + hashlib.sha256(der).hexdigest(), der

    async def test_two_nodes_complete_authenticated_ping(self):
        result = await ping_peer(
            self.host, self.port, signing_key=self.client,
            trusted_servers={self.server_id: self.server_der})
        self.assertTrue(result["authenticated"])
        self.assertEqual(result["server_peer_id"], self.server_id)
        self.assertEqual(result["ping"], "PONG")
        self.assertEqual(result["transport"], "LOOPBACK_ONLY")

    async def test_opt_in_version_negotiation_precedes_application_messages(self):
        from mg_chain_peer_protocol import (
            create_auth, create_challenge, create_hello, read_frame,
            verify_ack, write_frame,
        )
        from mg_chain_protocol_negotiation_v2 import create_version_hello

        runtime = PeerNodeRuntime(
            signing_key=self.server,
            trusted_peers=self.trusted,
            replay_guard=ReplayGuard(str(Path(self.tmp.name) / "version-replay.sqlite")),
            version_negotiation={"active_version": 2, "supported_versions": [1, 2]},
        )
        host, port = await runtime.start()
        try:
            reader, writer = await asyncio.open_connection(host, port)
            hello = create_hello(self.client)
            await write_frame(writer, hello)
            challenge = await read_frame(reader)
            from mg_chain_peer_protocol import verify_challenge
            verify_challenge(hello, challenge, {self.server_id: self.server_der})
            await write_frame(writer, create_auth(self.client, hello, challenge))
            verify_ack(
                hello, challenge, await read_frame(reader),
                {self.server_id: self.server_der},
            )
            await write_frame(writer, create_version_hello(
                active_version=2, supported_versions=[1, 2],
            ))
            version_ack = await read_frame(reader)
            self.assertEqual(version_ack["type"], "VERSION_ACK")
            self.assertEqual(version_ack["protocol_version"], 2)
            await write_frame(writer, {"type": "PING"})
            self.assertEqual((await read_frame(reader))["type"], "PONG")
            writer.close()
            await writer.wait_closed()
        finally:
            await runtime.close()

    async def test_opt_in_version_negotiation_rejects_remote_downgrade(self):
        from mg_chain_peer_protocol import (
            create_auth, create_challenge, create_hello, read_frame,
            PeerProtocolError, verify_challenge, verify_ack, write_frame,
        )
        from mg_chain_protocol_negotiation_v2 import create_version_hello

        runtime = PeerNodeRuntime(
            signing_key=self.server,
            trusted_peers=self.trusted,
            replay_guard=ReplayGuard(str(Path(self.tmp.name) / "downgrade-replay.sqlite")),
            version_negotiation={"active_version": 2, "supported_versions": [1, 2]},
        )
        host, port = await runtime.start()
        try:
            reader, writer = await asyncio.open_connection(host, port)
            hello = create_hello(self.client)
            await write_frame(writer, hello)
            challenge = await read_frame(reader)
            verify_challenge(hello, challenge, {self.server_id: self.server_der})
            await write_frame(writer, create_auth(self.client, hello, challenge))
            verify_ack(hello, challenge, await read_frame(reader), {self.server_id: self.server_der})
            await write_frame(writer, create_version_hello(active_version=1, supported_versions=[1, 2]))
            with self.assertRaises((PeerProtocolError, asyncio.IncompleteReadError, ConnectionError)):
                await asyncio.wait_for(read_frame(reader), timeout=2)
            writer.close()
            await writer.wait_closed()
        finally:
            await runtime.close()

    async def test_client_helper_negotiates_before_ping(self):
        runtime = PeerNodeRuntime(
            signing_key=self.server,
            trusted_peers=self.trusted,
            replay_guard=ReplayGuard(str(Path(self.tmp.name) / "client-version-replay.sqlite")),
            version_negotiation={"active_version": 2, "supported_versions": [1, 2]},
        )
        host, port = await runtime.start()
        try:
            result = await ping_peer(
                host, port, signing_key=self.client,
                trusted_servers={self.server_id: self.server_der},
                version_negotiation={"active_version": 2, "supported_versions": [1, 2]},
            )
            self.assertEqual(result["protocol_version"], 2)
            self.assertEqual(result["ping"], "PONG")
        finally:
            await runtime.close()

    async def test_status_request_returns_only_read_only_metadata(self):
        import asyncio
        from mg_chain_peer_protocol import (
            create_hello, create_auth, verify_challenge, verify_ack,
            write_frame, read_frame,
        )
        reader, writer = await asyncio.open_connection(self.host, self.port)
        try:
            hello = create_hello(self.client)
            await write_frame(writer, hello)
            challenge = await read_frame(reader)
            verify_challenge(hello, challenge, {self.server_id: self.server_der})
            auth = create_auth(self.client, hello, challenge)
            await write_frame(writer, auth)
            ack = await read_frame(reader)
            verify_ack(hello, challenge, ack, {self.server_id: self.server_der})
            await write_frame(writer, {"type": "STATUS"})
            status = await read_frame(reader)
            self.assertEqual(status["runtime"], "LOOPBACK_EXPERIMENTAL")
            self.assertEqual(status["chain_id"], 7737005)
            self.assertEqual(status["authenticated_peer_id"], self.client_id)
        finally:
            writer.close()
            await writer.wait_closed()

    async def test_authenticated_peer_can_relay_signed_phase_vote(self):
        from mg_chain_consensus_votes import PhaseVoteJournal
        journal = PhaseVoteJournal(str(Path(self.tmp.name) / "client-votes.sqlite"))
        vote = journal.sign_once(
            self.client, height=5, round_number=0, phase="PREVOTE",
            block_hash="a" * 64, parent_hash="b" * 64,
        )
        result = await send_phase_vote(
            self.host, self.port, vote, signing_key=self.client,
            trusted_servers={self.server_id: self.server_der},
        )
        self.assertTrue(result["authenticated"])
        self.assertTrue(result["accepted"])
        self.assertEqual(result["phase"], "PREVOTE")
        self.assertEqual(result["vote_count"], 1)
        self.assertEqual(result["quorum_required"], 3)
        self.assertFalse(result["quorum_reached"])
        self.assertFalse(result["finalized"])
        duplicate = await send_phase_vote(
            self.host, self.port, vote, signing_key=self.client,
            trusted_servers={self.server_id: self.server_der},
        )
        self.assertTrue(duplicate["duplicate"])
        self.assertEqual(duplicate["vote_count"], 1)
        stored = self.received_vote_store.get_votes(
            height=5, round_number=0, phase="PREVOTE",
            block_hash="a" * 64, parent_hash="b" * 64,
        )
        self.assertEqual(stored, [vote])

    async def test_peer_vote_relay_rejects_tampered_signature(self):
        from mg_chain_consensus_votes import PhaseVoteJournal
        journal = PhaseVoteJournal(str(Path(self.tmp.name) / "tampered-votes.sqlite"))
        vote = journal.sign_once(
            self.client, height=6, round_number=0, phase="PREVOTE",
            block_hash="c" * 64, parent_hash="d" * 64,
        )
        vote["block_hash"] = "e" * 64
        with self.assertRaisesRegex(PeerRuntimeError, "relay failed"):
            await send_phase_vote(
                self.host, self.port, vote, signing_key=self.client,
                trusted_servers={self.server_id: self.server_der},
            )
        stored = self.received_vote_store.get_votes(
            height=6, round_number=0, phase="PREVOTE",
            block_hash="c" * 64, parent_hash="d" * 64,
        )
        self.assertEqual(stored, [])

    async def test_authenticated_peer_can_request_bounded_block_batch(self):
        result = await request_block_batch(
            self.host, self.port, signing_key=self.client,
            trusted_servers={self.server_id: self.server_der},
            from_height=2, max_blocks=1,
        )
        self.assertTrue(result["authenticated"])
        self.assertFalse(result["validated"])
        self.assertEqual(result["server_peer_id"], self.server_id)
        self.assertEqual(len(result["entries"]), 1)
        self.assertEqual(result["entries"][0]["block"]["height"], 2)

    async def test_sync_request_rejects_invalid_bounds(self):
        with self.assertRaisesRegex(PeerRuntimeError, "max_blocks"):
            await request_block_batch(
                self.host, self.port, signing_key=self.client,
                trusted_servers={self.server_id: self.server_der},
                from_height=2, max_blocks=33,
            )

    async def test_non_loopback_bind_and_connect_are_refused(self):
        with self.assertRaisesRegex(PeerRuntimeError, "loopback"):
            await self.runtime.start(host="0.0.0.0", port=0)
        with self.assertRaisesRegex(PeerRuntimeError, "loopback"):
            await ping_peer(
                "8.8.8.8", 12345, signing_key=self.client,
                trusted_servers={self.server_id: self.server_der})

    async def test_runtime_rejects_invalid_bind_host_types_and_names(self):
        for host in (None, "", "localhost", "example.com", 123):
            with self.subTest(host=host):
                with self.assertRaises(PeerRuntimeError):
                    await self.runtime.start(host=host, port=0)

    async def test_untrusted_peer_is_closed(self):
        stranger = SigningKey.generate(curve=NIST256p)
        stranger_id, stranger_der = self._details(stranger)
        with self.assertRaisesRegex(PeerRuntimeError, "failed"):
            await ping_peer(
                self.host, self.port, signing_key=stranger,
                trusted_servers={self.server_id: self.server_der})
        # The server closes the socket before authentication succeeds.


if __name__ == "__main__":
    unittest.main()
