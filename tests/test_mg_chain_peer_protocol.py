import asyncio
import tempfile
import unittest
from pathlib import Path

from mg_chain_crypto import NIST256p, SigningKey

from mg_chain_peer_protocol import (
    PeerProtocolError, ReplayGuard, create_hello, verify_hello,
    create_challenge, verify_challenge, create_auth, verify_auth,
    create_ack, verify_ack, encode_frame, decode_frame, read_frame,
    write_frame, MAX_FRAME_BYTES,
)


class PeerProtocolTests(unittest.TestCase):
    def setUp(self):
        self.client = SigningKey.generate(curve=NIST256p)
        self.server = SigningKey.generate(curve=NIST256p)
        self.client_id, self.client_der = self._details(self.client)
        self.server_id, self.server_der = self._details(self.server)
        self.clients = {self.client_id: self.client_der}
        self.servers = {self.server_id: self.server_der}
        self.tmp = tempfile.TemporaryDirectory()
        self.guard = ReplayGuard(str(Path(self.tmp.name) / "replay.sqlite"))

    def tearDown(self):
        self.tmp.cleanup()

    @staticmethod
    def _details(key):
        import hashlib
        der = key.get_verifying_key().to_der()
        return "mgp1-" + hashlib.sha256(der).hexdigest(), der

    def handshake(self, nonce="01" * 32):
        hello = create_hello(self.client, client_nonce=nonce)
        self.assertEqual(verify_hello(hello, self.clients), self.client_id)
        challenge = create_challenge(
            hello, self.server, server_nonce="02" * 32)
        verify_challenge(hello, challenge, self.servers)
        auth = create_auth(self.client, hello, challenge)
        result = verify_auth(
            hello, challenge, auth, self.clients, self.guard)
        ack = create_ack(self.server, hello, challenge, auth)
        self.assertTrue(verify_ack(hello, challenge, ack, self.servers))
        return hello, challenge, auth, result

    def test_mutual_handshake_and_ack(self):
        hello, challenge, auth, result = self.handshake()
        self.assertEqual(result["peer_id"], self.client_id)
        self.assertEqual(auth["type"], "AUTH")
        self.assertEqual(challenge["server_peer_id"], self.server_id)
        self.assertEqual(hello["network"], "MG-CHAIN")

    def test_replayed_client_nonce_is_rejected(self):
        hello = create_hello(self.client, client_nonce="03" * 32)
        challenge = create_challenge(
            hello, self.server, server_nonce="04" * 32)
        auth = create_auth(self.client, hello, challenge)
        verify_auth(hello, challenge, auth, self.clients, self.guard)
        with self.assertRaisesRegex(PeerProtocolError, "Replayed"):
            verify_auth(hello, challenge, auth, self.clients, self.guard)

    def test_wrong_chain_or_untrusted_identity_rejected(self):
        hello = create_hello(self.client, client_nonce="05" * 32)
        wrong = dict(hello, chain_id=7777)
        with self.assertRaisesRegex(PeerProtocolError, "mismatch"):
            verify_hello(wrong, self.clients)
        with self.assertRaisesRegex(PeerProtocolError, "trusted"):
            verify_hello(hello, {})

    def test_challenge_is_bound_to_client_nonce(self):
        hello = create_hello(self.client, client_nonce="06" * 32)
        challenge = create_challenge(
            hello, self.server, server_nonce="07" * 32)
        altered = dict(hello, client_nonce="08" * 32)
        with self.assertRaisesRegex(PeerProtocolError, "not bound"):
            verify_challenge(altered, challenge, self.servers)

    def test_invalid_auth_signature_rejected(self):
        hello = create_hello(self.client, client_nonce="09" * 32)
        challenge = create_challenge(
            hello, self.server, server_nonce="0a" * 32)
        auth = create_auth(self.client, hello, challenge)
        bad = dict(auth, signature="AAAA")
        with self.assertRaisesRegex(PeerProtocolError, "Invalid client"):
            verify_auth(hello, challenge, bad, self.clients, self.guard)

    def test_invalid_auth_does_not_consume_client_nonce(self):
        hello = create_hello(self.client, client_nonce="0c" * 32)
        challenge = create_challenge(
            hello, self.server, server_nonce="0d" * 32)
        auth = create_auth(self.client, hello, challenge)
        invalid_auth = dict(auth, signature="AAAA")

        with self.assertRaisesRegex(PeerProtocolError, "Invalid client"):
            verify_auth(
                hello, challenge, invalid_auth, self.clients, self.guard)

        # A failed signature check must not burn the nonce: the valid proof
        # for the same handshake transcript must still be accepted.
        result = verify_auth(
            hello, challenge, auth, self.clients, self.guard)
        self.assertTrue(result["authenticated"])
        self.assertEqual(result["peer_id"], self.client_id)

    def test_frame_round_trip_and_size_limits(self):
        message = {"type": "PING", "height": 12}
        self.assertEqual(decode_frame(encode_frame(message)), message)
        for invalid_message in (None, [], "PING", 42):
            with self.subTest(message=invalid_message):
                with self.assertRaisesRegex(
                    PeerProtocolError, "JSON object"
                ):
                    encode_frame(invalid_message)
        with self.assertRaisesRegex(PeerProtocolError, "length"):
            decode_frame((MAX_FRAME_BYTES + 1).to_bytes(4, "big"))

    def test_frame_accepts_exact_maximum_payload_and_rejects_one_byte_over(self):
        exact_value = "a" * (MAX_FRAME_BYTES - len(b'{"value":""}'))
        exact_message = {"value": exact_value}
        encoded = encode_frame(exact_message)
        self.assertEqual(int.from_bytes(encoded[:4], "big"), MAX_FRAME_BYTES)
        self.assertEqual(len(encoded), MAX_FRAME_BYTES + 4)
        self.assertEqual(decode_frame(encoded), exact_message)

        oversized_message = {"value": exact_value + "a"}
        with self.assertRaisesRegex(PeerProtocolError, "size limit"):
            encode_frame(oversized_message)
        with self.assertRaisesRegex(PeerProtocolError, "mismatch"):
            decode_frame(encoded + b"x")

    def test_frame_rejects_duplicate_json_keys(self):
        payload = b'{"type":"PING","type":"STATUS"}'
        frame = len(payload).to_bytes(4, "big") + payload
        with self.assertRaisesRegex(PeerProtocolError, "JSON"):
            decode_frame(frame)

    def test_frame_rejects_invalid_utf8(self):
        payload = b'{"value":"\xff"}'
        frame = len(payload).to_bytes(4, "big") + payload
        with self.assertRaisesRegex(PeerProtocolError, "JSON"):
            decode_frame(frame)

    def test_encode_frame_rejects_non_finite_numbers(self):
        for value in (float("nan"), float("inf"), float("-inf")):
            with self.subTest(value=value):
                with self.assertRaisesRegex(
                    PeerProtocolError, "canonical JSON data"
                ):
                    encode_frame({"nested": {"value": value}})

    def test_frame_rejects_excessively_nested_json(self):
        nested = b"[" * 5000 + b"0" + b"]" * 5000
        payload = b'{"value":' + nested + b"}"
        frame = len(payload).to_bytes(4, "big") + payload
        with self.assertRaisesRegex(PeerProtocolError, "Invalid peer frame JSON"):
            decode_frame(frame)

    def test_frame_rejects_overflowing_json_exponents(self):
        for number in (b"1e999", b"-1e999"):
            with self.subTest(number=number):
                payload = b'{"value":' + number + b'}'
                frame = len(payload).to_bytes(4, "big") + payload
                with self.assertRaisesRegex(PeerProtocolError, "Non-finite"):
                    decode_frame(frame)

    def test_frame_rejects_non_finite_json_numbers(self):
        payload = b'{"value":NaN}'
        frame = len(payload).to_bytes(4, "big") + payload
        with self.assertRaisesRegex(PeerProtocolError, "JSON"):
            decode_frame(frame)

    def test_replay_guard_survives_reopen(self):
        path = str(Path(self.tmp.name) / "persistent.sqlite")
        first = ReplayGuard(path)
        first.consume(self.client_id, "0b" * 32, now=1000)
        second = ReplayGuard(path)
        with self.assertRaisesRegex(PeerProtocolError, "Replayed"):
            second.consume(self.client_id, "0b" * 32, now=1001)


    def test_replay_guard_expires_nonce_only_after_ttl(self):
        path = str(Path(self.tmp.name) / "ttl.sqlite")
        guard = ReplayGuard(path, ttl_seconds=60)
        nonce = "10" * 32

        self.assertTrue(guard.consume(self.client_id, nonce, now=1000))
        with self.assertRaisesRegex(PeerProtocolError, "Replayed"):
            guard.consume(self.client_id, nonce, now=1060)

        # Expiry is strict: the entry is removed once its age exceeds the TTL.
        self.assertTrue(guard.consume(self.client_id, nonce, now=1061))

    def test_replay_guard_scopes_nonce_to_peer_identity(self):
        nonce = "11" * 32

        self.assertTrue(
            self.guard.consume(self.client_id, nonce, now=2000)
        )
        self.assertTrue(
            self.guard.consume(self.server_id, nonce, now=2000)
        )

    def test_replay_guard_peer_scoping_survives_reopen(self):
        path = str(Path(self.tmp.name) / "peer-scope-persistent.sqlite")
        nonce = "12" * 32
        other_peer_id = "mgp1-" + ("e" * 64)

        first = ReplayGuard(path)
        self.assertTrue(first.consume(self.client_id, nonce, now=3000))
        self.assertTrue(first.consume(self.server_id, nonce, now=3000))

        reopened = ReplayGuard(path)
        with self.assertRaisesRegex(PeerProtocolError, "Replayed"):
            reopened.consume(self.client_id, nonce, now=3001)
        with self.assertRaisesRegex(PeerProtocolError, "Replayed"):
            reopened.consume(self.server_id, nonce, now=3001)

        # Persistence must retain peer scoping: a third identity can still
        # use the same nonce without colliding with either stored identity.
        self.assertTrue(reopened.consume(other_peer_id, nonce, now=3001))


    def test_replay_guard_rejects_non_durable_memory_database(self):
        with self.assertRaisesRegex(
            PeerProtocolError, "durable replay database path"
        ):
            ReplayGuard(":memory:")

    def test_replay_guard_rejects_invalid_ttl_configuration(self):
        invalid_values = (None, "3600", 59, 0, -1, True, 60.0)
        for ttl in invalid_values:
            with self.subTest(ttl=ttl):
                with self.assertRaisesRegex(
                    PeerProtocolError, "integer >= 60"
                ):
                    ReplayGuard(
                        str(Path(self.tmp.name) / "invalid-ttl.sqlite"),
                        ttl_seconds=ttl,
                    )


    def test_replay_guard_rejects_malformed_nonce_and_peer_id(self):
        path = str(Path(self.tmp.name) / "input-validation.sqlite")
        guard = ReplayGuard(path)
        invalid_nonces = ("", "ab" * 31, "AB" * 32, "g0" * 32, None)
        for nonce in invalid_nonces:
            with self.subTest(nonce=nonce):
                with self.assertRaisesRegex(
                    PeerProtocolError, "client_nonce"
                ):
                    guard.consume(self.client_id, nonce, now=4000)

        for malformed_peer_id in (
            None, 123, b"mgp1-" + (b"a" * 64),
            "untrusted-format", "mgp1-short", "mgp1-" + ("A" * 64),
            "mgp1-" + ("g" * 64), "mgp1-" + ("a" * 65),
        ):
            with self.subTest(peer_id=malformed_peer_id):
                with self.assertRaisesRegex(
                    PeerProtocolError, "Invalid peer ID"
                ):
                    guard.consume(malformed_peer_id, "13" * 32, now=4000)

    def test_replay_guard_rejects_invalid_timestamps(self):
        path = str(Path(self.tmp.name) / "timestamp-validation.sqlite")
        guard = ReplayGuard(path)
        invalid_timestamps = (-1, True, 1.5, "4000")
        for timestamp in invalid_timestamps:
            with self.subTest(timestamp=timestamp):
                with self.assertRaisesRegex(
                    PeerProtocolError, "Invalid replay-guard timestamp"
                ):
                    guard.consume(
                        self.client_id, "14" * 32, now=timestamp
                    )


class PeerAsyncFrameTests(unittest.IsolatedAsyncioTestCase):
    async def test_read_frame_accepts_complete_stream_frame(self):
        message = {"type": "PING", "height": 23}
        reader = asyncio.StreamReader()
        reader.feed_data(encode_frame(message))
        reader.feed_eof()

        self.assertEqual(await read_frame(reader), message)

    async def test_read_frame_rejects_truncated_header(self):
        reader = asyncio.StreamReader()
        reader.feed_data(bytes((0, 0)))
        reader.feed_eof()

        with self.assertRaisesRegex(PeerProtocolError, "Truncated"):
            await read_frame(reader)

    async def test_read_frame_rejects_truncated_payload(self):
        encoded = encode_frame({"type": "PING"})
        reader = asyncio.StreamReader()
        reader.feed_data(encoded[:-1])
        reader.feed_eof()

        with self.assertRaisesRegex(PeerProtocolError, "Truncated"):
            await read_frame(reader)

    async def test_read_frame_rejects_oversized_length_before_payload_read(self):
        reader = asyncio.StreamReader()
        reader.feed_data((MAX_FRAME_BYTES + 1).to_bytes(4, "big"))

        with self.assertRaisesRegex(PeerProtocolError, "length"):
            await read_frame(reader)

    async def test_write_frame_emits_one_encoded_frame_and_drains(self):
        message = {"type": "PING", "height": 24}

        class RecordingWriter:
            def __init__(self):
                self.data = []
                self.drained = False

            def write(self, data):
                self.data.append(data)

            async def drain(self):
                self.drained = True

        writer = RecordingWriter()
        await write_frame(writer, message)

        self.assertEqual(writer.data, [encode_frame(message)])
        self.assertTrue(writer.drained)


    async def test_read_frame_accepts_fragmented_header_and_payload(self):
        message = {"type": "STATUS", "height": 25}
        encoded = encode_frame(message)
        reader = asyncio.StreamReader()

        async def feed_fragments():
            for fragment in (
                encoded[:1], encoded[1:3], encoded[3:6], encoded[6:],
            ):
                reader.feed_data(fragment)
                await asyncio.sleep(0)
            reader.feed_eof()

        feeder = asyncio.create_task(feed_fragments())
        self.assertEqual(await read_frame(reader), message)
        await feeder

    async def test_write_frame_propagates_drain_failure(self):
        class FailingWriter:
            def __init__(self):
                self.data = []

            def write(self, data):
                self.data.append(data)

            async def drain(self):
                raise OSError("simulated stream failure")

        writer = FailingWriter()
        with self.assertRaisesRegex(OSError, "simulated stream failure"):
            await write_frame(writer, {"type": "PING"})

        self.assertEqual(len(writer.data), 1)


if __name__ == "__main__":
    unittest.main()
