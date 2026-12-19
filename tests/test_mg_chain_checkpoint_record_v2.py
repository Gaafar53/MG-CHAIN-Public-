import unittest

from mg_chain_checkpoint_record_v2 import (
    V2CheckpointRecordError,
    checkpoint_record_hash_v2,
    parse_checkpoint_record_json_v2,
    validate_checkpoint_record_v2,
    validate_checkpoint_successor_v2,
)


class V2CheckpointRecordTests(unittest.TestCase):
    def setUp(self):
        self.chain_id = 7737005
        self.genesis_hash = "a" * 64
        self.bootstrap = {
            "schema_version": 1,
            "chain_id": self.chain_id,
            "genesis_hash": self.genesis_hash,
            "height": 0,
            "block_hash": None,
            "sequence": 0,
            "previous_record_hash": None,
        }

    def record(self, **changes):
        value = dict(self.bootstrap)
        value.update(changes)
        return value

    def validate(self, record):
        return validate_checkpoint_record_v2(
            record, expected_chain_id=self.chain_id,
            expected_genesis_hash=self.genesis_hash,
        )

    def test_accepts_bootstrap_record_and_stable_hash(self):
        self.assertEqual(self.validate(self.bootstrap), self.bootstrap)
        first = checkpoint_record_hash_v2(
            self.bootstrap, expected_chain_id=self.chain_id,
            expected_genesis_hash=self.genesis_hash,
        )
        second = checkpoint_record_hash_v2(
            dict(reversed(list(self.bootstrap.items()))),
            expected_chain_id=self.chain_id,
            expected_genesis_hash=self.genesis_hash,
        )
        self.assertEqual(first, second)
        self.assertEqual(len(first), 64)

    def test_rejects_missing_and_unknown_fields(self):
        missing = dict(self.bootstrap)
        missing.pop("sequence")
        with self.assertRaises(V2CheckpointRecordError):
            self.validate(missing)
        unknown = dict(self.bootstrap, extra="not-allowed")
        with self.assertRaises(V2CheckpointRecordError):
            self.validate(unknown)

    def test_rejects_boolean_integer_fields(self):
        for field in ("schema_version", "chain_id", "height", "sequence"):
            changed = dict(self.bootstrap)
            changed[field] = True
            with self.subTest(field=field):
                with self.assertRaises(V2CheckpointRecordError):
                    self.validate(changed)

    def test_rejects_wrong_chain_or_genesis(self):
        with self.assertRaisesRegex(V2CheckpointRecordError, "chain ID"):
            validate_checkpoint_record_v2(
                self.bootstrap, expected_chain_id=7737006,
                expected_genesis_hash=self.genesis_hash,
            )
        with self.assertRaisesRegex(V2CheckpointRecordError, "genesis"):
            validate_checkpoint_record_v2(
                self.bootstrap, expected_chain_id=self.chain_id,
                expected_genesis_hash="b" * 64,
            )

    def test_rejects_invalid_height_hash_and_sequence_link(self):
        cases = [
            self.record(height=-1),
            self.record(height=1, block_hash=None),
            self.record(height=0, block_hash="c" * 64),
            self.record(sequence=1, previous_record_hash=None),
            self.record(sequence=0, previous_record_hash="d" * 64),
            self.record(sequence=1, previous_record_hash="D" * 64),
        ]
        for changed in cases:
            with self.subTest(record=changed):
                with self.assertRaises(V2CheckpointRecordError):
                    self.validate(changed)

    def test_parser_rejects_duplicate_keys(self):
        raw = ('{"block_hash":null,"block_hash":null,"chain_id":7737005,'
               '"genesis_hash":"' + self.genesis_hash + '","height":0,'
               '"previous_record_hash":null,"schema_version":1,"sequence":0}')
        with self.assertRaisesRegex(V2CheckpointRecordError, "duplicate key"):
            parse_checkpoint_record_json_v2(
                raw, expected_chain_id=self.chain_id,
                expected_genesis_hash=self.genesis_hash,
            )

    def test_parser_requires_canonical_json_encoding(self):
        import json
        noncanonical = json.dumps(self.bootstrap, indent=2)
        with self.assertRaisesRegex(V2CheckpointRecordError, "not canonical"):
            parse_checkpoint_record_json_v2(
                noncanonical, expected_chain_id=self.chain_id,
                expected_genesis_hash=self.genesis_hash,
            )
        canonical = ('{"block_hash":null,"chain_id":7737005,"genesis_hash":"'
                     + self.genesis_hash + '","height":0,"previous_record_hash":null,'
                     '"schema_version":1,"sequence":0}')
        self.assertEqual(
            parse_checkpoint_record_json_v2(
                canonical, expected_chain_id=self.chain_id,
                expected_genesis_hash=self.genesis_hash,
            ),
            self.bootstrap,
        )

    def test_rejects_non_json_values(self):
        changed = dict(self.bootstrap)
        changed["height"] = float("nan")
        with self.assertRaises(V2CheckpointRecordError):
            self.validate(changed)

    def test_accepts_correctly_linked_successor(self):
        first = self.record(
            height=1, block_hash="b" * 64, sequence=1,
            previous_record_hash=checkpoint_record_hash_v2(
                self.bootstrap, expected_chain_id=self.chain_id,
                expected_genesis_hash=self.genesis_hash,
            ),
        )
        accepted = validate_checkpoint_successor_v2(
            self.bootstrap, first, expected_chain_id=self.chain_id,
            expected_genesis_hash=self.genesis_hash,
        )
        self.assertEqual(accepted, first)

    def test_rejects_sequence_gap_or_wrong_previous_hash(self):
        first = self.record(
            height=1, block_hash="b" * 64, sequence=1,
            previous_record_hash="f" * 64,
        )
        with self.assertRaisesRegex(V2CheckpointRecordError, "does not link"):
            validate_checkpoint_successor_v2(
                self.bootstrap, first, expected_chain_id=self.chain_id,
                expected_genesis_hash=self.genesis_hash,
            )

        valid_previous = self.record(
            height=1, block_hash="b" * 64, sequence=1,
            previous_record_hash=checkpoint_record_hash_v2(
                self.bootstrap, expected_chain_id=self.chain_id,
                expected_genesis_hash=self.genesis_hash,
            ),
        )
        skipped = self.record(
            height=2, block_hash="c" * 64, sequence=3,
            previous_record_hash=checkpoint_record_hash_v2(
                valid_previous, expected_chain_id=self.chain_id,
                expected_genesis_hash=self.genesis_hash,
            ),
        )
        with self.assertRaisesRegex(V2CheckpointRecordError, "sequence"):
            validate_checkpoint_successor_v2(
                valid_previous, skipped, expected_chain_id=self.chain_id,
                expected_genesis_hash=self.genesis_hash,
            )

    def test_rejects_non_advancing_height(self):
        first = self.record(
            height=1, block_hash="b" * 64, sequence=1,
            previous_record_hash=checkpoint_record_hash_v2(
                self.bootstrap, expected_chain_id=self.chain_id,
                expected_genesis_hash=self.genesis_hash,
            ),
        )
        same_height = self.record(
            height=1, block_hash="c" * 64, sequence=2,
            previous_record_hash=checkpoint_record_hash_v2(
                first, expected_chain_id=self.chain_id,
                expected_genesis_hash=self.genesis_hash,
            ),
        )
        with self.assertRaisesRegex(V2CheckpointRecordError, "height"):
            validate_checkpoint_successor_v2(
                first, same_height, expected_chain_id=self.chain_id,
                expected_genesis_hash=self.genesis_hash,
            )


if __name__ == "__main__":
    unittest.main()
