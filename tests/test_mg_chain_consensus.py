import unittest

from mg_chain_crypto import NIST256p, SigningKey

from mg_chain_certificate import validator_id
from mg_chain_consensus import ConsensusConfigError, ValidatorSet


class ValidatorSetTests(unittest.TestCase):
    def setUp(self):
        self.keys = [SigningKey.generate(curve=NIST256p) for _ in range(4)]
        self.public_keys = {
            validator_id(key.get_verifying_key().to_der()):
                key.get_verifying_key().to_der()
            for key in self.keys
        }

    def test_four_validators_have_one_fault_tolerance_and_quorum_three(self):
        validators = ValidatorSet(self.public_keys)
        self.assertEqual(validators.validator_count, 4)
        self.assertEqual(validators.fault_tolerance, 1)
        self.assertEqual(validators.quorum, 3)

    def test_seven_validators_support_two_faults_and_quorum_five(self):
        keys = [SigningKey.generate(curve=NIST256p) for _ in range(7)]
        public_keys = {
            validator_id(key.get_verifying_key().to_der()):
                key.get_verifying_key().to_der()
            for key in keys
        }
        validators = ValidatorSet(public_keys)
        self.assertEqual(validators.fault_tolerance, 2)
        self.assertEqual(validators.quorum, 5)

    def test_validator_order_is_canonical_and_input_order_independent(self):
        first = ValidatorSet(self.public_keys)
        reversed_input = dict(reversed(list(self.public_keys.items())))
        second = ValidatorSet(reversed_input)
        self.assertEqual(first.validator_ids, second.validator_ids)

    def test_rejects_non_bft_validator_counts(self):
        for count in (0, 1, 3):
            with self.subTest(count=count):
                subset = dict(list(self.public_keys.items())[:count])
                with self.assertRaises(ConsensusConfigError):
                    ValidatorSet(subset)
        for count in (5, 6):
            with self.subTest(count=count):
                keys = [SigningKey.generate(curve=NIST256p) for _ in range(count)]
                subset = {
                    validator_id(key.get_verifying_key().to_der()):
                        key.get_verifying_key().to_der()
                    for key in keys
                }
                with self.assertRaises(ConsensusConfigError):
                    ValidatorSet(subset)

    def test_rejects_validator_identity_key_mismatch(self):
        entries = list(self.public_keys.items())
        bad = dict(entries)
        bad[entries[0][0]] = entries[1][1]
        with self.assertRaisesRegex(ConsensusConfigError, "mismatch"):
            ValidatorSet(bad)

    def test_round_robin_proposer_is_deterministic(self):
        validators = ValidatorSet(self.public_keys)
        ordered = validators.validator_ids
        self.assertEqual(validators.proposer_for(height=1, round_number=0), ordered[0])
        self.assertEqual(validators.proposer_for(height=1, round_number=1), ordered[1])
        self.assertEqual(validators.proposer_for(height=2, round_number=0), ordered[1])
        self.assertEqual(validators.proposer_for(height=4, round_number=0), ordered[3])
        self.assertEqual(validators.proposer_for(height=5, round_number=0), ordered[0])

    def test_rejects_invalid_height_and_round(self):
        validators = ValidatorSet(self.public_keys)
        for height in (0, -1, True, 1.5):
            with self.subTest(height=height):
                with self.assertRaises(ConsensusConfigError):
                    validators.proposer_for(height=height, round_number=0)
        for round_number in (-1, True, 1.5):
            with self.subTest(round_number=round_number):
                with self.assertRaises(ConsensusConfigError):
                    validators.proposer_for(height=1, round_number=round_number)

    def test_unknown_validator_key_rejected(self):
        validators = ValidatorSet(self.public_keys)
        with self.assertRaisesRegex(ConsensusConfigError, "Unknown"):
            validators.public_key("mgp1-" + "0" * 64)


if __name__ == "__main__":
    unittest.main()
