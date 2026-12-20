import json
import unittest
from pathlib import Path

from mg_chain_numeric import (
    UINT256_MAX, NumericEncodingError, encode_uint256, format_token_amount,
    parse_token_amount, parse_uint256,
)
from mg_chain_state_v2 import (
    build_block_v2, execute_block_v2, state_root_v2, transaction_id_v2,
)


class NumericEncodingTests(unittest.TestCase):
    def test_v2_cross_language_golden_vector(self):
        vector = json.loads(Path(__file__).with_name("v2_golden_vector.json").read_text())
        transaction = vector["transaction"]
        block = vector["block"]
        self.assertEqual(
            transaction_id_v2(transaction["type"], transaction["payload"]),
            vector["expected"]["transaction_id"],
        )
        self.assertEqual(state_root_v2(vector["state"]), vector["expected"]["pre_state_root"])
        rebuilt = build_block_v2(
            height=block["height"], parent_hash=block["parent_hash"],
            proposer_id=block["proposer_id"], transactions=block["transactions"],
        )
        self.assertEqual(rebuilt["block_hash"], vector["expected"]["block_hash"])
        result = execute_block_v2(
            block, vector["state"], expected_height=block["height"],
            expected_parent_hash=block["parent_hash"],
        )
        self.assertEqual(result["state"], vector["post_state"])
        self.assertEqual(result["state_root"], vector["expected"]["post_state_root"])

    def test_uint256_round_trip(self):
        for value in (0, 1, 10**18, UINT256_MAX):
            self.assertEqual(parse_uint256(encode_uint256(value)), value)

    def test_rejects_noncanonical_uint_strings(self):
        for value in ("", "00", "01", "+1", "-1", " 1", "1 ", "1.0", 1, True):
            with self.subTest(value=value):
                with self.assertRaises(NumericEncodingError):
                    parse_uint256(value)

    def test_rejects_uint256_overflow(self):
        with self.assertRaises(NumericEncodingError):
            parse_uint256(str(UINT256_MAX + 1))

    def test_rejects_extremely_long_uint256_input_without_leaking_value_error(self):
        with self.assertRaises(NumericEncodingError):
            parse_uint256("9" * 5000)

    def test_one_whole_mg_is_18_decimal_base_units(self):
        self.assertEqual(parse_token_amount("1"), 10**18)
        self.assertEqual(format_token_amount(10**18), "1")

    def test_fractional_amount_round_trip(self):
        for amount in ("0", "0.000000000000000001", "12.34",
                       "999999999999999999.123456789012345678"):
            self.assertEqual(format_token_amount(parse_token_amount(amount)), amount)

    def test_rejects_more_than_18_decimal_places(self):
        with self.assertRaises(NumericEncodingError):
            parse_token_amount("0.0000000000000000001")

    def test_rejects_exponents_signs_and_leading_zeroes(self):
        for amount in ("01", "01.2", "+1", "-1", "1e3", " 1", "1."):
            with self.subTest(amount=amount):
                with self.assertRaises(NumericEncodingError):
                    parse_token_amount(amount)

    def test_rejects_amount_overflow(self):
        with self.assertRaises(NumericEncodingError):
            parse_token_amount(str(UINT256_MAX // (10**18) + 1))

    def test_rejects_extremely_long_token_amount_without_leaking_value_error(self):
        with self.assertRaises(NumericEncodingError):
            parse_token_amount("9" * 5000)


if __name__ == "__main__":
    unittest.main()
