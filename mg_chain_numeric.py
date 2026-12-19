"""Versioned MG-CHAIN uint256 numeric encoding primitives.

Protocol proposal v2: unsigned integers are represented as canonical decimal
strings at JSON/API boundaries and converted to Python integers internally.
This module is intentionally not wired into the existing v1 block/state hashes;
doing so requires a versioned migration and cross-language test vectors.
"""
import re

UINT256_MAX = (1 << 256) - 1
UINT256_RE = re.compile(r"^(0|[1-9][0-9]*)$")
TOKEN_DECIMALS = 18
TOKEN_AMOUNT_RE = re.compile(r"^(0|[1-9][0-9]*)(?:\.([0-9]{1,18}))?$")


class NumericEncodingError(ValueError):
    """Raised for non-canonical or out-of-range numeric values."""


def parse_uint256(encoded):
    """Parse a canonical unsigned 256-bit base-10 integer string."""
    if not isinstance(encoded, str) or not UINT256_RE.fullmatch(encoded):
        raise NumericEncodingError("Expected canonical unsigned decimal string")
    if len(encoded) > len(str(UINT256_MAX)):
        raise NumericEncodingError("Value exceeds uint256 maximum")
    value = int(encoded, 10)
    if value > UINT256_MAX:
        raise NumericEncodingError("Value exceeds uint256 maximum")
    return value


def encode_uint256(value):
    """Encode a Python integer as its canonical unsigned decimal string."""
    if type(value) is not int or not 0 <= value <= UINT256_MAX:
        raise NumericEncodingError("Value is outside the uint256 range")
    return str(value)


def parse_token_amount(amount):
    """Convert a human MG amount string to integer base units (10^18)."""
    if not isinstance(amount, str):
        raise NumericEncodingError("Token amount must be a decimal string")
    match = TOKEN_AMOUNT_RE.fullmatch(amount)
    if not match:
        raise NumericEncodingError("Token amount is not in canonical decimal form")
    whole, fraction = match.groups()
    max_whole_digits = len(str(UINT256_MAX // (10 ** TOKEN_DECIMALS)))
    if len(whole) > max_whole_digits:
        raise NumericEncodingError("Token amount exceeds uint256 maximum")
    fraction = (fraction or "").ljust(TOKEN_DECIMALS, "0")
    units = int(whole) * (10 ** TOKEN_DECIMALS) + int(fraction or "0")
    if units > UINT256_MAX:
        raise NumericEncodingError("Token amount exceeds uint256 maximum")
    return units


def format_token_amount(base_units):
    """Format integer base units as a canonical human MG amount string."""
    if type(base_units) is not int or not 0 <= base_units <= UINT256_MAX:
        raise NumericEncodingError("Base-unit amount is outside the uint256 range")
    whole, fraction = divmod(base_units, 10 ** TOKEN_DECIMALS)
    if fraction == 0:
        return str(whole)
    return str(whole) + "." + str(fraction).zfill(TOKEN_DECIMALS).rstrip("0")
