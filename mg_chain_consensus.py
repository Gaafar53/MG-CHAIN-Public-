"""MG-CHAIN consensus foundations: fixed validator sets and proposer selection.

This module does NOT implement voting phases, locking, networking, commits,
or finality. It only provides deterministic version-one validator-set rules.
"""
from mg_chain_certificate import CertificateError, validator_id

NETWORK = "MG-CHAIN"
CHAIN_ID = 7737005
PROTOCOL_VERSION = 1


class ConsensusConfigError(ValueError):
    """Raised when version-one consensus configuration is invalid."""


def _integer(value, *, minimum):
    return type(value) is int and value >= minimum


class ValidatorSet:
    """Validated, canonically ordered fixed validator set for protocol v1."""

    def __init__(self, public_keys):
        if not isinstance(public_keys, dict):
            raise ConsensusConfigError("Validator public keys must be a mapping")
        count = len(public_keys)
        if count < 4 or (count - 1) % 3 != 0:
            raise ConsensusConfigError(
                "Protocol v1 requires N = 3f + 1 validators, with N >= 4"
            )

        checked = {}
        for identity, public_key_der in public_keys.items():
            try:
                actual_identity = validator_id(public_key_der)
            except (CertificateError, TypeError) as error:
                raise ConsensusConfigError("Invalid validator public key") from error
            if identity != actual_identity:
                raise ConsensusConfigError("Validator ID/public key mismatch")
            checked[identity] = bytes(public_key_der)

        self._public_keys = checked
        self._validator_ids = tuple(sorted(checked))
        self.fault_tolerance = (count - 1) // 3
        self.quorum = 2 * self.fault_tolerance + 1

    @property
    def validator_ids(self):
        """Return the canonical immutable validator ordering."""
        return self._validator_ids

    @property
    def validator_count(self):
        return len(self._validator_ids)

    def public_key(self, identity):
        """Return configured public-key bytes for a known validator."""
        try:
            return self._public_keys[identity]
        except KeyError as error:
            raise ConsensusConfigError("Unknown validator") from error

    def proposer_for(self, *, height, round_number):
        """Select a deterministic round-robin proposer for a height and round.

        This is proposer scheduling only; it does not authorize a proposal or
        prove that any block has received votes or reached finality.
        """
        if not _integer(height, minimum=1):
            raise ConsensusConfigError("Height must be a positive integer")
        if not _integer(round_number, minimum=0):
            raise ConsensusConfigError("Round must be a non-negative integer")
        index = ((height - 1) + round_number) % self.validator_count
        return self._validator_ids[index]
