import unittest

from mg_chain_safe_proposal_v2 import (
    V2ProposalSelectionError, select_locked_proposal_target_v2,
)


class V2SafeProposalTests(unittest.TestCase):
    def evidence(self, **overrides):
        result = {
            "valid": True, "height": 7, "new_round": 2,
            "highest_lock": {
                "round": 1, "block_hash": "b" * 64,
                "parent_hash": "a" * 64,
            },
            "ambiguous": False, "unlocked": False,
        }
        result.update(overrides)
        return result

    def test_matching_highest_lock_is_safe(self):
        result = select_locked_proposal_target_v2(
            self.evidence(), proposed_block_hash="b" * 64,
            parent_hash="a" * 64,
        )
        self.assertTrue(result["safe"])
        self.assertEqual(result["lock_round"], 1)
        self.assertFalse(result["unlocked"])

    def test_conflicting_target_is_rejected(self):
        with self.assertRaisesRegex(V2ProposalSelectionError, "highest verified lock"):
            select_locked_proposal_target_v2(
                self.evidence(), proposed_block_hash="c" * 64,
                parent_hash="a" * 64,
            )

    def test_ambiguous_lock_is_rejected(self):
        with self.assertRaisesRegex(V2ProposalSelectionError, "Conflicting"):
            select_locked_proposal_target_v2(
                self.evidence(ambiguous=True, highest_lock=None),
                proposed_block_hash="b" * 64, parent_hash="a" * 64,
            )

    def test_no_lock_policy_is_conservative(self):
        with self.assertRaisesRegex(V2ProposalSelectionError, "No-lock"):
            select_locked_proposal_target_v2(
                self.evidence(highest_lock=None),
                proposed_block_hash="b" * 64, parent_hash="a" * 64,
            )

    def test_unlock_claim_is_rejected(self):
        with self.assertRaisesRegex(V2ProposalSelectionError, "unlock"):
            select_locked_proposal_target_v2(
                self.evidence(unlocked=True),
                proposed_block_hash="b" * 64, parent_hash="a" * 64,
            )


if __name__ == "__main__":
    unittest.main()
