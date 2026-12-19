# V2 Governed Witness-Policy History Acceptance

The governed acceptance wrapper composes two existing verifiers:
1. Signed, contiguous policy-history verification against pinned policy-authority keys and an externally supplied latest-head pin.
2. Threshold governance approval verification for every non-bootstrap policy-history record.

Use `verify_governed_witness_policy_history_v2` when an application needs the combined acceptance rule. The lower-level signed-history verifier remains available for inspection and does not itself require governance approvals.

## Approval mapping

`governance_approvals_by_sequence` is a dictionary keyed by integer policy sequence. For an N-record history, it must contain exactly the keys 1 through N-1. Every successor requires a valid threshold approval set bound to that exact record hash and predecessor hash. Missing, extra, malformed, stale, or insufficient approval bundles fail closed.

Policy sequence zero is a bootstrap trust decision and is intentionally outside the update-approval protocol. It must be established through a separate trusted bootstrap process.

## Trust limits

This wrapper does not authenticate the governance policy or the external policy-head pin, prove that approvers are independent operators, provide key custody, prevent provider rollback, or establish consensus/finality. It does not wire itself into node startup or activate a public network. Results therefore retain `rollback_resistant=false` and `finalized=false`.


## Pre-persistence update gate

Use `validate_governed_witness_policy_update_v2` to validate one candidate successor before a caller persists or activates it. The function first verifies the existing history, its approvals, current policy, and independently supplied previous-head pin. It then requires the candidate to be exactly the next sequence and to extend that exact head. Finally, it verifies the complete appended history and the candidate's threshold approvals against the proposed policy.

A successful result means only that the candidate is authorized for a subsequent persistence operation. The caller must persist the signed envelope, approval bundle, current policy, and new trusted head atomically in a storage design whose trust properties are independently established. This module performs no writes and does not activate the policy. If persistence is interrupted or the trust inputs are not independently protected, no rollback-resistance or finality guarantee follows.
