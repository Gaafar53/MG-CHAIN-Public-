# MG-CHAIN Protocol V2 — PRECOMMIT Safety Review

**Status: blocking design review. Evidence verification only; no commit, finality, unlock, or public-network activation is authorized by this review.**

## Current verified baseline

The repository head reviewed for this document is `78aec1bd640cf73619e6366162ac58ab7491ae08`.

The current v2 PRECOMMIT helper verifies:
- a configured validator map with at least four entries and an `N = 3f + 1` size;
- distinct known validators;
- signatures and exact phase/height/round/block/parent target;
- the signed network, chain ID, and protocol version through `verify_v2_vote`.

It deliberately returns `committed: false`, `finalized: false`, and `canonical_chain_changed: false`. The v2 journal also deliberately rejects PRECOMMIT signing.

## Blocking findings

### F1 — V1/V2 lock-proof format mismatch

`mg_chain_round_change_lock_evidence.py` currently delegates lock proof verification to `mg_chain_lock_proofs.verify_lock_proof`. That verifier uses the legacy `ValidatorSet` and `verify_phase_vote` format, not the v2 vote verifier and v2 validator-key mapping used by `mg_chain_consensus_votes_v2.py`.

Consequently, the existing round-change lock-evidence helper is not a v2 lock-proof bridge. Do not treat its output as proof that v2 PRECOMMIT obeyed v2 lock rules.

**Required work:** define one canonical v2 lock-proof schema, verify every vote with `verify_v2_vote`, bind the exact v2 network/chain/protocol/height/round/block/parent, enforce distinct configured signers and quorum, and add cross-version rejection tests. Keep legacy and v2 evidence types explicitly separated.

### F2 — PRECOMMIT certificate is not linked to safe round-change evidence

`verify_precommit_certificate_v2` checks a same-target PRECOMMIT quorum but does not accept or verify a round-change certificate, highest-lock proof, or safe-value decision. A valid signature quorum alone does not demonstrate that validators selected a safe proposal after a round change.

**Required work:** specify a formal safe-value rule first. Then define a deterministic evidence bundle that binds the round-change quorum, all claimed lock proofs, the selected highest lock, proposal target, and PRECOMMIT certificate. Each validator must independently validate the same bundle before any future commit transition.

### F3 — Validator-set configuration/epoch is not explicitly committed

Votes bind network, chain ID, and protocol version, and the verifier receives a validator-key map. The signed vote schema does not bind a validator-set epoch or canonical validator-set digest. A key-map change across upgrades therefore needs an explicit, reviewed configuration-transition rule.

**Required work:** define canonical validator-set encoding and digest, epoch/activation-height rules, and how old/new sets validate transition-height evidence. Bind the applicable epoch/digest into signed protocol messages and certificates before production use.

### F4 — Evidence verification is not an atomic commit state machine

The v2 pipeline and certificate verifier are evidence-only. They do not provide an atomic, crash-safe transition from validated proposal and lock evidence to a canonical committed block. The PREVOTE journal is not a substitute for a complete consensus state machine.

**Required work:** design a durable state machine with transactional lock/round/commit records, replay protection, idempotent transitions, crash-recovery invariants, and explicit prevention of conflicting commits at one height. Keep evidence validation separate from state mutation.

## Mandatory adversarial test matrix

- Reject v1 lock proofs when a v2 proof is required, and reject v2 votes in legacy-only paths.
- Reject duplicate, unknown, malformed, wrong-network, wrong-chain, wrong-protocol, wrong-epoch, wrong-height, wrong-round, wrong-parent, and wrong-phase evidence.
- Reject missing, extra, stale, and mismatched lock proofs for every non-null round-change lock report.
- Reject conflicting highest-round lock targets; never choose one by input order.
- Verify that lower-round reports cannot override a higher valid lock.
- Exercise nil votes, timeouts, delayed/replayed messages, equivocation, validator-set changes, and process restart.
- Verify that every rejected or ambiguous input leaves durable lock and canonical chain state unchanged.
- Verify atomicity under interruption at each persistence boundary and idempotent recovery after restart.
- Verify that no evidence-only API can accidentally set committed/finalized flags or mutate the canonical tip.

## Release gates

1. Resolve F1 with a separately versioned v2 lock-proof format and tests.
2. Formally specify and independently review the safe-value rule, including nil votes and Byzantine round changes.
3. Resolve F2 and F3 with canonical, signed, epoch-bound evidence.
4. Implement and fault-test a durable atomic consensus state machine for F4.
5. Run the complete CI suite and obtain an independent protocol/security review.
6. Only then consider a controlled test network with independent operators. Public production launch remains a separate release decision.

## Non-goals of this document

This review does not implement unlock, PRECOMMIT signing, block commit, finality, peer networking, public ingress, token listing, or mainnet activation. The current conservative refusal behavior must remain in place until all release gates are satisfied.


## Implementation update — isolated v2 lock-proof verifier

The repository now contains `mg_chain_lock_proofs_v2.py` and
`tests/test_mg_chain_lock_proofs_v2.py`. The new verifier validates the v2
PREVOTE signature schema using `verify_v2_vote`, binds the proof target to
height/round/block/parent, rejects duplicate or unknown signers, and requires
the configured `2f + 1` quorum for an `N = 3f + 1` validator map. It also
rejects legacy-shaped votes and PRECOMMIT messages when a PREVOTE lock proof is
required.

This closes only the isolated proof-format implementation portion of F1. It
does **not** adapt the legacy round-change certificate path, prove durable
local lock persistence, select a safe value, authorize an unlock, or connect
PRECOMMIT to round-change evidence. The new module remains standalone until a
separately reviewed v2 round-change message/certificate format is specified.

The Python workflow for the new test commit was queued at the time of this
update; no passing result is claimed until GitHub Actions completes.
