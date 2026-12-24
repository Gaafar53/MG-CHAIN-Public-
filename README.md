# MG-CHAIN

**MG-CHAIN** is an experimental blockchain development project within the MG ECOSYSTEM initiative. This repository is the public-facing project entry point for architecture review, issue reports, and future contributions.

> **Status: experimental local prototype — not production-ready.**
>
> MG-CHAIN is not currently presented as a live, decentralized public network. Public consensus finality, independent peer discovery, chain synchronization and fork choice, production validator operations, and an independent security audit remain incomplete.

## Project identity

| Property | Current project configuration |
|---|---|
| Network name | MG-CHAIN |
| Chain ID | `7737005` |
| Native asset name | MG Coin |
| Symbol | `MG` |
| Decimals | `18` |
| Development classification | Local prototype |

These values describe the current development configuration. They are not evidence of a deployed mainnet, independently verified supply, market value, or transferable token.

## Current development areas

The private development workspace has included work on:

- Network and native-asset configuration.
- Validator identity and signature/certificate verification prototypes.
- Android-oriented client and local state integration.
- Local validator coordination experiments.

Selected source code is now being published incrementally after a limited file-level review. The published components are a standalone Python peer-identity utility, an experimental vote-certificate signature verifier, a narrow canonical block-envelope validator, a pure in-memory MG Coin transfer state-transition prototype, a staged validation pipeline that combines block checks, configured-validator signatures, and state execution, and a durable SQLite journal for validated candidate records, including revalidation of stored signatures and deterministic state execution after restart; the full private development repository and its Git history have not been published or certified as secret-free.

## Known limitations

The current prototype must not be treated as a production blockchain. Important work remains, including:

- A complete consensus protocol with independently verifiable finality and canonical block commits.
- Public peer discovery and authenticated peer-to-peer networking.
- Robust synchronization and fork-choice rules.
- A validator quorum operated independently by multiple parties.
- Rollback-resistant validator state and anti-equivocation protections.
- Security review, operational monitoring, and incident-response procedures.

A local test or certificate-verification result does not establish public-network consensus or finality. Experimental consensus foundations now include fixed validator-set rules, phase-specific signed votes, a local PREVOTE gate, PRECOMMIT certificate verification, a durable PREVOTE-quorum lock store, signed round-change evidence with durable anti-equivocation, and a durable round counter. An experimental authenticated peer handshake, durable nonce replay guard, and bounded JSON framing utility are also published; they do not provide encrypted transport, peer discovery, a public listener, distributed networking, safe proposal selection across rounds, canonical commit, or finality.


## Published source code

- [Peer identity utility](mg_peer_identity.py)
- [Peer identity tests](tests/test_mg_peer_identity.py)
- [Python dependencies](requirements.txt)
- [Experimental certificate verifier](mg_chain_certificate.py)
- [Certificate verifier tests](tests/test_mg_chain_certificate.py)
- [Certificate verifier design and limitations](docs/CERTIFICATE_VERIFICATION.md)
- [Experimental block envelope validator](mg_chain_block.py)
- [Block envelope tests](tests/test_mg_chain_block.py)
- [Block envelope design and limitations](docs/BLOCK_ENVELOPE_VALIDATION.md)
- [Experimental MG Coin state engine](mg_chain_state.py)
- [Versioned uint256 numeric encoding helpers (v2 candidate)](mg_chain_numeric.py)
- [Numeric encoding tests](tests/test_mg_chain_numeric.py)
- [Numeric encoding proposal and migration warnings](docs/NUMERIC_ENCODING.md)
- [State transition tests](tests/test_mg_chain_state.py)
- [State transition design and limitations](docs/STATE_TRANSITIONS.md)
- [Staged block validation pipeline](mg_chain_pipeline.py)
- [Pipeline tests](tests/test_mg_chain_pipeline.py)
- [Pipeline design and limitations](docs/VALIDATION_PIPELINE.md)
- [Protocol-v2 staged pipeline](mg_chain_pipeline_v2.py)
- [Protocol-v2 pipeline tests](tests/test_mg_chain_pipeline_v2.py)
- [Protocol-v2 pipeline design and limitations](docs/V2_PIPELINE.md)
- [Protocol-v2 phase-certificate verifier](mg_chain_finality_v2.py)
- [Protocol-v2 phase-certificate tests](tests/test_mg_chain_finality_v2.py)
- [Protocol-v2 canonical commit store](mg_chain_commit_store_v2.py)
- [Trusted-input V2 recovery verifier](mg_chain_trusted_recovery_v2.py)
- [Trusted recovery tests](tests/test_mg_chain_trusted_recovery_v2.py)
- [Protocol-v2 commit-store tests](tests/test_mg_chain_commit_store_v2.py)
- [Fail-closed public activation gate](mg_chain_activation.py)
- [Activation gate tests](tests/test_mg_chain_activation.py)
- [Conservative v2 safe-proposal selector](mg_chain_safe_proposal_v2.py)
- [Safe-proposal selector tests](tests/test_mg_chain_safe_proposal_v2.py)
- [Four-validator multi-process smoke harness](mg_chain_multinode_smoke.py)
- [Multi-process smoke test](tests/test_mg_chain_multinode_smoke.py)
- [Signed v2 bootstrap peer records](mg_chain_peer_discovery_v2.py)
- [Bootstrap peer-record tests](tests/test_mg_chain_peer_discovery_v2.py)
- [Operator-controlled v2 peer registry](mg_chain_peer_registry_v2.py)
- [Peer-registry tests](tests/test_mg_chain_peer_registry_v2.py)
- [Per-peer admission limits](mg_chain_peer_limits_v2.py)
- [Admission-limit tests](tests/test_mg_chain_peer_limits_v2.py)
- [Durable candidate journal](mg_chain_store.py)
- [Candidate storage tests](tests/test_mg_chain_store.py)
- [Candidate storage design and limitations](docs/CANDIDATE_STORAGE.md)
- [Recovery verification design](docs/RECOVERY_VERIFICATION.md)
- [Consensus foundations and vote phases](docs/CONSENSUS_SPEC.md)
- [Experimental durable lock state machine](docs/LOCK_STATE_MACHINE.md)
- [Signed round-change evidence](docs/ROUND_CHANGE_EVIDENCE.md)
- [Durable round manager](docs/ROUND_MANAGER.md)
- [Experimental authenticated peer protocol](docs/PEER_PROTOCOL.md)
- [Loopback peer node runtime](docs/PEER_NODE_RUNTIME.md)
- [Experimental sequential block batch verification](mg_chain_sync.py)
- [Block batch verification tests](tests/test_mg_chain_sync.py)
- [Block batch verification design and limitations](docs/BLOCK_SYNC.md)
- [Authenticated peer block-batch transport](docs/PEER_BLOCK_SYNC.md)

The identity utility creates or loads a local P-256 node identity, restricts the private-key file to owner-only permissions, and prints only the public peer ID and public key. The certificate verifier checks signatures and a quorum count for a supplied validator set. The block-envelope validator checks deterministic structure and hash/linkage only. The state engine applies a restricted set of in-memory transfer rules and checks supply conservation, but does not persist balances or commit blocks. The pipeline returns a candidate state only; the SQLite journal can persist that candidate for recovery but does not commit it or advance a canonical chain tip. These components do not create a live validator network, establish consensus finality, or make the network public.

Run locally with Python 3.10+:

```bash
python -m pip install -r requirements.txt
python mg_peer_identity.py
python -m unittest discover -s tests -v
```

Keep the generated `.mg_chain_node_identity.pem` private. It is excluded by `.gitignore`; never upload it or share its contents.


- [Protocol-v3 validator-set transition evidence verifier](mg_chain_validator_transition_v3.py)
- [Protocol-v3 validator-set transition journal](mg_chain_validator_transition_journal_v3.py)
- [Protocol-v3 validator-set transition journal tests](tests/test_mg_chain_validator_transition_journal_v3.py)
- [Protocol-v3 trusted transition recovery projection](mg_chain_validator_transition_recovery_v3.py)
- [Protocol-v3 height-bound certificate verifier](mg_chain_height_bound_certificate_v3.py)
- [Protocol-v3 height-bound certificate tests](tests/test_mg_chain_height_bound_certificate_v3.py)
- [Protocol-v3 height-bound certificate design and limits](docs/V3_HEIGHT_BOUND_CERTIFICATE_VERIFICATION.md)
- [Protocol-v3 transition recovery projection tests](tests/test_mg_chain_validator_transition_recovery_v3.py)
- [Protocol-v3 transition recovery projection design and limits](docs/V3_VALIDATOR_SET_TRANSITION_RECOVERY.md)
- [Protocol-v3 transition journal trust model](docs/V3_VALIDATOR_SET_TRANSITION_JOURNAL.md)
- [Protocol-v3 validator-set transition tests](tests/test_mg_chain_validator_transition_v3.py)
- [Protocol-v3 validator-set epoch transition boundaries](docs/V3_VALIDATOR_SET_EPOCH_TRANSITIONS.md)

## Project documentation

- [Android Termux setup and local testing](docs/TERMUX_SETUP.md)

- [Public testnet roadmap and launch gates](docs/PUBLIC_TESTNET_ROADMAP.md)
- [Canonical commit and finality gap analysis](docs/COMMIT_FINALITY_GAP_ANALYSIS.md)
- [V2 commit-store recovery trust boundary](docs/V2_COMMIT_STORE_RECOVERY_TRUST_BOUNDARY.md)
- [Round-change lock-proof safety review](docs/ROUND_CHANGE_SAFETY_REVIEW.md)

- [Production readiness checklist](docs/PRODUCTION_READINESS.md)
- [Multi-host network test design](docs/MULTI_HOST_NETWORK_TEST_DESIGN.md)
- [Fail-closed multi-host configuration boundary](mg_chain_multi_host_boundary.py)
- [Validator status and limitations](docs/VALIDATOR_STATUS.md)
- [Contribution guidelines](CONTRIBUTING.md)
- [Security reporting policy](SECURITY.md)

## Contributing and reviewing

Technical feedback is welcome. Useful areas for review include protocol design, threat modeling, cryptographic implementation, state-transition correctness, Android client architecture, testing, and documentation.

Please open a GitHub issue with:

1. A concise description of the concern or proposal.
2. The affected component or document.
3. Reproduction steps or a minimal test case, where applicable.
4. Security impact, if relevant.

Do not post private keys, seed phrases, passwords, access tokens, or personal information in issues or pull requests. Report suspected security vulnerabilities privately to the repository owner rather than publishing exploit details.

## Release policy

- Experimental code will be clearly labeled.
- No mainnet, production-readiness, decentralization, or token-transferability claim will be made without verifiable evidence.
- Source files will be added incrementally after review for embedded credentials, private data, generated artifacts, and licensing.
- This repository is not an offer to sell tokens or an investment solicitation.

## License

No license has been granted yet. Until a license file is added, all rights are reserved and reuse, redistribution, and modification are not automatically permitted.


## Local Android / Termux node

- [Run and check a single-device local node](run_local_node.py)
- [Termux setup and limitations](docs/LOCAL_TERMUX_NODE.md)

- [Protocol-v3 independent journal replay compatibility tests](tests/test_mg_chain_v3_node_compatibility.py)
- [Protocol-v3 independent journal replay compatibility scope and limitations](docs/V3_MULTI_NODE_COMPATIBILITY.md)
