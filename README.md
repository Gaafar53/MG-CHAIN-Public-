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

Only components that have been reviewed for secrets, licensing, and safe publication will be added to this public repository. This repository may initially contain documentation before source code is released.

## Known limitations

The current prototype must not be treated as a production blockchain. Important work remains, including:

- A complete consensus protocol with independently verifiable finality and canonical block commits.
- Public peer discovery and authenticated peer-to-peer networking.
- Robust synchronization and fork-choice rules.
- A validator quorum operated independently by multiple parties.
- Rollback-resistant validator state and anti-equivocation protections.
- Security review, operational monitoring, and incident-response procedures.

A local test or certificate-verification result does not establish public-network consensus or finality.


## Project documentation

- [Production readiness checklist](docs/PRODUCTION_READINESS.md)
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
