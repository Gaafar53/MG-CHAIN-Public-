# MG-CHAIN Validator Status

**Classification: experimental validator prototype.**

## What the current implementation demonstrates

- Validator identities are represented by public-key-derived peer identifiers.
- Experimental vote signing and signature verification are implemented.
- A bounded peer-message framing utility and signed nonce-based peer handshake are implemented as protocol primitives.
- Peer authentication is checked against an out-of-band pinned public-key allowlist; a durable SQLite guard rejects replayed client nonces.
- Validator public-key sets can be pinned locally by the Android state journal.
- A certificate can be checked against a configured validator set.

## What it does not yet demonstrate

- Public validator discovery or governance; trust still depends on manually provisioned peer public keys.
- Encrypted transport, public listener, peer discovery, connection deadlines, rate limiting, and production connection lifecycle.
- A complete proposal gossip and quorum-collection protocol.
- Timeout, round-change, or view-change behavior.
- A production-safe canonical block commit and finality pipeline.
- Rollback-resistant anti-equivocation storage.
- Independent validator operations across multiple organizations or operators.
- An external security audit.

## Important distinction

A valid signature proves that a particular key signed a message. A verified certificate only proves that the certificate satisfies the implemented verification rules. Neither alone proves that a block has been committed as canonical, that balances have changed, or that a decentralized network has reached production finality.

## Security and operations

Never publish private keys, seed phrases, identity PEM files, vote-journal databases, access tokens, or local runtime data. Public validator configuration should contain only reviewed public information. Do not restore old vote-journal backups into a live validator without a reviewed recovery procedure.

## Feedback wanted

Reviewers are invited to comment on validator membership, quorum assumptions, certificate verification, crash consistency, rollback resistance, and adversarial test coverage. Please report vulnerabilities privately to the repository owner rather than publishing exploit details.
