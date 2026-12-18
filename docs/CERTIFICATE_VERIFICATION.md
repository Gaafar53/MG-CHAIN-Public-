# Experimental vote-certificate verifier

## Purpose

`mg_chain_certificate.py` is a standalone Python component for checking a set of signed validator votes against a caller-supplied validator public-key set and one proposed block target.

It checks:

- The configured network name and chain ID (`MG-CHAIN`, `7737005`).
- Agreement on height, round, block hash, and parent hash.
- Signatures made with configured P-256 validator keys.
- Unique votes from configured validator IDs.
- A minimum quorum of `floor(2N/3) + 1` for a configured set of N keys.
- Canonical P-256 DER public keys and peer IDs derived from those exact bytes.
- Lowercase 64-character hexadecimal block and parent hashes.
- Bounded validator, vote, public-key, and signature input sizes.

## What a successful result means

A successful result means only that the supplied signatures and quorum count passed these checks for the supplied validator-key set.

It does **not** prove:

- That the listed validators are independent people or independently operated machines.
- That the validator set was authorized through secure governance.
- That votes were received live or that keys have not been compromised.
- That the block is valid under a complete state-transition protocol.
- That the block was committed, finalized, canonical, or propagated to a public network.

The verifier deliberately returns `finalized: false` and `canonical_chain_changed: false`. It does not write to chain state or implement consensus.

## Current limitations

- The caller supplies the validator public-key set; there is no validator discovery or authenticated validator-set update protocol.
- No persistent anti-equivocation / vote-lock storage is implemented here.
- No timeout, round-change, view-change, gossip, block validation, or commit pipeline is implemented.
- Input caps are defensive limits for this component, not a substitute for transport-level rate limiting or a full denial-of-service review.
- No independent cryptographic or protocol security audit has been completed.
- The included tests use generated keys in a temporary test process; they are not a live multi-operator network test.

## Run tests

```bash
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
```

Use test keys only. Never place private keys, wallet files, node databases, or production credentials in this public repository.

## Status

Experimental research component only. Not suitable for handling real funds or operating a public blockchain.
