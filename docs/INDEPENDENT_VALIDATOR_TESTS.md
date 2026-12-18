# Independent validator process integration test

The test `tests/test_mg_chain_independent_validators.py` launches four
independent operating-system processes using Python's `spawn` start method.
Each process receives one validator private key and maintains its own:

- SQLite phase-vote journal;
- SQLite durable lock store;
- PREVOTE signature;
- PRECOMMIT signature, issued only after receiving and verifying the
  validator-set PREVOTE quorum and persisting its own matching lock.

The test coordinator gathers the four PREVOTEs, distributes the evidence to
each process, gathers the four PRECOMMITs, and verifies the resulting
certificate against the fixed validator set. It also checks that each
process reports its durable lock before returning its PRECOMMIT.

## What this proves

It checks that the current vote-signing and lock APIs can operate with
independent process memory and separate durable databases, and that a
quorum certificate can be assembled from independently produced signatures.

## What this does not prove

This remains a local automated integration test. The coordinator distributes
messages through test pipes; it is not a production peer-to-peer consensus
network. It does not establish Byzantine fault tolerance under adversarial
network conditions, safe round changes, leader replacement, block commit,
canonical fork choice, or consensus finality. The peer runtime remains
loopback-only. Do not describe this test as a public Mainnet or live
decentralized network.
