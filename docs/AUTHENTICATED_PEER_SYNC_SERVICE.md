# Authenticated Peer Synchronization Service

`mg_chain_sync_service.py` joins the existing authenticated peer transport
with the local bounded block-batch validator.

## Flow

1. Connect to a configured peer using the existing signed challenge/response
   handshake and trusted public-key allowlist.
2. Request a bounded batch (1–32 entries).
3. Treat every received entry as untrusted, regardless of successful peer
   authentication.
4. Validate sequential heights and parent links, block envelopes, validator
   signatures/quorum, and deterministic state execution against the caller's
   trusted parent state and parent hash.
5. Return verified staged candidates to the caller.

## Important boundaries

- Peer authentication identifies the remote key; it does not make peer data
  trustworthy.
- The local validator configuration and parent state/hash must come from a
  trusted source.
- The service does not persist candidates, update a canonical tip, choose a
  fork, commit blocks, or establish finality.
- The existing peer runtime remains loopback-only and does not encrypt traffic.
- A valid signature quorum in this experimental pipeline is not proof of
  independently operated validators or a complete production BFT protocol.

The next safe engineering gate is a reviewed, crash-safe commit authorization
state machine that binds PRECOMMIT, lock and round-change evidence to one exact
block and validator-set version. Do not enable public listeners or describe
this service as a live public network.
