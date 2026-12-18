# Authenticated peer block-batch transport

The loopback peer runtime supports an optional `sync_provider(from_height,
max_blocks)` callback. After the authenticated peer handshake, a trusted peer
can request `SYNC_REQUEST`; the runtime responds with a bounded `SYNC_BATCH`.

The requester receives entries as **untrusted data**. It must independently call
`validate_block_batch` with its trusted parent state/hash and validator
configuration before treating any entry as a valid staged candidate.

Limits: 1–32 blocks per request, with response constrained by the existing
64 KiB peer frame limit. The provider is application-supplied and must return
only the intended height range. The runtime does not persist, commit, finalize,
select forks, or change canonical state.

This integration remains loopback-only. The peer protocol does not encrypt
transport, provide public peer discovery, or support production network exposure.
