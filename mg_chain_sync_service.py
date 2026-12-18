"""Authenticated peer fetch followed by local MG-CHAIN batch verification.

The remote peer is only a transport source. Its blocks remain untrusted until
validated against the caller's trusted parent state and validator configuration.
This module never persists, commits, selects forks, or establishes finality.
"""
from mg_chain_peer_runtime import PeerRuntimeError, request_block_batch
from mg_chain_sync import BlockSyncError, validate_block_batch


class PeerSyncServiceError(ValueError):
    """Authenticated fetch or local synchronization validation failed."""


async def fetch_and_validate_peer_batch(
    host, port, *, signing_key, trusted_servers, validator_public_keys,
    parent_state, start_height, start_parent_hash, max_blocks=32, timeout=5,
):
    """Fetch one bounded batch from an authenticated peer and verify it locally."""
    try:
        received = await request_block_batch(
            host, port, signing_key=signing_key,
            trusted_servers=trusted_servers, from_height=start_height,
            max_blocks=max_blocks, timeout=timeout,
        )
    except PeerRuntimeError as error:
        raise PeerSyncServiceError("Authenticated peer fetch failed") from error

    if received.get("validated") is not False:
        raise PeerSyncServiceError("Peer response trust marker is invalid")
    try:
        verified = validate_block_batch(
            received["entries"], validator_public_keys, parent_state,
            start_height=start_height, start_parent_hash=start_parent_hash,
        )
    except (BlockSyncError, KeyError, TypeError) as error:
        raise PeerSyncServiceError("Peer batch failed local consensus/state validation") from error

    return {
        "authenticated_peer": received["server_peer_id"],
        "transport_authenticated": True,
        "batch_valid": True,
        "blocks_verified": verified["blocks_verified"],
        "start_height": verified["start_height"],
        "end_height": verified["end_height"],
        "last_block_hash": verified["last_block_hash"],
        "candidate_state": verified["candidate_state"],
        "staged_blocks": verified["staged_blocks"],
        "persisted": False,
        "committed": False,
        "finalized": False,
        "canonical_chain_changed": False,
        "fork_choice_performed": False,
    }
