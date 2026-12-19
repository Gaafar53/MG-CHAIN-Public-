#!/usr/bin/env python3
"""Run or check one local MG-CHAIN peer node on Android/Termux or desktop.

This is a single-node loopback service, not a public network or a finalizing
validator. It binds only to 127.0.0.1 and never exports the private key.
"""
import argparse
import asyncio
import json
from pathlib import Path

from mg_peer_identity import load_or_create_identity, describe_identity
from mg_chain_peer_protocol import (
    ReplayGuard, create_hello, verify_challenge, create_auth, verify_ack,
    read_frame, write_frame,
)
from mg_chain_peer_runtime import PeerNodeRuntime

ROOT = Path(__file__).resolve().parent
DEFAULT_PORT = 8765
KEY_FILE = ROOT / ".mg_chain_node_identity.pem"
DATA_DIR = ROOT / "data"
REPLAY_DB = DATA_DIR / "local_replay_guard.sqlite3"


async def check_node(port, key_file=KEY_FILE):
    key = load_or_create_identity(key_file)
    identity = describe_identity(key)
    trusted = {identity["peer_id"]: key.get_verifying_key().to_der()}
    reader = writer = None
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection("127.0.0.1", port), timeout=4)
        hello = create_hello(key)
        await asyncio.wait_for(write_frame(writer, hello), timeout=4)
        challenge = await asyncio.wait_for(read_frame(reader), timeout=4)
        verify_challenge(hello, challenge, trusted)
        auth = create_auth(key, hello, challenge)
        await asyncio.wait_for(write_frame(writer, auth), timeout=4)
        ack = await asyncio.wait_for(read_frame(reader), timeout=4)
        verify_ack(hello, challenge, ack, trusted)
        await asyncio.wait_for(write_frame(writer, {"type": "STATUS"}), timeout=4)
        status = await asyncio.wait_for(read_frame(reader), timeout=4)
        if (status.get("type") != "STATUS"
                or status.get("network") != "MG-CHAIN"
                or status.get("chain_id") != 7737005
                or status.get("runtime") != "LOOPBACK_EXPERIMENTAL"):
            raise RuntimeError("Unexpected local node status")
        print(json.dumps({
            "reachable": True,
            "authenticated": True,
            "peer_id": status.get("peer_id"),
            "chain_id": status.get("chain_id"),
            "runtime": status.get("runtime"),
            "finalized": False,
            "public_network": False,
        }, indent=2))
    except (OSError, asyncio.TimeoutError, ValueError) as error:
        raise SystemExit(
            "Local node check failed. Start it first with: "
            "python run_local_node.py\\n" + str(error))
    finally:
        if writer is not None:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass


async def serve(port, key_file=KEY_FILE, replay_db=REPLAY_DB):
    Path(replay_db).parent.mkdir(parents=True, exist_ok=True)
    key = load_or_create_identity(key_file)
    identity = describe_identity(key)
    public_key = key.get_verifying_key().to_der()
    runtime = PeerNodeRuntime(
        signing_key=key,
        trusted_peers={identity["peer_id"]: public_key},
        replay_guard=ReplayGuard(replay_db),
        max_connections=4,
        handshake_timeout=5,
        idle_timeout=30,
    )
    host, actual_port = await runtime.start("127.0.0.1", port)
    print("MG-CHAIN local peer node is running", flush=True)
    print(f"Address: {host}:{actual_port}", flush=True)
    print(f"Peer ID: {identity['peer_id']}", flush=True)
    print("Network scope: this device only (127.0.0.1)", flush=True)
    print("Consensus finality: not enabled", flush=True)
    print("Press Ctrl+C to stop.", flush=True)
    try:
        await asyncio.Event().wait()
    finally:
        await runtime.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--key-file", type=Path, default=KEY_FILE,
                        help="Persistent identity PEM path")
    parser.add_argument("--replay-db", type=Path, default=REPLAY_DB,
                        help="Replay-protection SQLite database path")
    parser.add_argument("--check", action="store_true",
                        help="authenticate to the local node and print status")
    args = parser.parse_args()
    if not 0 <= args.port <= 65535:
        parser.error("--port must be between 0 and 65535")
    if args.check and args.port == 0:
        parser.error("--port must be between 1 and 65535 when using --check")
    if args.check:
        asyncio.run(check_node(args.port, args.key_file))
    else:
        try:
            asyncio.run(serve(args.port, args.key_file, args.replay_db))
        except KeyboardInterrupt:
            print("\\nMG-CHAIN local node stopped.")


if __name__ == "__main__":
    main()
