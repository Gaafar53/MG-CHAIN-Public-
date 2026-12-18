#!/usr/bin/env python3
"""Display a MG-CHAIN node identity for manual trusted-peer exchange.

Only the public Peer ID and public key are printed. The private key stays on disk.
This utility is experimental and does not establish validator status or consensus.
"""
import argparse
import base64
import hashlib
import json
import os
import stat
from pathlib import Path

from ecdsa import NIST256p, SigningKey

DEFAULT_KEY_FILE = Path(__file__).resolve().parent / ".mg_chain_node_identity.pem"


def load_or_create_identity(path):
    path = Path(path).expanduser()
    path.parent.mkdir(parents=True, exist_ok=True)

    if path.is_symlink():
        raise ValueError("Refusing to load a node identity through a symbolic link")

    if path.exists():
        file_stat = path.stat()
        if not stat.S_ISREG(file_stat.st_mode):
            raise ValueError("Node identity path must be a regular file")
        try:
            os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
        except OSError as error:
            raise OSError("Unable to restrict node identity file permissions") from error
        key = SigningKey.from_pem(path.read_bytes())
        if key.curve != NIST256p:
            raise ValueError("Node identity key must use P-256")
        return key

    key = SigningKey.generate(curve=NIST256p)
    fd = os.open(
        str(path),
        os.O_WRONLY | os.O_CREAT | os.O_EXCL,
        stat.S_IRUSR | stat.S_IWUSR,
    )
    try:
        with os.fdopen(fd, "wb") as output:
            output.write(key.to_pem())
    except Exception:
        try:
            path.unlink()
        except OSError:
            pass
        raise
    try:
        os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
    except OSError as error:
        try:
            path.unlink()
        except OSError:
            pass
        raise OSError("Unable to restrict node identity file permissions") from error
    return key


def describe_identity(key):
    public_der = key.get_verifying_key().to_der()
    return {
        "network": "MG-CHAIN",
        "chain_id": 7737005,
        "peer_id": "mgp1-" + hashlib.sha256(public_der).hexdigest(),
        "public_key_der_base64": base64.b64encode(public_der).decode("ascii"),
        "private_key_exported": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--key-file",
        default=str(DEFAULT_KEY_FILE),
        help="Persistent node identity PEM path (default: ignored local file)",
    )
    args = parser.parse_args()
    identity = describe_identity(load_or_create_identity(args.key_file))
    print(json.dumps(identity, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
