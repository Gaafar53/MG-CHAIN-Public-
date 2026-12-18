# Local MG-CHAIN Node (Termux)

Status: **single-device loopback runner for development checks**.

This runner uses the repository's authenticated peer handshake and peer runtime.
It binds only to `127.0.0.1`, creates/loads a local node identity, and stores
the replay guard database under `data/local_replay_guard.sqlite3`.

## Android / Termux

From the Termux shell:

```sh
pkg update
pkg install -y python git
cd ~/MG-CHAIN-Public-
git pull --ff-only
python -m pip install -r requirements.txt
python run_local_node.py
```

Keep that Termux session open. In a second Termux session, run:

```sh
cd ~/MG-CHAIN-Public-
python run_local_node.py --check
```

A successful check reports an authenticated loopback connection and
`reachable: true`. Stop the node with Ctrl+C in the first session.

If the repository is not yet cloned on the device:

```sh
cd ~
git clone https://github.com/Gaafar53/MG-CHAIN-Public-.git
cd MG-CHAIN-Public-
python -m pip install -r requirements.txt
python run_local_node.py
```

## Local data and key safety

- The node identity is stored in `.mg_chain_node_identity.pem` with owner-only
  permissions; do not print, copy, upload, or share this file.
- The replay database is stored under `data/`.
- Both are local runtime data and must remain out of Git.
- The default listener is `127.0.0.1:8765`; it is intentionally inaccessible
  to other devices and the public Internet.

## What this proves — and does not prove

A successful check proves only that this process is running and can complete
the experimental authenticated handshake with itself over loopback. It does
not run a validator quorum, commit canonical blocks, establish consensus
finality, expose a public peer, or create a transferable live coin. Multiple
independently operated hosts, reviewed encrypted transport, peer bootstrap,
consensus commit/finality, monitoring, and security review remain necessary.
