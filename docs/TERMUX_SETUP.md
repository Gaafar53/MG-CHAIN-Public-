# Termux setup (Android)

This guide documents a **local development/test setup** on Android using Termux.
It does not turn MG-CHAIN into a public network or a production validator.

## Install the Termux-packaged cryptography dependency

On Termux, install the native package:

```sh
pkg update
pkg install python python-cryptography git
```

Check that Python can import it:

```sh
python -c "import cryptography; print(cryptography.__version__)"
```

The Termux package repository may provide a version older than the
`cryptography>=50,<52` range declared in the repository's general
`requirements.txt`. In that case, **do not run**
`python -m pip install -r requirements.txt` after installing the Termux
package: pip will try to build a newer cryptography release from source and
may fail or take a long time on the phone.

The project test suite was observed passing on one Termux environment with
`cryptography 48.0.1` (343 tests). This is a recorded compatibility result,
not a change to the project's declared dependency support range and not a
guarantee for every Termux/Python combination. The minimum dependency version
must only be changed after a deliberate compatibility and security review.

## Clone and test

```sh
git clone https://github.com/Gaafar53/MG-CHAIN-Public-.git
cd MG-CHAIN-Public-
python -m unittest discover -s tests -v
```

A successful test run validates the tested code paths only. Keep the local
node bound to loopback; do not port-forward or expose its experimental
listener to the public internet.

## Run the local loopback node

In one Termux session:

```sh
python run_local_node.py
```

In a second session:

```sh
cd ~/MG-CHAIN-Public-
python run_local_node.py --check
```

The expected check reports `reachable: true`, `authenticated: true`,
`finalized: false`, and `public_network: false`. Those last two values
are intentional: this runtime is a local experimental handshake/status
service, not a public P2P network or a finalizing blockchain.
