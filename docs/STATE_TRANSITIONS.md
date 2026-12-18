# MG Coin state-transition prototype

## Scope

`mg_chain_state.py` is a pure Python prototype for applying MG Coin transfers to an in-memory state snapshot. It does not connect to a node, write a database, sign transactions, charge fees, mint or burn coins, or commit blocks.

## State format

The state contains:

- `accounts`: mapping of account identifiers to integer `balance` and `nonce`.
- `total_supply`: the sum of all account balances.

Balances and transfer amounts are integer base units. Floating-point token amounts are not accepted. The prototype uses a deliberately simple account identifier format (`mg1-...`) and a safe-integer bound; neither is a finalized wallet-address or numeric protocol specification.

## Transfer rules

A transfer payload has exactly four fields:

- `sender`: an existing account.
- `recipient`: a valid account identifier; a new recipient account is created with zero balance and nonce.
- `amount`: a positive integer base-unit amount.
- `nonce`: exactly the sender's current nonce plus one.

The engine rejects unknown senders, insufficient funds, invalid nonces, malformed payloads, unsupported transaction types, and state snapshots where total supply differs from the sum of balances. There is no mint or burn transaction.

## Block execution

`execute_block` first validates the block envelope, then applies transfer transactions in order to a private copy of the supplied state. If any transaction fails, no partial state is returned and the caller's input state remains unchanged.

The result includes a deterministic state root and explicit flags:

- `supply_conserved: true` when the resulting state has the same configured total supply.
- `persisted: false`
- `committed: false`
- `finalized: false`

The caller is responsible for any future persistence or consensus integration. This module alone does not make a balance a real, transferable, or redeemable asset.

## Tests

```bash
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
```

## Not implemented

No transaction signatures, replay protection across competing forks, fee policy, account creation authorization, wallet derivation, mempool, durable storage, rollback protection, consensus, validator authorization, or public network operation is implemented. Independent protocol and security review is required before production use.
