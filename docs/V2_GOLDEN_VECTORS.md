# MG-CHAIN protocol-v2 golden hash vectors

These vectors pin the candidate v2 canonical encoding and domain-separated
hashes. They are test fixtures, not a frozen production protocol or genesis.

## Fixture

- Network: `MG-CHAIN`
- Chain ID: `7737005`
- Protocol version: `2`
- Height: `1`
- Parent hash: `aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa`
- Proposer: `mgp1-1111111111111111111111111111111111111111111111111111111111111111`
- Sender: `mg1-alice`
- Recipient: `mg1-bob`
- Transfer amount: `1000000000000000000` base units (1 MG)
- Nonce: `1`
- Initial state: Alice has `5000000000000000000`, Bob has `0`, total supply `5000000000000000000`.

## Expected hashes

| Object | Domain prefix | SHA-256 |
|---|---|---|
| Transfer transaction ID | `MG-CHAIN-TRANSACTION-v2\0` | `ec3520d286577a9c0249bb46068330c21b0334fc7526b29900f56d38b7f50348` |
| Block hash | `MG-CHAIN-BLOCK-ENVELOPE-v2\0` | `400f04a85e73ffab220d1c0fdc743ba9b1bfe8a1ab89d4e0e05be649b9c0dbf0` |
| Resulting state root | `MG-CHAIN-STATE-v2\0` | `200da1b9729f2f85cb601dd900ec7dd254c205a06d56acb4dc119fe2946e32ca` |

## Canonicalization

JSON is UTF-8-compatible ASCII for this fixture, with sorted object keys,
no insignificant whitespace, ASCII escaping enabled, and non-finite numbers
forbidden. Numeric balances, supply, amounts, and nonces are JSON strings
containing canonical unsigned decimal uint256 values. Hashes are lowercase
64-character hexadecimal SHA-256 digests.

## Verification status

The Python test suite and an independent JavaScript implementation in
\`tests/v2_golden_vectors.mjs\` both assert all three values. GitHub Actions
runs both implementations as separate jobs; the first combined run passed.
This provides cross-language agreement for this fixture, but does not by
itself freeze the entire protocol or authorize integration into genesis,
consensus votes, peer sync, or a public test network. V1 hashes and state are
not reinterpreted by these vectors.
