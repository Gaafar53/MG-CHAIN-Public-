import assert from "node:assert/strict";
import { createHash } from "node:crypto";

// Independent JavaScript implementation of the published protocol-v2 vectors.
// All fixture strings are ASCII; canonical object keys are sorted recursively.
function canonical(value) {
  if (Array.isArray(value)) {
    return "[" + value.map(canonical).join(",") + "]";
  }
  if (value !== null && typeof value === "object") {
    const keys = Object.keys(value).sort();
    return "{" + keys.map(
      key => JSON.stringify(key) + ":" + canonical(value[key])
    ).join(",") + "}";
  }
  return JSON.stringify(value);
}

function digest(domain, value) {
  return createHash("sha256")
    .update(Buffer.from(domain, "utf8"))
    .update(Buffer.from(canonical(value), "ascii"))
    .digest("hex");
}

const sender = "mg1-alice";
const recipient = "mg1-bob";
const proposer = "mgp1-" + "1".repeat(64);
const parentHash = "a".repeat(64);

const payload = {
  sender,
  recipient,
  amount: "1000000000000000000",
  nonce: "1",
};
const txId = digest("MG-CHAIN-TRANSACTION-v2\0", {
  type: "transfer",
  payload,
});
assert.equal(
  txId,
  "ec3520d286577a9c0249bb46068330c21b0334fc7526b29900f56d38b7f50348",
);

const transaction = { tx_id: txId, type: "transfer", payload };
const block = {
  network: "MG-CHAIN",
  chain_id: 7737005,
  protocol_version: 2,
  height: 1,
  parent_hash: parentHash,
  proposer_id: proposer,
  transactions: [transaction],
};
const blockHash = digest("MG-CHAIN-BLOCK-ENVELOPE-v2\0", block);
assert.equal(
  blockHash,
  "400f04a85e73ffab220d1c0fdc743ba9b1bfe8a1ab89d4e0e05be649b9c0dbf0",
);

const resultingState = {
  protocol_version: 2,
  accounts: {
    [sender]: { balance: "4000000000000000000", nonce: "1" },
    [recipient]: { balance: "1000000000000000000", nonce: "0" },
  },
  total_supply: "5000000000000000000",
};
const stateRoot = digest("MG-CHAIN-STATE-v2\0", resultingState);
assert.equal(
  stateRoot,
  "200da1b9729f2f85cb601dd900ec7dd254c205a06d56acb4dc119fe2946e32ca",
);

process.stdout.write("MG-CHAIN protocol-v2 golden vectors: OK (JavaScript)\n");
