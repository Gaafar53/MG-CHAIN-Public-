import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

const vector = JSON.parse(readFileSync(new URL("./v2_golden_vector.json", import.meta.url)));
const canonical = (value) => {
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  if (value && typeof value === "object") {
    return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonical(value[key])}`).join(",")}}`;
  }
  return JSON.stringify(value);
};
const sha256 = (domain, value) => createHash("sha256").update(Buffer.from(domain)).update(canonical(value)).digest("hex");

const tx = vector.transaction;
assert.equal(sha256("MG-CHAIN-TRANSACTION-v2\0", { type: tx.type, payload: tx.payload }), vector.expected.transaction_id);
const blockFields = { ...vector.block };
delete blockFields.block_hash;
assert.equal(sha256("MG-CHAIN-BLOCK-ENVELOPE-v2\0", blockFields), vector.expected.block_hash);
assert.equal(sha256("MG-CHAIN-STATE-v2\0", vector.state), vector.expected.pre_state_root);
assert.equal(sha256("MG-CHAIN-STATE-v2\0", vector.post_state), vector.expected.post_state_root);
process.stdout.write("MG-CHAIN protocol-v2 golden vector: OK (JavaScript)\n");
