import assert from "node:assert/strict";
import { createHash } from "node:crypto";

// Independent cross-language vector for the candidate V2 genesis manifest.
// These are public test-fixture keys only; no private key material is present.
function canonical(value) {
  if (Array.isArray(value)) return "[" + value.map(canonical).join(",") + "]";
  if (value !== null && typeof value === "object") {
    const keys = Object.keys(value).sort();
    return "{" + keys.map(
      key => JSON.stringify(key) + ":" + canonical(value[key])
    ).join(",") + "}";
  }
  return JSON.stringify(value);
}

const manifest = {
  network: "MG-CHAIN",
  chain_id: 7737005,
  protocol_version: 2,
  token: { symbol: "MG", decimals: 18 },
  total_supply: "5000000000000000000",
  allocations: {
    "mg1-alice": "3000000000000000000",
    "mg1-bob": "2000000000000000000"
  },
  validators: {
    "mgp1-2b985badf1bac8293f6b92e8c0acc1139bc5a5ecbbf97a6271dcf0d4f6c68af6": "3059301306072a8648ce3d020106082a8648ce3d030107034200045ecbe4d1a6330a44c8f7ef951d4bf165e6c6b721efada985fb41661bc6e7fd6c8734640c4998ff7e374b06ce1a64a2ecd82ab036384fb83d9a79b127a27d5032",
    "mgp1-3eab3fba5026b61d007cbf411b90f3c88ff89cf0a8088cbbfc3eaaca867dd663": "3059301306072a8648ce3d020106082a8648ce3d03010703420004e2534a3532d08fbba02dde659ee62bd0031fe2db785596ef509302446b030852e0f1575a4c633cc719dfee5fda862d764efc96c3f30ee0055c42c23f184ed8c6",
    "mgp1-5cd252fb0ce8932436faf8ccd1040981b89ee4ad6b9fe9e2a2b7e71aacb27cd3": "3059301306072a8648ce3d020106082a8648ce3d030107034200046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5",
    "mgp1-dc0ce633dbcc913dafafa4b89ac44d8ce683fdfc3f60c8bdf21213b9f2b534ba": "3059301306072a8648ce3d020106082a8648ce3d030107034200047cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc4766997807775510db8ed040293d9ac69f7430dbba7dade63ce982299e04b79d227873d1"
  },
  activation_height: 1,
  canonicalization: "json-sort-keys-compact-ascii-v1",
  hash_algorithm: "sha256-domain-separated-v1"
};

const hash = createHash("sha256")
  .update(Buffer.from("MG-CHAIN-GENESIS-MANIFEST-v2\\0", "utf8"))
  .update(Buffer.from(canonical(manifest), "ascii"))
  .digest("hex");

assert.equal(
  hash,
  "5bc1332794746387f6a829d30b1bd47d414b9ab42131f87044ec78a1968a5150"
);
process.stdout.write("MG-CHAIN V2 genesis manifest vector: OK (JavaScript)\\n");
