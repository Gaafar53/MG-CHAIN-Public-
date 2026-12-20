import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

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

const manifest = JSON.parse(readFileSync(
  new URL("./v2_genesis_manifest.json", import.meta.url)
));

const hash = createHash("sha256")
  .update(Buffer.from("MG-CHAIN-GENESIS-MANIFEST-v2\0", "utf8"))
  .update(Buffer.from(canonical(manifest), "ascii"))
  .digest("hex");

assert.equal(
  hash,
  "5bc1332794746387f6a829d30b1bd47d414b9ab42131f87044ec78a1968a5150"
);
process.stdout.write("MG-CHAIN V2 genesis manifest vector: OK (JavaScript)\n");
