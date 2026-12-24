import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const here = path.dirname(fileURLToPath(import.meta.url));
const vector = JSON.parse(await readFile(path.join(here, 'v4_genesis_vector.json'), 'utf8'));

function canonical(value) {
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  if (value !== null && typeof value === 'object') {
    return `{${Object.keys(value).sort().map(
      (key) => `${JSON.stringify(key)}:${canonical(value[key])}`,
    ).join(',')}}`;
  }
  return JSON.stringify(value);
}

function hash(domain, value) {
  return createHash('sha256')
    .update(Buffer.concat([Buffer.from(domain, 'ascii'), Buffer.from(canonical(value), 'ascii')]))
    .digest('hex');
}

function deriveAddress(derBase64) {
  const der = Buffer.from(derBase64, 'base64');
  const digest = createHash('sha256')
    .update(Buffer.concat([Buffer.from('MG-CHAIN-ACCOUNT-v4\0', 'ascii'), der]))
    .digest('hex');
  return `mg4-${digest}`;
}

const manifest = vector.manifest;
assert.equal(deriveAddress(vector.public_keys_der_base64.alice),
  'mg4-c088696d11546bcfee079bfa5ee4460426b1e6b8976a48e693e9f9f45a19730d');
assert.equal(deriveAddress(vector.public_keys_der_base64.bob),
  'mg4-36c6232ed072dcdcb81bbc58396f61918d1a29075c7b4bc59929323fed5e012d');

const allocationSum = Object.values(manifest.allocations)
  .reduce((sum, amount) => sum + BigInt(amount), 0n);
assert.equal(allocationSum, BigInt(manifest.total_supply));
const genesisHash = hash('MG-CHAIN-GENESIS-v4\0', manifest);
assert.equal(genesisHash, vector.expected.genesis_hash);

const state = {
  network: manifest.network,
  chain_id: manifest.chain_id,
  protocol_version: manifest.protocol_version,
  total_supply: manifest.total_supply,
  accounts: Object.fromEntries(Object.entries(manifest.allocations).map(
    ([address, balance]) => [address, { balance, nonce: '0' }],
  )),
};
const stateRoot = hash('MG-CHAIN-STATE-v4\0', state);
assert.equal(stateRoot, vector.expected.state_root);
console.log('MG-CHAIN V4 genesis/address/state-root vector: OK (JavaScript)');
