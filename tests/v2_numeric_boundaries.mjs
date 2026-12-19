import assert from "node:assert/strict";

const UINT256_MAX = (1n << 256n) - 1n;
const DECIMALS = 18n;
const SCALE = 10n ** DECIMALS;

function parseUint256(encoded) {
  if (typeof encoded !== "string" || !/^(0|[1-9][0-9]*)$/.test(encoded)) {
    throw new TypeError("Expected canonical unsigned decimal string");
  }
  if (encoded.length > UINT256_MAX.toString().length) {
    throw new RangeError("Value exceeds uint256 maximum");
  }
  const value = BigInt(encoded);
  if (value > UINT256_MAX) throw new RangeError("Value exceeds uint256 maximum");
  return value;
}

function encodeUint256(value) {
  if (typeof value !== "bigint" || value < 0n || value > UINT256_MAX) {
    throw new RangeError("Value is outside the uint256 range");
  }
  return value.toString(10);
}

function parseTokenAmount(amount) {
  if (typeof amount !== "string") throw new TypeError("Token amount must be a decimal string");
  const match = /^(0|[1-9][0-9]*)(?:\.([0-9]{1,18}))?$/.exec(amount);
  if (!match) throw new TypeError("Token amount is not in canonical decimal form");
  const whole = match[1];
  const fraction = (match[2] ?? "").padEnd(18, "0");
  const units = BigInt(whole) * SCALE + BigInt(fraction || "0");
  if (units > UINT256_MAX) throw new RangeError("Token amount exceeds uint256 maximum");
  return units;
}

function formatTokenAmount(baseUnits) {
  if (typeof baseUnits !== "bigint" || baseUnits < 0n || baseUnits > UINT256_MAX) {
    throw new RangeError("Base-unit amount is outside the uint256 range");
  }
  const whole = baseUnits / SCALE;
  const fraction = baseUnits % SCALE;
  if (fraction === 0n) return whole.toString(10);
  return whole.toString(10) + "." +
    fraction.toString(10).padStart(18, "0").replace(/0+$/, "");
}

assert.equal(parseUint256("0"), 0n);
assert.equal(parseUint256("1"), 1n);
assert.equal(parseUint256("1000000000000000000"), SCALE);
assert.equal(parseUint256(UINT256_MAX.toString()), UINT256_MAX);
assert.equal(encodeUint256(UINT256_MAX), UINT256_MAX.toString());

for (const bad of ["", "00", "01", "+1", "-1", " 1", "1 ", "1.0", "1e3", 1, true, null]) {
  assert.throws(() => parseUint256(bad), TypeError, String(bad));
}
assert.throws(() => parseUint256((UINT256_MAX + 1n).toString()), RangeError);
assert.throws(() => parseUint256("9".repeat(5000)), RangeError);
assert.throws(() => encodeUint256(-1n), RangeError);
assert.throws(() => encodeUint256(UINT256_MAX + 1n), RangeError);

assert.equal(parseTokenAmount("1"), SCALE);
assert.equal(parseTokenAmount("0.000000000000000001"), 1n);
assert.equal(formatTokenAmount(SCALE), "1");
assert.equal(formatTokenAmount(1n), "0.000000000000000001");

for (const amount of ["0", "0.000000000000000001", "12.34",
  "999999999999999999.123456789012345678"]) {
  assert.equal(formatTokenAmount(parseTokenAmount(amount)), amount);
}
for (const bad of ["01", "01.2", "+1", "-1", "1e3", " 1", "1.",
  "0.0000000000000000001", 1, true]) {
  assert.throws(() => parseTokenAmount(bad), TypeError, String(bad));
}
const maxTokenAmount = formatTokenAmount(UINT256_MAX);
assert.equal(parseTokenAmount(maxTokenAmount), UINT256_MAX);
assert.throws(
  () => parseTokenAmount(formatTokenAmount(UINT256_MAX) + "1"),
  TypeError,
);
assert.throws(
  () => parseTokenAmount((UINT256_MAX / SCALE + 1n).toString()),
  RangeError,
);

process.stdout.write("MG-CHAIN protocol-v2 numeric boundaries: OK (JavaScript BigInt)\\n");
