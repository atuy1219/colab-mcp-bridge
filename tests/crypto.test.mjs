import test from "node:test";
import assert from "node:assert/strict";
import {
  computePkceS256,
  deriveHmacSecret,
  sealToken,
  timingSafeEqual,
  unsealToken,
} from "../src/crypto.mjs";

const KEY = "a".repeat(64);

test("sealToken and unsealToken round-trip", async () => {
  const now = Math.floor(Date.now() / 1000);
  const token = await sealToken({ sub: "user-1", exp: now + 60 }, KEY, "access-token");
  const payload = await unsealToken(token, KEY, "access-token", now);
  assert.deepEqual(payload, { sub: "user-1", exp: now + 60 });
});

test("unsealToken rejects wrong purpose, tampered ciphertext, and expired tokens", async () => {
  const now = 1_700_000_000;
  const token = await sealToken({ sub: "user-1", exp: now + 10 }, KEY, "access-token");

  assert.equal(await unsealToken(token, KEY, "refresh-token", now), null);
  assert.equal(await unsealToken(token, KEY, "access-token", now + 10), null);

  const tampered = token.slice(0, -2) + (token.endsWith("AA") ? "BB" : "AA");
  assert.equal(await unsealToken(tampered, KEY, "access-token", now), null);
});

test("computePkceS256 matches RFC 7636 test vector", async () => {
  const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
  const expected = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
  assert.equal(await computePkceS256(verifier), expected);
});

test("deriveHmacSecret is deterministic and timingSafeEqual compares accurately", async () => {
  const s1 = await deriveHmacSecret("client-1", KEY);
  const s2 = await deriveHmacSecret("client-1", KEY);
  const s3 = await deriveHmacSecret("client-2", KEY);
  assert.equal(timingSafeEqual(s1, s2), true);
  assert.equal(timingSafeEqual(s1, s3), false);
});
