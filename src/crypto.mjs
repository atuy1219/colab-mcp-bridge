const encoder = new TextEncoder();
const decoder = new TextDecoder();

export function base64UrlEncode(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let binary = "";
  for (let i = 0; i < arr.length; i += 1) {
    binary += String.fromCharCode(arr[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function base64UrlDecode(str) {
  if (typeof str !== "string" || !/^[A-Za-z0-9\-_]+$/.test(str)) {
    throw new Error("Invalid base64url string");
  }
  const padded = str.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (str.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function hexToBytes(hex) {
  if (typeof hex !== "string" || !/^[0-9a-fA-F]{64}$/.test(hex)) {
    throw new Error("TOKEN_ENCRYPTION_KEY must be a 64-character hex string (32 bytes)");
  }
  const bytes = new Uint8Array(32);
  for (let i = 0; i < 32; i += 1) {
    bytes[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

async function importAesKey(secretHex) {
  return crypto.subtle.importKey("raw", hexToBytes(secretHex), { name: "AES-GCM" }, false, [
    "encrypt",
    "decrypt",
  ]);
}

async function importHmacKey(secretHex) {
  return crypto.subtle.importKey(
    "raw",
    hexToBytes(secretHex),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
}

/**
 * Encrypts a JSON-serializable payload with AES-256-GCM and returns a base64url token.
 */
export async function sealToken(payload, secretHex, purpose = "token") {
  const key = await importAesKey(secretHex);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const plaintext = encoder.encode(JSON.stringify(payload));
  const additionalData = encoder.encode(purpose);
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData }, key, plaintext),
  );
  const combined = new Uint8Array(iv.length + ciphertext.length);
  combined.set(iv, 0);
  combined.set(ciphertext, iv.length);
  return base64UrlEncode(combined);
}

/**
 * Decrypts and validates a token created by sealToken.
 * Checks optional `exp` (Unix epoch seconds) against `nowSec`.
 */
export async function unsealToken(token, secretHex, purpose = "token", nowSec = Math.floor(Date.now() / 1000)) {
  if (typeof token !== "string" || token.length < 24) {
    return null;
  }
  try {
    const combined = base64UrlDecode(token);
    if (combined.length <= 28) {
      return null;
    }
    const iv = combined.subarray(0, 12);
    const ciphertext = combined.subarray(12);
    const key = await importAesKey(secretHex);
    const additionalData = encoder.encode(purpose);
    const plaintext = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv, additionalData },
      key,
      ciphertext,
    );
    const data = JSON.parse(decoder.decode(plaintext));
    if (typeof data?.exp === "number" && data.exp <= nowSec) {
      return null;
    }
    return data;
  } catch {
    return null;
  }
}

export async function deriveHmacSecret(input, secretHex) {
  const key = await importHmacKey(secretHex);
  const sig = await crypto.subtle.sign("HMAC", key, encoder.encode(input));
  return base64UrlEncode(new Uint8Array(sig));
}

export async function computePkceS256(codeVerifier) {
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(codeVerifier));
  return base64UrlEncode(new Uint8Array(digest));
}

export function timingSafeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") {
    return false;
  }
  const bytesA = encoder.encode(a);
  const bytesB = encoder.encode(b);
  if (bytesA.length !== bytesB.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < bytesA.length; i += 1) {
    diff |= bytesA[i] ^ bytesB[i];
  }
  return diff === 0;
}

export function randomId(bytes = 16) {
  return base64UrlEncode(crypto.getRandomValues(new Uint8Array(bytes)));
}
