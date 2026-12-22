/**
 * client/crypto/primitives.js
 *
 * Clean, well-documented wrappers around the browser/Node built-in
 * Web Crypto API (globalThis.crypto.subtle) for all primitives required
 * by docs/contract.md:
 *   - Base64 & UTF-8 encoding helpers
 *   - Canonical length-prefixed field encoding (encodeFields)
 *   - SHA-256 & Fingerprint formatting
 *   - Ed25519 (identity signing & verification)
 *   - X25519  (ECDH key agreement & DH ratchet)
 *   - HKDF-SHA256 (key derivation)
 *   - HMAC-SHA256 (symmetric chain KDF & key confirmation)
 *   - AES-256-GCM (authenticated encryption with associated data)
 */

const subtle = globalThis.crypto.subtle;
const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

/**
 * Create a standard Error with a machine-readable `err.code` property
 * (matching the ERR_* codes in docs/contract.md §6).
 */
export function cryptoError(code, message) {
  const err = new Error(message);
  err.code = code;
  return err;
}

/* ============================================================================
 * 1. Byte, UTF-8, Base64, and Canonical Encoding Helpers
 * ========================================================================== */

/** Convert a JS string to UTF-8 bytes (Uint8Array). */
export function utf8ToBytes(str) {
  return textEncoder.encode(str);
}

/** Convert UTF-8 bytes (Uint8Array) back to a JS string. */
export function bytesToUtf8(bytes) {
  return textDecoder.decode(bytes);
}

/** Generate `length` cryptographically secure random bytes. */
export function randomBytes(length) {
  const out = new Uint8Array(length);
  globalThis.crypto.getRandomValues(out);
  return out;
}

/** Convert a 32-bit unsigned integer to 4 big-endian bytes. */
export function uint32BE(value) {
  if (!Number.isInteger(value) || value < 0 || value > 0xffffffff) {
    throw new RangeError(`uint32BE expects an integer in [0, 2^32 - 1], got ${value}`);
  }
  const buf = new Uint8Array(4);
  const view = new DataView(buf.buffer);
  view.setUint32(0, value, false); // false = big-endian
  return buf;
}

/** Concatenate an array of Uint8Arrays into one Uint8Array. */
export function concatBytes(arrays) {
  let totalLen = 0;
  for (const arr of arrays) {
    totalLen += arr.length;
  }
  const result = new Uint8Array(totalLen);
  let offset = 0;
  for (const arr of arrays) {
    result.set(arr, offset);
    offset += arr.length;
  }
  return result;
}

/**
 * Canonical length-prefixed encoding (docs/contract.md §2.1):
 * Each field is encoded as: uint32_big_endian(field.length) || field_bytes.
 * This guarantees unambiguous field boundaries for transcripts and AD.
 */
export function encodeFields(fields) {
  const parts = [];
  for (const field of fields) {
    const bytes = typeof field === "string" ? utf8ToBytes(field) : field;
    if (!(bytes instanceof Uint8Array)) {
      throw new TypeError("encodeFields expects strings or Uint8Array instances");
    }
    parts.push(uint32BE(bytes.length));
    parts.push(bytes);
  }
  return concatBytes(parts);
}

/** Encode Uint8Array -> standard Base64 string (works in both Browser & Node). */
export function toBase64(bytes) {
  if (typeof Buffer !== "undefined") {
    return Buffer.from(bytes).toString("base64");
  }
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

/** Decode standard Base64 string -> Uint8Array (works in both Browser & Node). */
export function fromBase64(b64) {
  if (typeof b64 !== "string") {
    throw new TypeError("fromBase64 expects a string");
  }
  if (typeof Buffer !== "undefined") {
    return new Uint8Array(Buffer.from(b64, "base64"));
  }
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

/** Constant-time byte array equality check (prevents timing leaks). */
export function constantTimeEqual(a, b) {
  if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array)) return false;
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

/** Overwrite a sensitive Uint8Array in place with zeros. */
export function zeroize(bytes) {
  if (bytes instanceof Uint8Array) {
    bytes.fill(0);
  }
}

/* ============================================================================
 * 2. SHA-256 & Public Key Fingerprint
 * ========================================================================== */

/** Compute SHA-256 digest of `bytes` -> 32-byte Uint8Array. */
export async function sha256(bytes) {
  const digest = await subtle.digest("SHA-256", bytes);
  return new Uint8Array(digest);
}

/**
 * Compute human-readable SHA-256 fingerprint of a raw 32-byte Ed25519 public key:
 * uppercase hex grouped in 4-char blocks (e.g., "A1B2 C3D4 ...").
 */
export async function formatFingerprint(pubKeyBytes) {
  if (!(pubKeyBytes instanceof Uint8Array) || pubKeyBytes.length !== 32) {
    throw cryptoError("ERR_INVALID_HANDSHAKE", "Ed25519 public key must be 32 bytes");
  }
  const hash = await sha256(pubKeyBytes);
  const hex = Array.from(hash, (b) => b.toString(16).padStart(2, "0").toUpperCase()).join("");
  return hex.match(/.{1,4}/g).join(" ");
}

/* ============================================================================
 * 3. Ed25519 (Identity Signing & Verification)
 * ========================================================================== */

/** Generate a fresh Ed25519 key pair. Returns { publicKey, privateKey, publicKeyBytes }. */
export async function generateEd25519KeyPair() {
  const keyPair = await subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const publicKeyBytes = new Uint8Array(await subtle.exportKey("raw", keyPair.publicKey));
  return {
    publicKey: keyPair.publicKey,
    privateKey: keyPair.privateKey,
    publicKeyBytes,
  };
}

/** Sign `data` (Uint8Array) with an Ed25519 CryptoKey -> 64-byte signature. */
export async function ed25519Sign(privateKey, data) {
  const sig = await subtle.sign({ name: "Ed25519" }, privateKey, data);
  return new Uint8Array(sig);
}

/** Verify a 64-byte Ed25519 signature using a raw 32-byte public key. */
export async function ed25519Verify(publicKeyBytes, signatureBytes, data) {
  if (!(publicKeyBytes instanceof Uint8Array) || publicKeyBytes.length !== 32) {
    return false;
  }
  if (!(signatureBytes instanceof Uint8Array) || signatureBytes.length !== 64) {
    return false;
  }
  try {
    const pubKey = await subtle.importKey("raw", publicKeyBytes, { name: "Ed25519" }, false, [
      "verify",
    ]);
    return await subtle.verify({ name: "Ed25519" }, pubKey, signatureBytes, data);
  } catch {
    return false;
  }
}

/* ============================================================================
 * 4. X25519 (Ephemeral Handshake & DH Ratchet)
 * ========================================================================== */

/** Generate a fresh X25519 key pair. Returns { publicKey, privateKey, publicKeyBytes }. */
export async function generateX25519KeyPair() {
  const keyPair = await subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]);
  const publicKeyBytes = new Uint8Array(await subtle.exportKey("raw", keyPair.publicKey));
  return {
    publicKey: keyPair.publicKey,
    privateKey: keyPair.privateKey,
    publicKeyBytes,
  };
}

/** Export an X25519 private CryptoKey as PKCS#8 Base64 (used only for Exp. 8 snapshot). */
export async function exportPrivateKeyBase64(privateKey) {
  const pkcs8 = await subtle.exportKey("pkcs8", privateKey);
  return toBase64(new Uint8Array(pkcs8));
}

/**
 * Perform X25519 ECDH between our `privateKey` (CryptoKey) and `peerPubBytes` (32-byte Uint8Array).
 * Rejects invalid key lengths and all-zero low-order shared secrets.
 */
export async function x25519DH(privateKey, peerPubBytes) {
  if (!(peerPubBytes instanceof Uint8Array) || peerPubBytes.length !== 32) {
    throw cryptoError("ERR_INVALID_HANDSHAKE", "X25519 public key must be 32 bytes");
  }
  let peerPubKey;
  try {
    peerPubKey = await subtle.importKey("raw", peerPubBytes, { name: "X25519" }, false, []);
  } catch {
    throw cryptoError("ERR_INVALID_HANDSHAKE", "Invalid X25519 public key");
  }

  const bits = await subtle.deriveBits({ name: "X25519", public: peerPubKey }, privateKey, 256);
  const shared = new Uint8Array(bits);

  // Reject all-zero shared secret (low-order curve point attack)
  let nonZero = 0;
  for (let i = 0; i < shared.length; i++) {
    nonZero |= shared[i];
  }
  if (nonZero === 0) {
    throw cryptoError("ERR_INVALID_HANDSHAKE", "X25519 shared secret is all zeros");
  }
  return shared;
}

/* ============================================================================
 * 5. HKDF-SHA256 & HMAC-SHA256
 * ========================================================================== */

/**
 * HKDF-SHA256 (RFC 5869).
 * @param {Uint8Array} ikm  Input keying material
 * @param {Uint8Array} salt Salt bytes
 * @param {string|Uint8Array} info Context/domain-separation label
 * @param {number} lengthBytes Desired output length in bytes (e.g., 32 or 64)
 */
export async function hkdfSha256(ikm, salt, info, lengthBytes) {
  const infoBytes = typeof info === "string" ? utf8ToBytes(info) : info;
  const baseKey = await subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
  const derived = await subtle.deriveBits(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt,
      info: infoBytes,
    },
    baseKey,
    lengthBytes * 8
  );
  return new Uint8Array(derived);
}

/**
 * HMAC-SHA256 -> 32-byte Uint8Array.
 * @param {Uint8Array} keyBytes
 * @param {Uint8Array} dataBytes
 */
export async function hmacSha256(keyBytes, dataBytes) {
  const hmacKey = await subtle.importKey(
    "raw",
    keyBytes,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const mac = await subtle.sign("HMAC", hmacKey, dataBytes);
  return new Uint8Array(mac);
}

/* ============================================================================
 * 6. AES-256-GCM (AEAD)
 * ========================================================================== */

/**
 * Encrypt `plaintextBytes` with AES-256-GCM.
 * Returns { nonce (12 bytes), ciphertext (ciphertext || 16-byte GCM tag) }.
 */
export async function aesGcmEncrypt(keyBytes, plaintextBytes, additionalDataBytes) {
  if (keyBytes.length !== 32) {
    throw new Error("AES-256-GCM key must be 32 bytes");
  }
  const nonce = randomBytes(12); // 96-bit unique CSPRNG nonce per single-use message key
  const aesKey = await subtle.importKey("raw", keyBytes, { name: "AES-GCM" }, false, ["encrypt"]);
  const ct = await subtle.encrypt(
    {
      name: "AES-GCM",
      iv: nonce,
      additionalData: additionalDataBytes,
      tagLength: 128,
    },
    aesKey,
    plaintextBytes
  );
  return { nonce, ciphertext: new Uint8Array(ct) };
}

/**
 * Decrypt `ciphertextBytes` with AES-256-GCM.
 * Throws ERR_AUTH_FAILED if the ciphertext, nonce, or associated data was modified.
 */
export async function aesGcmDecrypt(keyBytes, nonceBytes, ciphertextBytes, additionalDataBytes) {
  if (keyBytes.length !== 32 || nonceBytes.length !== 12) {
    throw cryptoError("ERR_AUTH_FAILED", "Invalid AES-256-GCM key or nonce length");
  }
  const aesKey = await subtle.importKey("raw", keyBytes, { name: "AES-GCM" }, false, ["decrypt"]);
  try {
    const pt = await subtle.decrypt(
      {
        name: "AES-GCM",
        iv: nonceBytes,
        additionalData: additionalDataBytes,
        tagLength: 128,
      },
      aesKey,
      ciphertextBytes
    );
    return new Uint8Array(pt);
  } catch {
    throw cryptoError("ERR_AUTH_FAILED", "AEAD authentication failed (tampered packet or AD)");
  }
}
