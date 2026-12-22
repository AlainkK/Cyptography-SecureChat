/**
 * client/crypto/transcript.js
 *
 * Implements the 3-message Authenticated Key Agreement handshake
 * specified in docs/contract.md §4:
 *   - Canonical 11-field length-prefixed handshake transcript
 *   - Role-labeled Ed25519 transcript signatures
 *   - X25519 ECDH + HKDF-SHA256 derivation (bound to transcript hash)
 *   - Role-labeled HMAC-SHA256 key confirmation
 *   - Immediate zeroization of temporary handshake secrets
 */

import {
  constantTimeEqual,
  cryptoError,
  ed25519Sign,
  ed25519Verify,
  encodeFields,
  fromBase64,
  generateX25519KeyPair,
  hkdfSha256,
  hmacSha256,
  randomBytes,
  sha256,
  toBase64,
  utf8ToBytes,
  x25519DH,
  zeroize,
} from "./primitives.js";

export const PROTOCOL_VERSION = "SecureChat-v1";
export const ALGORITHMS = "Ed25519+X25519+HKDF-SHA256+HMAC-SHA256+AES-256-GCM";

const LABEL_SIG_INITIATOR = "SecureChat-v1-Initiator";
const LABEL_SIG_RESPONDER = "SecureChat-v1-Responder";
const LABEL_HKDF_ROOT = "SecureChat-v1-RootKey";
const LABEL_HKDF_KC = "SecureChat-v1-KeyConfirm";
const LABEL_KC_INITIATOR = "SecureChat-v1-KC-Initiator";
const LABEL_KC_RESPONDER = "SecureChat-v1-KC-Responder";

/**
 * Construct the canonical 11-field handshake transcript bytes.
 * Fixed order: Initiator fields always come before Responder fields.
 */
export function buildTranscriptBytes({
  protocolVersion,
  algorithms,
  sessionIdBytes,
  initiatorId,
  responderId,
  initiatorIkPub,
  responderIkPub,
  initiatorEkPub,
  responderEkPub,
  initiatorNonce,
  responderNonce,
}) {
  return encodeFields([
    utf8ToBytes(protocolVersion),
    utf8ToBytes(algorithms),
    sessionIdBytes,
    utf8ToBytes(initiatorId),
    utf8ToBytes(responderId),
    initiatorIkPub,
    responderIkPub,
    initiatorEkPub,
    responderEkPub,
    initiatorNonce,
    responderNonce,
  ]);
}

/** Build the role-labeled input bytes signed by Ed25519. */
function signatureInput(roleLabel, transcriptBytes) {
  return encodeFields([utf8ToBytes(roleLabel), transcriptBytes]);
}

/** Build the role-labeled input bytes for HMAC key confirmation. */
function keyConfirmInput(roleLabel, transcriptHash) {
  return encodeFields([utf8ToBytes(roleLabel), transcriptHash]);
}

/**
 * Derive initial Double Ratchet root key + key-confirmation tags from X25519 shared secret.
 * Zeroizes the raw ECDH shared secret and key-confirmation key before returning.
 */
async function deriveHandshakeKeys(myEkPriv, peerEkPub, transcriptBytes) {
  const transcriptHash = await sha256(transcriptBytes);
  const sharedSecret = await x25519DH(myEkPriv, peerEkPub);

  let kcKey = null;
  try {
    const initialRootKey = await hkdfSha256(sharedSecret, transcriptHash, LABEL_HKDF_ROOT, 32);
    kcKey = await hkdfSha256(sharedSecret, transcriptHash, LABEL_HKDF_KC, 32);

    const kcResponder = await hmacSha256(kcKey, keyConfirmInput(LABEL_KC_RESPONDER, transcriptHash));
    const kcInitiator = await hmacSha256(kcKey, keyConfirmInput(LABEL_KC_INITIATOR, transcriptHash));

    return { initialRootKey, kcResponder, kcInitiator };
  } finally {
    // Delete temporary secrets as soon as derivation completes
    zeroize(sharedSecret);
    if (kcKey) zeroize(kcKey);
  }
}

/* ============================================================================
 * Handshake Step 1 (Initiator -> Responder)
 * ========================================================================== */

/**
 * Initiator starts a fresh handshake attempt.
 * Returns { step: 1, payload, state } where `state` is held only until Step 2 finishes.
 */
export async function initiatorCreateStep1({
  initiatorId,
  responderId,
  initiatorIkPub,
  responderIkPub,
}) {
  const sessionIdBytes = randomBytes(16); // 128-bit random session identifier
  const initiatorNonce = randomBytes(32);
  const initiatorEk = await generateX25519KeyPair();

  const payload = {
    protocol_version: PROTOCOL_VERSION,
    algorithms: ALGORITHMS,
    session_id: toBase64(sessionIdBytes),
    initiator_id: initiatorId,
    responder_id: responderId,
    initiator_ek_pub: toBase64(initiatorEk.publicKeyBytes),
    initiator_nonce: toBase64(initiatorNonce),
  };

  const state = {
    role: "initiator",
    sessionIdBytes,
    sessionIdBase64: payload.session_id,
    initiatorId,
    responderId,
    initiatorIkPub,
    responderIkPub,
    initiatorEk,
    initiatorNonce,
    completed: false,
  };

  return { step: 1, payload, state };
}

/* ============================================================================
 * Handshake Step 2 (Responder receives Step 1 -> sends Step 2)
 * ========================================================================== */

/**
 * Responder validates Step 1, generates ephemeral X25519 key + nonce,
 * computes transcript signature & key confirmation, and returns { step: 2, payload, state }.
 */
export async function responderHandleStep1({
  myUsername,
  expectedPeerUsername,
  myIdentityKeyPair,
  verifiedPeerIkPub,
  payload,
}) {
  if (!payload || typeof payload !== "object") {
    throw cryptoError("ERR_INVALID_HANDSHAKE", "Malformed handshake Step 1 payload");
  }
  if (payload.protocol_version !== PROTOCOL_VERSION) {
    throw cryptoError("ERR_INVALID_HANDSHAKE", "Unsupported protocol version");
  }
  if (payload.algorithms !== ALGORITHMS) {
    throw cryptoError("ERR_INVALID_HANDSHAKE", "Unsupported algorithm suite");
  }
  if (payload.initiator_id !== expectedPeerUsername || payload.responder_id !== myUsername) {
    throw cryptoError("ERR_INVALID_HANDSHAKE", "Unexpected identities in handshake Step 1");
  }

  let sessionIdBytes, initiatorEkPub, initiatorNonce;
  try {
    sessionIdBytes = fromBase64(payload.session_id);
    initiatorEkPub = fromBase64(payload.initiator_ek_pub);
    initiatorNonce = fromBase64(payload.initiator_nonce);
  } catch {
    throw cryptoError("ERR_INVALID_HANDSHAKE", "Invalid Base64 fields in handshake Step 1");
  }

  if (sessionIdBytes.length < 16 || initiatorEkPub.length !== 32 || initiatorNonce.length !== 32) {
    throw cryptoError("ERR_INVALID_HANDSHAKE", "Invalid field lengths in handshake Step 1");
  }

  const responderEk = await generateX25519KeyPair();
  const responderNonce = randomBytes(32);

  const transcriptBytes = buildTranscriptBytes({
    protocolVersion: PROTOCOL_VERSION,
    algorithms: ALGORITHMS,
    sessionIdBytes,
    initiatorId: expectedPeerUsername,
    responderId: myUsername,
    initiatorIkPub: verifiedPeerIkPub,
    responderIkPub: myIdentityKeyPair.publicKeyBytes,
    initiatorEkPub,
    responderEkPub: responderEk.publicKeyBytes,
    initiatorNonce,
    responderNonce,
  });

  const { initialRootKey, kcResponder, kcInitiator } = await deriveHandshakeKeys(
    responderEk.privateKey,
    initiatorEkPub,
    transcriptBytes
  );

  const responderSig = await ed25519Sign(
    myIdentityKeyPair.privateKey,
    signatureInput(LABEL_SIG_RESPONDER, transcriptBytes)
  );

  const step2Payload = {
    session_id: payload.session_id,
    responder_ek_pub: toBase64(responderEk.publicKeyBytes),
    responder_nonce: toBase64(responderNonce),
    responder_sig: toBase64(responderSig),
    responder_kc: toBase64(kcResponder),
  };

  const state = {
    role: "responder",
    sessionIdBytes,
    sessionIdBase64: payload.session_id,
    initiatorId: expectedPeerUsername,
    responderId: myUsername,
    verifiedPeerIkPub,
    responderEk, // Retained as Responder's initial Double Ratchet DH key pair
    transcriptBytes,
    initialRootKey,
    expectedInitiatorKc: kcInitiator,
    completed: false,
  };

  return { step: 2, payload: step2Payload, state };
}

/* ============================================================================
 * Handshake Step 3 (Initiator receives Step 2 -> verifies -> sends Step 3)
 * ========================================================================== */

/**
 * Initiator validates Step 2 (Ed25519 signature + HMAC key confirmation),
 * signs transcript & returns { step: 3, payload, initialRootKey, responderDhPub, sessionIdBytes }.
 */
export async function initiatorHandleStep2({
  handshakeState,
  myIdentityKeyPair,
  payload,
}) {
  if (!handshakeState || handshakeState.role !== "initiator" || handshakeState.completed) {
    throw cryptoError("ERR_INVALID_HANDSHAKE", "No active initiator handshake attempt");
  }
  if (!payload || payload.session_id !== handshakeState.sessionIdBase64) {
    throw cryptoError("ERR_INVALID_HANDSHAKE", "Mismatched session_id in handshake Step 2");
  }

  let responderEkPub, responderNonce, responderSig, responderKc;
  try {
    responderEkPub = fromBase64(payload.responder_ek_pub);
    responderNonce = fromBase64(payload.responder_nonce);
    responderSig = fromBase64(payload.responder_sig);
    responderKc = fromBase64(payload.responder_kc);
  } catch {
    throw cryptoError("ERR_INVALID_HANDSHAKE", "Invalid Base64 fields in handshake Step 2");
  }

  if (
    responderEkPub.length !== 32 ||
    responderNonce.length !== 32 ||
    responderSig.length !== 64 ||
    responderKc.length !== 32
  ) {
    throw cryptoError("ERR_INVALID_HANDSHAKE", "Invalid field lengths in handshake Step 2");
  }

  const transcriptBytes = buildTranscriptBytes({
    protocolVersion: PROTOCOL_VERSION,
    algorithms: ALGORITHMS,
    sessionIdBytes: handshakeState.sessionIdBytes,
    initiatorId: handshakeState.initiatorId,
    responderId: handshakeState.responderId,
    initiatorIkPub: handshakeState.initiatorIkPub,
    responderIkPub: handshakeState.responderIkPub,
    initiatorEkPub: handshakeState.initiatorEk.publicKeyBytes,
    responderEkPub,
    initiatorNonce: handshakeState.initiatorNonce,
    responderNonce,
  });

  // 1. Verify Responder's Ed25519 signature using the previously verified identity key
  const sigValid = await ed25519Verify(
    handshakeState.responderIkPub,
    responderSig,
    signatureInput(LABEL_SIG_RESPONDER, transcriptBytes)
  );
  if (!sigValid) {
    throw cryptoError("ERR_INVALID_SIGNATURE", "Responder handshake signature verification failed");
  }

  // 2. Derive keys and verify Responder's HMAC key confirmation
  const { initialRootKey, kcResponder, kcInitiator } = await deriveHandshakeKeys(
    handshakeState.initiatorEk.privateKey,
    responderEkPub,
    transcriptBytes
  );

  if (!constantTimeEqual(responderKc, kcResponder)) {
    zeroize(initialRootKey);
    throw cryptoError("ERR_KEY_CONFIRMATION_FAILED", "Responder key confirmation HMAC mismatch");
  }

  // 3. Sign transcript as Initiator and build Step 3
  const initiatorSig = await ed25519Sign(
    myIdentityKeyPair.privateKey,
    signatureInput(LABEL_SIG_INITIATOR, transcriptBytes)
  );

  const step3Payload = {
    session_id: handshakeState.sessionIdBase64,
    initiator_sig: toBase64(initiatorSig),
    initiator_kc: toBase64(kcInitiator),
  };

  // Mark handshake complete and drop Initiator's temporary handshake ephemeral key reference
  handshakeState.completed = true;
  handshakeState.initiatorEk = null;
  zeroize(handshakeState.initiatorNonce);

  return {
    step: 3,
    payload: step3Payload,
    initialRootKey,
    responderDhPub: responderEkPub,
    sessionIdBytes: handshakeState.sessionIdBytes,
    sessionIdBase64: handshakeState.sessionIdBase64,
  };
}

/* ============================================================================
 * Handshake Completion (Responder receives Step 3 -> verifies)
 * ========================================================================== */

/**
 * Responder validates Step 3 (Ed25519 signature + HMAC key confirmation).
 * Returns { initialRootKey, responderDhKeyPair, sessionIdBytes, sessionIdBase64 }.
 */
export async function responderHandleStep3({ handshakeState, payload }) {
  if (!handshakeState || handshakeState.role !== "responder" || handshakeState.completed) {
    throw cryptoError("ERR_INVALID_HANDSHAKE", "No active responder handshake attempt");
  }
  if (!payload || payload.session_id !== handshakeState.sessionIdBase64) {
    throw cryptoError("ERR_INVALID_HANDSHAKE", "Mismatched session_id in handshake Step 3");
  }

  let initiatorSig, initiatorKc;
  try {
    initiatorSig = fromBase64(payload.initiator_sig);
    initiatorKc = fromBase64(payload.initiator_kc);
  } catch {
    throw cryptoError("ERR_INVALID_HANDSHAKE", "Invalid Base64 fields in handshake Step 3");
  }

  if (initiatorSig.length !== 64 || initiatorKc.length !== 32) {
    throw cryptoError("ERR_INVALID_HANDSHAKE", "Invalid field lengths in handshake Step 3");
  }

  const sigValid = await ed25519Verify(
    handshakeState.verifiedPeerIkPub,
    initiatorSig,
    signatureInput(LABEL_SIG_INITIATOR, handshakeState.transcriptBytes)
  );
  if (!sigValid) {
    throw cryptoError("ERR_INVALID_SIGNATURE", "Initiator handshake signature verification failed");
  }

  if (!constantTimeEqual(initiatorKc, handshakeState.expectedInitiatorKc)) {
    throw cryptoError("ERR_KEY_CONFIRMATION_FAILED", "Initiator key confirmation HMAC mismatch");
  }

  // Handshake verified! Zeroize temporary verification values and hand off ratchet seed.
  handshakeState.completed = true;
  zeroize(handshakeState.expectedInitiatorKc);

  return {
    initialRootKey: handshakeState.initialRootKey,
    responderDhKeyPair: handshakeState.responderEk,
    sessionIdBytes: handshakeState.sessionIdBytes,
    sessionIdBase64: handshakeState.sessionIdBase64,
  };
}
