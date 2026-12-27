/**
 * client/crypto/index.js
 *
 * Public facade (`CryptoClient`) exported to client/ui/app.js and tests/.
 * Strictly implements the interface and error codes defined in docs/contract.md §6.
 */

import {
  constantTimeEqual,
  cryptoError,
  formatFingerprint,
  fromBase64,
  generateEd25519KeyPair,
  toBase64,
} from "./primitives.js";
import {
  initiatorCreateStep1,
  initiatorHandleStep2,
  responderHandleStep1,
  responderHandleStep3,
} from "./transcript.js";
import { DoubleRatchetSession } from "./ratchet.js";

  export class CryptoClient {
  constructor(username) {
    if (!username || typeof username !== "string") {
      throw new Error("CryptoClient requires a non-empty username");
    }
    this.username = username;

    // In-memory Ed25519 identity key pair (never persisted to disk or sent to server)
    this.identityKeyPair = null;
    this.identityPubBase64 = null;
    this.identityFingerprint = null;

    // Peer state keyed by peerUsername:
    // { verified: boolean, identityPubBase64: string, identityPubBytes: Uint8Array, fingerprint: string | null }
    this.peers = new Map();

    // Active handshake attempts keyed by peerUsername
    this.pendingHandshakes = new Map();

    // Completed or seen handshake session IDs (prevents duplicate/stale handshake replays)
    this.seenSessionIds = new Set();

    // Active Double Ratchet sessions keyed by peerUsername
    this.sessions = new Map();
  }

  /* ==========================================================================
   * 1. Identity Keys & Peer Verification
   * ======================================================================== */

  /** Generate a fresh in-memory Ed25519 identity key pair for this client session. */
  async initIdentity() {
    this.identityKeyPair = await generateEd25519KeyPair();
    this.identityPubBase64 = toBase64(this.identityKeyPair.publicKeyBytes);
    this.identityFingerprint = await formatFingerprint(this.identityKeyPair.publicKeyBytes);
    return {
      identityPubBase64: this.identityPubBase64,
      fingerprint: this.identityFingerprint,
    };
  }

  /** Compute the human-readable SHA-256 fingerprint of a Base64-encoded Ed25519 public key. */
  async computeFingerprint(identityPubBase64) {
    const bytes = fromBase64(identityPubBase64);
    return formatFingerprint(bytes);
  }

  /**
   * Record an identity public key returned by the server for `peerUsername`.
   * If `peerUsername` was previously verified with a DIFFERENT key:
   *   - Immediately halt and destroy any active session / pending handshake
   *   - Mark the peer as unverified (requiring explicit re-verification)
   *   - Throw ERR_IDENTITY_KEY_CHANGED so the UI displays a prominent warning
   */
  setObservedPeerKey(peerUsername, identityPubBase64) {
    if (!identityPubBase64) return;
    const newBytes = fromBase64(identityPubBase64);
    if (newBytes.length !== 32) {
      throw cryptoError("ERR_INVALID_HANDSHAKE", "Observed peer identity key must be 32 bytes");
    }

    const existing = this.peers.get(peerUsername);
    if (existing && existing.verified && !constantTimeEqual(existing.identityPubBytes, newBytes)) {
      // Identity key changed mid-conversation! Halt session & require re-verification.
      this._haltPeerSession(peerUsername);
      this.peers.set(peerUsername, {
        verified: false,
        identityPubBase64,
        identityPubBytes: newBytes,
        fingerprint: null,
      });
      throw cryptoError(
        "ERR_IDENTITY_KEY_CHANGED",
        `Identity key changed for ${peerUsername}! Conversation halted; re-verification required.`
      );
    }

    if (!existing) {
      this.peers.set(peerUsername, {
        verified: false,
        identityPubBase64,
        identityPubBytes: newBytes,
        fingerprint: null,
      });
    }
  }

  /** Mark `peerUsername`'s identity public key as independently verified by the user. */
  async verifyPeer(peerUsername, identityPubBase64) {
    const pubBytes = fromBase64(identityPubBase64);
    if (pubBytes.length !== 32) {
      throw cryptoError("ERR_INVALID_HANDSHAKE", "Peer identity key must be 32 bytes");
    }
    const fingerprint = await formatFingerprint(pubBytes);
    this.peers.set(peerUsername, {
      verified: true,
      identityPubBase64,
      identityPubBytes: pubBytes,
      fingerprint,
    });
    return { verified: true, fingerprint };
  }

  /** Return current verification & session status for `peerUsername`. */
  getPeerStatus(peerUsername) {
    const peer = this.peers.get(peerUsername);
    return {
      verified: Boolean(peer && peer.verified),
      identityPubBase64: peer ? peer.identityPubBase64 : null,
      fingerprint: peer ? peer.fingerprint : null,
      sessionEstablished: this.sessions.has(peerUsername),
    };
  }

  /* ==========================================================================
   * 2. 3-Message Authenticated Handshake
   * ======================================================================== */

  /** Initiator (I) creates Handshake Step 1. Peer must be verified first. */
  async startHandshake(conversationId, peerUsername) {
    this._requireIdentity();
    const peer = this._requireVerifiedPeer(peerUsername);

    // Clear any prior session/handshake with this peer before starting a fresh attempt
    this._haltPeerSession(peerUsername);

    const { step, payload, state } = await initiatorCreateStep1({
      initiatorId: this.username,
      responderId: peerUsername,
      initiatorIkPub: this.identityKeyPair.publicKeyBytes,
      responderIkPub: peer.identityPubBytes,
    });

    state.conversationId = conversationId;
    this.seenSessionIds.add(state.sessionIdBase64);
    this.pendingHandshakes.set(peerUsername, state);

    return { step, payload };
  }

  /** Responder (R) handles Handshake Step 1 and returns Step 2. Peer must be verified first. */
  async handleHandshakeStep1(conversationId, peerUsername, payload) {
    this._requireIdentity();
    const peer = this._requireVerifiedPeer(peerUsername);

    if (payload && payload.session_id && this.seenSessionIds.has(payload.session_id)) {
      throw cryptoError("ERR_INVALID_HANDSHAKE", "Duplicate or stale handshake session_id");
    }

    const { step, payload: step2Payload, state } = await responderHandleStep1({
      myUsername: this.username,
      expectedPeerUsername: peerUsername,
      myIdentityKeyPair: this.identityKeyPair,
      verifiedPeerIkPub: peer.identityPubBytes,
      payload,
    });

    // Replace any old session/attempt with this new validated handshake attempt
    this._haltPeerSession(peerUsername);
    state.conversationId = conversationId;
    this.seenSessionIds.add(state.sessionIdBase64);
    this.pendingHandshakes.set(peerUsername, state);

    return { step, payload: step2Payload };
  }

  /**
   * Initiator (I) handles Handshake Step 2, verifies Responder's signature & HMAC,
   * initializes Initiator's Double Ratchet session, and returns Step 3.
   */
  async handleHandshakeStep2(conversationId, peerUsername, payload) {
    this._requireIdentity();
    this._requireVerifiedPeer(peerUsername);

    const hsState = this.pendingHandshakes.get(peerUsername);
    if (!hsState || hsState.conversationId !== conversationId) {
      throw cryptoError("ERR_INVALID_HANDSHAKE", "No matching active handshake for conversation");
    }

    const result = await initiatorHandleStep2({
      handshakeState: hsState,
      myIdentityKeyPair: this.identityKeyPair,
      payload,
    });

    // Initiator considers the session established after verifying Step 2 & producing Step 3
    const session = await DoubleRatchetSession.initAsInitiator({
      conversationId,
      sessionIdBytes: result.sessionIdBytes,
      sessionIdBase64: result.sessionIdBase64,
      myUsername: this.username,
      peerUsername,
      initialRootKey: result.initialRootKey,
      responderDhPub: result.responderDhPub,
    });

    this.pendingHandshakes.delete(peerUsername);
    this.sessions.set(peerUsername, session);

    return { step: result.step, payload: result.payload };
  }

  /**
   * Responder (R) handles Handshake Step 3, verifies Initiator's signature & HMAC,
   * and initializes Responder's Double Ratchet session.
   */
  async handleHandshakeStep3(conversationId, peerUsername, payload) {
    this._requireIdentity();
    this._requireVerifiedPeer(peerUsername);

    const hsState = this.pendingHandshakes.get(peerUsername);
    if (!hsState || hsState.conversationId !== conversationId) {
      throw cryptoError("ERR_INVALID_HANDSHAKE", "No matching active handshake for conversation");
    }

    const result = await responderHandleStep3({
      handshakeState: hsState,
      payload,
    });

    const session = DoubleRatchetSession.initAsResponder({
      conversationId,
      sessionIdBytes: result.sessionIdBytes,
      sessionIdBase64: result.sessionIdBase64,
      myUsername: this.username,
      peerUsername,
      initialRootKey: result.initialRootKey,
      responderDhKeyPair: result.responderDhKeyPair,
    });

    this.pendingHandshakes.delete(peerUsername);
    this.sessions.set(peerUsername, session);

    return { established: true, sessionId: result.sessionIdBase64 };
  }

  /* ==========================================================================
   * 3. Double Ratchet Messaging
   * ======================================================================== */

  /** Encrypt a plaintext message for `peerUsername` in `conversationId`. */
  async encryptMessage(conversationId, peerUsername, plaintext) {
    const session = this._requireSession(conversationId, peerUsername);
    return session.encrypt(plaintext);
  }

  /** Decrypt and authenticate a packet from `peerUsername` in `conversationId`. */
  async decryptMessage(conversationId, peerUsername, packet) {
    const session = this._requireSession(conversationId, peerUsername);
    return session.decrypt(packet);
  }

  /* ==========================================================================
   * 4. Forward Secrecy Experiment Helper (Experiment 8)
   * ======================================================================== */

  /** Export a JSON-safe snapshot of the current Double Ratchet state for `peerUsername`. */
  async exportStateSnapshot(peerUsername) {
    const session = this.sessions.get(peerUsername);
    if (!session) {
      throw cryptoError("ERR_WRONG_SESSION", `No active session with ${peerUsername}`);
    }
    return session.exportSnapshot();
  }

  /* ==========================================================================
   * Internal Helpers
   * ======================================================================== */

  _requireIdentity() {
    if (!this.identityKeyPair) {
      throw cryptoError("ERR_INVALID_HANDSHAKE", "Call initIdentity() before handshaking");
    }
  }

  _requireVerifiedPeer(peerUsername) {
    const peer = this.peers.get(peerUsername);
    if (!peer || !peer.verified) {
      throw cryptoError(
        "ERR_UNVERIFIED_PEER",
        `Peer ${peerUsername} must be verified via fingerprint before starting a session`
      );
    }
    return peer;
  }

  _requireSession(conversationId, peerUsername) {
    const session = this.sessions.get(peerUsername);
    if (!session || session.conversationId !== conversationId) {
      throw cryptoError("ERR_WRONG_SESSION", `No established session with ${peerUsername}`);
    }
    return session;
  }

  _haltPeerSession(peerUsername) {
    const existing = this.sessions.get(peerUsername);
    if (existing) {
      existing.destroy();
      this.sessions.delete(peerUsername);
    }
    this.pendingHandshakes.delete(peerUsername);
  }
}
