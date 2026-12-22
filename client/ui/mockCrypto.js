// client/ui/mockCrypto.js
// FAKE CryptoClient with the same method names as client/crypto/index.js
// (docs/contract.md section 6). It lets the UI be built and demoed before
// Member 2's real crypto is ready.
//
// WARNING: NOTHING HERE IS SECURE. Keys, signatures and MACs are random
// bytes and "ciphertext" is just the plaintext in Base64 plus an unkeyed
// checksum, which anyone could recompute. It only imitates
// the behaviour the UI cares about: verification, handshake steps, and
// the ERR_* codes (key change, replay, out-of-order, tampering, ...).

const PROTOCOL_VERSION = 'SecureChat-v1';
const ALGORITHMS = 'Ed25519+X25519+HKDF-SHA256+HMAC-SHA256+AES-256-GCM';
const TAG_LENGTH = 16;

function randomBytes(n) {
  return crypto.getRandomValues(new Uint8Array(n));
}

function toBase64(bytes) {
  let binary = '';
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary);
}

function fromBase64(text) {
  return Uint8Array.from(atob(text), (c) => c.charCodeAt(0));
}

const randomB64 = (n) => toBase64(randomBytes(n));

function cryptoError(code, message) {
  const err = new Error(message);
  err.code = code;
  return err;
}

// Fake "auth tag": an unkeyed checksum over header, nonce and text, so any
// changed field is noticed, like AES-GCM with associated data would do.
async function fakeTag(packet, text) {
  const header = JSON.stringify([
    packet.conversation_id, packet.session_id, packet.sender, packet.receiver,
    packet.dh_pub, packet.msg_num, packet.prev_chain_len, packet.nonce, toBase64(text),
  ]);
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(header));
  return new Uint8Array(digest).slice(0, TAG_LENGTH);
}

export class CryptoClient {
  constructor(username) {
    this.username = username;
    this.identityPubBase64 = null;
    this.fingerprintCache = new Map(); // identityPubBase64 -> fingerprint
    this.peers = new Map(); // peer -> { observedKey, verifiedKey }
    this.sessions = new Map(); // peer -> session object
  }

  // ---------- 1. Identity & peer verification ----------

  async initIdentity() {
    this.identityPubBase64 = randomB64(32);
    const fingerprint = await this.computeFingerprint(this.identityPubBase64);
    return { identityPubBase64: this.identityPubBase64, fingerprint };
  }

  async computeFingerprint(identityPubBase64) {
    if (this.fingerprintCache.has(identityPubBase64)) {
      return this.fingerprintCache.get(identityPubBase64);
    }
    const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', fromBase64(identityPubBase64)));
    const hex = [...digest].map((b) => b.toString(16).padStart(2, '0')).join('').toUpperCase();
    const fingerprint = hex.match(/.{4}/g).join(' ');
    this.fingerprintCache.set(identityPubBase64, fingerprint);
    return fingerprint;
  }

  #peer(name) {
    if (!this.peers.has(name)) this.peers.set(name, { observedKey: null, verifiedKey: null });
    return this.peers.get(name);
  }

  setObservedPeerKey(peerUsername, identityPubBase64) {
    const peer = this.#peer(peerUsername);
    peer.observedKey = identityPubBase64;
    if (peer.verifiedKey && peer.verifiedKey !== identityPubBase64) {
      this.sessions.delete(peerUsername); // halt the active session
      throw cryptoError(
        'ERR_IDENTITY_KEY_CHANGED',
        `${peerUsername}'s identity key differs from the key you verified.`,
      );
    }
  }

  verifyPeer(peerUsername, identityPubBase64) {
    const peer = this.#peer(peerUsername);
    if (peer.verifiedKey && peer.verifiedKey !== identityPubBase64) {
      this.sessions.delete(peerUsername); // old session belongs to the old key
    }
    peer.verifiedKey = identityPubBase64;
    peer.observedKey = identityPubBase64;
    return { verified: true, fingerprint: this.fingerprintCache.get(identityPubBase64) || null };
  }

  getPeerStatus(peerUsername) {
    const peer = this.#peer(peerUsername);
    const key = peer.observedKey || peer.verifiedKey;
    return {
      verified: Boolean(peer.verifiedKey) && peer.verifiedKey === key,
      identityPubBase64: key,
      fingerprint: key ? this.fingerprintCache.get(key) || null : null,
      sessionEstablished: Boolean(this.sessions.get(peerUsername)?.established),
    };
  }

  #requireVerified(peerUsername) {
    if (!this.getPeerStatus(peerUsername).verified) {
      throw cryptoError('ERR_UNVERIFIED_PEER', `Verify ${peerUsername}'s fingerprint first.`);
    }
  }

  // ---------- 2. 3-message handshake ----------

  async startHandshake(conversationId, peerUsername) {
    this.#requireVerified(peerUsername);
    const sessionId = randomB64(16);
    this.sessions.set(peerUsername, this.#newSession(conversationId, sessionId, 'initiator', 1));
    return {
      step: 1,
      payload: {
        protocol_version: PROTOCOL_VERSION,
        algorithms: ALGORITHMS,
        session_id: sessionId,
        initiator_id: this.username,
        responder_id: peerUsername,
        initiator_ek_pub: randomB64(32),
        initiator_nonce: randomB64(32),
      },
    };
  }

  async handleHandshakeStep1(conversationId, peerUsername, payload) {
    this.#requireVerified(peerUsername);
    if (
      payload?.protocol_version !== PROTOCOL_VERSION ||
      payload?.initiator_id !== peerUsername ||
      payload?.responder_id !== this.username ||
      !payload?.session_id
    ) {
      throw cryptoError('ERR_INVALID_HANDSHAKE', 'Step 1 has wrong version, identities or session id.');
    }
    this.sessions.set(peerUsername, this.#newSession(conversationId, payload.session_id, 'responder', 2));
    return {
      step: 2,
      payload: {
        session_id: payload.session_id,
        responder_ek_pub: randomB64(32),
        responder_nonce: randomB64(32),
        responder_sig: randomB64(64),
        responder_kc: randomB64(32),
      },
    };
  }

  async handleHandshakeStep2(conversationId, peerUsername, payload) {
    this.#requireVerified(peerUsername);
    const s = this.sessions.get(peerUsername);
    if (!s || s.role !== 'initiator' || s.step !== 1 || payload?.session_id !== s.sessionId) {
      throw cryptoError('ERR_INVALID_HANDSHAKE', 'Unexpected or stale step 2.');
    }
    s.step = 3;
    s.established = true;
    return {
      step: 3,
      payload: {
        session_id: s.sessionId,
        initiator_sig: randomB64(64),
        initiator_kc: randomB64(32),
      },
    };
  }

  async handleHandshakeStep3(conversationId, peerUsername, payload) {
    this.#requireVerified(peerUsername);
    const s = this.sessions.get(peerUsername);
    if (!s || s.role !== 'responder' || s.step !== 2 || payload?.session_id !== s.sessionId) {
      throw cryptoError('ERR_INVALID_HANDSHAKE', 'Unexpected or stale step 3.');
    }
    s.step = 3;
    s.established = true;
    return { established: true, sessionId: s.sessionId };
  }

  #newSession(conversationId, sessionId, role, step) {
    return {
      conversationId,
      sessionId,
      role,
      step,
      established: false,
      myDhPub: null,
      needNewDh: true,
      sendNum: 0,
      prevChainLen: 0,
      peerDhPub: null,
      recvNum: 0,
      oldPeerDhPubs: new Set(),
    };
  }

  // ---------- 3. "Double Ratchet" messaging (fake) ----------

  async encryptMessage(conversationId, peerUsername, plaintext) {
    const s = this.sessions.get(peerUsername);
    if (!s || !s.established) {
      throw cryptoError('ERR_WRONG_SESSION', `No secure session with ${peerUsername} yet.`);
    }
    if (s.needNewDh) {
      // Pretend DH ratchet step: new key pair each time the sending turn changes.
      s.prevChainLen = s.myDhPub ? s.sendNum : 0;
      s.myDhPub = randomB64(32);
      s.sendNum = 0;
      s.needNewDh = false;
    }
    const text = new TextEncoder().encode(plaintext);
    const packet = {
      conversation_id: conversationId,
      session_id: s.sessionId,
      sender: this.username,
      receiver: peerUsername,
      dh_pub: s.myDhPub,
      msg_num: s.sendNum,
      prev_chain_len: s.prevChainLen,
      nonce: randomB64(12),
    };
    s.sendNum += 1;
    const fake = new Uint8Array(text.length + TAG_LENGTH); // plaintext + fake tag
    fake.set(text);
    fake.set(await fakeTag(packet, text), text.length);
    packet.ciphertext = toBase64(fake);
    return packet;
  }

  async decryptMessage(conversationId, peerUsername, packet) {
    const s = this.sessions.get(peerUsername);
    if (
      !s ||
      !s.established ||
      packet?.conversation_id !== conversationId ||
      packet?.session_id !== s.sessionId ||
      packet?.sender !== peerUsername ||
      packet?.receiver !== this.username
    ) {
      throw cryptoError('ERR_WRONG_SESSION', 'Packet does not belong to the active session.');
    }
    if (s.oldPeerDhPubs.has(packet.dh_pub)) {
      throw cryptoError('ERR_REPLAY', 'Packet uses an old ratchet key.');
    }

    // Work on temporary values; commit only if everything succeeds.
    const stepped = packet.dh_pub !== s.peerDhPub;
    const expected = stepped ? 0 : s.recvNum;
    if (packet.msg_num < expected) throw cryptoError('ERR_REPLAY', 'Message number already processed.');
    if (packet.msg_num > expected) throw cryptoError('ERR_OUT_OF_ORDER', 'Message number skipped ahead.');

    let bytes;
    try {
      bytes = fromBase64(packet.ciphertext);
    } catch {
      throw cryptoError('ERR_AUTH_FAILED', 'Ciphertext is not valid Base64.');
    }
    const text = bytes.slice(0, -TAG_LENGTH);
    const tag = bytes.slice(-TAG_LENGTH);
    const expectedTag = await fakeTag(packet, text);
    if (bytes.length < TAG_LENGTH || tag.some((b, i) => b !== expectedTag[i])) {
      throw cryptoError('ERR_AUTH_FAILED', 'Authentication tag check failed.');
    }
    const plaintext = new TextDecoder().decode(text);

    // Commit
    if (stepped) {
      if (s.peerDhPub) s.oldPeerDhPubs.add(s.peerDhPub);
      s.peerDhPub = packet.dh_pub;
      s.needNewDh = true;
    }
    s.recvNum = expected + 1;
    return { plaintext, dhRatchetStepped: stepped };
  }

  // ---------- 4. Experiment 8 helper ----------

  exportStateSnapshot(peerUsername) {
    const s = this.sessions.get(peerUsername);
    if (!s) return null;
    return {
      mock: true,
      rootKey: 'MOCK',
      sendChainKey: 'MOCK',
      recvChainKey: 'MOCK',
      dhPub: s.myDhPub,
      dhPriv: 'MOCK',
      sendNum: s.sendNum,
      recvNum: s.recvNum,
      prevChainLen: s.prevChainLen,
    };
  }
}
