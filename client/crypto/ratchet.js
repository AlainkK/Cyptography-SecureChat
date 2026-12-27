/**
 * client/crypto/ratchet.js
 *
 * Implements the Classical Double Ratchet state machine specified in
 * docs/contract.md §5 (following Signal Double Ratchet spec §3):
 *   - DH Ratchet via HKDF-SHA256 (updates root key + chain key)
 *   - Symmetric-key Ratchet via HMAC-SHA256 (fresh message key + next chain key)
 *   - AEAD message protection via AES-256-GCM with 7-field Associated Data
 *   - Strict replay, cross-session, and out-of-order rejection
 *   - Atomic receiving-state updates (forged packets never corrupt state)
 *   - Explicit zeroization/deletion of used message keys, obsolete chain keys,
 *     and replaced DH private keys for Forward Secrecy
 */

import {
  aesGcmDecrypt,
  aesGcmEncrypt,
  bytesToUtf8,
  constantTimeEqual,
  cryptoError,
  encodeFields,
  exportPrivateKeyBase64,
  fromBase64,
  generateX25519KeyPair,
  hkdfSha256,
  hmacSha256,
  toBase64,
  uint32BE,
  utf8ToBytes,
  x25519DH,
  zeroize,
} from "./primitives.js";

const LABEL_DR_ROOT = "SecureChat-v1-DR-Root";
const CHAIN_MSG_INPUT = new Uint8Array([0x01]);
const CHAIN_NEXT_INPUT = new Uint8Array([0x02]);

/**
 * Root KDF: HKDF-SHA256(ikm=dhOutput, salt=rootKey, info="SecureChat-v1-DR-Root", len=64)
 * Splits into (newRootKey [32B], newChainKey [32B]).
 */
async function kdfRoot(rootKey, dhOutput) {
  const out = await hkdfSha256(dhOutput, rootKey, LABEL_DR_ROOT, 64);
  const newRootKey = out.slice(0, 32);
  const newChainKey = out.slice(32, 64);
  zeroize(out);
  return { newRootKey, newChainKey };
}

/**
 * Symmetric Chain KDF:
 *   messageKey   = HMAC-SHA256(chainKey, 0x01)
 *   nextChainKey = HMAC-SHA256(chainKey, 0x02)
 */
async function kdfChain(chainKey) {
  const messageKey = await hmacSha256(chainKey, CHAIN_MSG_INPUT);
  const nextChainKey = await hmacSha256(chainKey, CHAIN_NEXT_INPUT);
  return { messageKey, nextChainKey };
}

/**
 * Build canonical 7-field Associated Data (AD) bytes (docs/contract.md §5.3).
 */
export function buildAssociatedData({
  conversationId,
  sessionIdBytes,
  sender,
  receiver,
  dhPubBytes,
  msgNum,
  prevChainLen,
}) {
  return encodeFields([
    utf8ToBytes(conversationId),
    sessionIdBytes,
    utf8ToBytes(sender),
    utf8ToBytes(receiver),
    dhPubBytes,
    uint32BE(msgNum),
    uint32BE(prevChainLen),
  ]);
}

export class DoubleRatchetSession {
  constructor({
    conversationId,
    sessionIdBytes,
    sessionIdBase64,
    myUsername,
    peerUsername,
    rootKey,
    dhSelf,
    peerDhPub,
    sendChainKey,
    recvChainKey,
  }) {
    this.conversationId = conversationId;
    this.sessionIdBytes = sessionIdBytes;
    this.sessionIdBase64 = sessionIdBase64;
    this.myUsername = myUsername;
    this.peerUsername = peerUsername;

    this.rootKey = rootKey; // 32-byte Uint8Array
    this.dhSelf = dhSelf; // { publicKey, privateKey, publicKeyBytes }
    this.peerDhPub = peerDhPub; // 32-byte Uint8Array or null
    this.sendChainKey = sendChainKey; // 32-byte Uint8Array or null
    this.recvChainKey = recvChainKey; // 32-byte Uint8Array or null

    this.sendNum = 0;
    this.recvNum = 0;
    this.prevChainLen = 0;

    // Track retired peer DH public keys so replaying an older DH epoch is rejected as ERR_REPLAY
    this.retiredPeerDhPubs = new Set();
  }

  /**
   * Initialize as Initiator (Alice):
   * Generates a fresh X25519 ratchet key pair, performs the initial DH step with
   * Responder's handshake public key, and is ready to send first.
   */
  static async initAsInitiator({
    conversationId,
    sessionIdBytes,
    sessionIdBase64,
    myUsername,
    peerUsername,
    initialRootKey,
    responderDhPub,
  }) {
    const dhSelf = await generateX25519KeyPair();
    const dhOut = await x25519DH(dhSelf.privateKey, responderDhPub);
    const { newRootKey, newChainKey } = await kdfRoot(initialRootKey, dhOut);

    // Discard temporary DH output and initial handshake root seed
    zeroize(dhOut);
    zeroize(initialRootKey);

    return new DoubleRatchetSession({
      conversationId,
      sessionIdBytes,
      sessionIdBase64,
      myUsername,
      peerUsername,
      rootKey: newRootKey,
      dhSelf,
      peerDhPub: responderDhPub,
      sendChainKey: newChainKey,
      recvChainKey: null,
    });
  }

  /**
   * Initialize as Responder (Bob):
   * Retains handshake ephemeral key pair as initial ratchet DH key pair
   * and waits for Initiator's first message.
   */
  static initAsResponder({
    conversationId,
    sessionIdBytes,
    sessionIdBase64,
    myUsername,
    peerUsername,
    initialRootKey,
    responderDhKeyPair,
  }) {
    return new DoubleRatchetSession({
      conversationId,
      sessionIdBytes,
      sessionIdBase64,
      myUsername,
      peerUsername,
      rootKey: initialRootKey,
      dhSelf: responderDhKeyPair,
      peerDhPub: null,
      sendChainKey: null,
      recvChainKey: null,
    });
  }

  /**
   * Encrypt a UTF-8 plaintext message and advance the sending chain.
   * Immediately discards the used message key and previous sending chain key.
   */
  async encrypt(plaintext) {
    if (!this.sendChainKey) {
      throw cryptoError(
        "ERR_INVALID_HANDSHAKE",
        "Cannot send before receiving the initiator's first message"
      );
    }

    const { messageKey, nextChainKey } = await kdfChain(this.sendChainKey);//get single use msg key, next chain key 
    const msgNum = this.sendNum;  
    const prevChainLen = this.prevChainLen;
    const dhPubBytes = this.dhSelf.publicKeyBytes;//get necessary information.

    const adBytes = buildAssociatedData({
      conversationId: this.conversationId,
      sessionIdBytes: this.sessionIdBytes,
      sender: this.myUsername,
      receiver: this.peerUsername,
      dhPubBytes,
      msgNum,
      prevChainLen,
    });

    try {
      const { nonce, ciphertext } = await aesGcmEncrypt(
        messageKey,
        utf8ToBytes(plaintext),
        adBytes
      );

      // Commit sending chain update & zeroize obsolete sending chain key
      const oldSendChain = this.sendChainKey;
      this.sendChainKey = nextChainKey;//advance state
      this.sendNum += 1;
      zeroize(oldSendChain);

      return {
        conversation_id: this.conversationId,
        session_id: this.sessionIdBase64,
        sender: this.myUsername,
        receiver: this.peerUsername,
        dh_pub: toBase64(dhPubBytes),
        msg_num: msgNum,
        prev_chain_len: prevChainLen,
        nonce: toBase64(nonce),
        ciphertext: toBase64(ciphertext),
      };
    } finally {
      // Forward Secrecy: always discard the single-use message key
      zeroize(messageKey);
    }
  }

  /**
   * Validate and decrypt an incoming packet.
   * ATOMICITY: All ratchet state transitions are verified before committing.
   * A forged or invalid packet leaves `this` completely unchanged.
   */
  async decrypt(packet) {
    if (!packet || typeof packet !== "object") {
      throw cryptoError("ERR_AUTH_FAILED", "Malformed packet");
    }

    // 1. Validate session & conversation binding
    if (
      packet.conversation_id !== this.conversationId ||
      packet.session_id !== this.sessionIdBase64 ||
      packet.sender !== this.peerUsername ||
      packet.receiver !== this.myUsername
    ) {
      throw cryptoError("ERR_WRONG_SESSION", "Packet does not belong to this active session");
    }

    if (
      !Number.isInteger(packet.msg_num) ||
      !Number.isInteger(packet.prev_chain_len) ||
      packet.prev_chain_len < 0
    ) {
      throw cryptoError("ERR_AUTH_FAILED", "Invalid message counters in packet header");
    }

    let headerDhPub, nonceBytes, ciphertextBytes;
    try {
      headerDhPub = fromBase64(packet.dh_pub);
      nonceBytes = fromBase64(packet.nonce);
      ciphertextBytes = fromBase64(packet.ciphertext);
    } catch {
      throw cryptoError("ERR_AUTH_FAILED", "Invalid Base64 fields in packet");
    }

    if (headerDhPub.length !== 32 || nonceBytes.length !== 12 || ciphertextBytes.length < 16) {
      throw cryptoError("ERR_AUTH_FAILED", "Invalid cryptographic field lengths in packet");
    }

    const adBytes = buildAssociatedData({
      conversationId: packet.conversation_id,
      sessionIdBytes: this.sessionIdBytes,
      sender: packet.sender,
      receiver: packet.receiver,
      dhPubBytes: headerDhPub,
      msgNum: packet.msg_num,
      prevChainLen: packet.prev_chain_len,
    });

    const isSameEpoch =
      this.peerDhPub !== null && constantTimeEqual(headerDhPub, this.peerDhPub);

    // 2A. Same DH ratchet epoch (symmetric receiving chain step)
    if (isSameEpoch) {
      if (packet.msg_num < this.recvNum) {
        throw cryptoError("ERR_REPLAY", `Replayed message (msg_num=${packet.msg_num} < ${this.recvNum})`);
      }
      if (packet.msg_num > this.recvNum) {
        throw cryptoError(
          "ERR_OUT_OF_ORDER",
          `Out-of-order message not supported (got ${packet.msg_num}, expected ${this.recvNum})`
        );
      }

      const { messageKey, nextChainKey } = await kdfChain(this.recvChainKey);
      try {
        const plaintextBytes = await aesGcmDecrypt(
          messageKey,
          nonceBytes,
          ciphertextBytes,
          adBytes
        );

        // Authentication succeeded -> commit state & zeroize obsolete chain key
        const oldRecvChain = this.recvChainKey;
        this.recvChainKey = nextChainKey;
        this.recvNum += 1;
        zeroize(oldRecvChain);

        return { plaintext: bytesToUtf8(plaintextBytes), dhRatchetStepped: false };
      } catch (err) {
        zeroize(nextChainKey);
        throw err;
      } finally {
        zeroize(messageKey);
      }
    }

    // 2B. New DH ratchet public key (DH Ratchet step)
    if (this.retiredPeerDhPubs.has(packet.dh_pub)) {
      throw cryptoError("ERR_REPLAY", "Replayed packet from a retired DH ratchet epoch");
    }
    if (packet.msg_num < 0) {
      throw cryptoError("ERR_REPLAY", "Negative message counter");
    }
    if (packet.msg_num > 0) {
      throw cryptoError(
        "ERR_OUT_OF_ORDER",
        `Out-of-order message in new DH epoch (got ${packet.msg_num}, expected 0)`
      );
    }

    // Compute candidate DH receiving transition WITHOUT mutating `this`
    let dhRecv = null;
    let candRoot1 = null;
    let candRecvChain = null;
    let candMsgKey = null;
    let candNextRecvChain = null;

    try {
      dhRecv = await x25519DH(this.dhSelf.privateKey, headerDhPub);
      const step1 = await kdfRoot(this.rootKey, dhRecv);
      candRoot1 = step1.newRootKey;
      candRecvChain = step1.newChainKey;

      const chainStep = await kdfChain(candRecvChain);
      candMsgKey = chainStep.messageKey;
      candNextRecvChain = chainStep.nextChainKey;

      // Authenticate & decrypt BEFORE committing any state changes!
      const plaintextBytes = await aesGcmDecrypt(
        candMsgKey,
        nonceBytes,
        ciphertextBytes,
        adBytes
      );

      // AEAD succeeded! Now perform the sending DH ratchet step & commit atomically.
      const newDhSelf = await generateX25519KeyPair();
      const dhSend = await x25519DH(newDhSelf.privateKey, headerDhPub);
      const step2 = await kdfRoot(candRoot1, dhSend);
      zeroize(dhSend);

      // Retire old peer DH key and discard obsolete secret material
      if (this.peerDhPub) {
        this.retiredPeerDhPubs.add(toBase64(this.peerDhPub));
      }
      zeroize(this.rootKey);
      if (this.sendChainKey) zeroize(this.sendChainKey);
      if (this.recvChainKey) zeroize(this.recvChainKey);

      // Commit new state (old dhSelf private key reference is replaced & dropped)
      this.prevChainLen = this.sendNum;
      this.sendNum = 0;
      this.recvNum = 1;
      this.peerDhPub = headerDhPub;
      this.dhSelf = newDhSelf;
      this.rootKey = step2.newRootKey;
      this.sendChainKey = step2.newChainKey;
      this.recvChainKey = candNextRecvChain;

      return { plaintext: bytesToUtf8(plaintextBytes), dhRatchetStepped: true };
    } catch (err) {
      if (candNextRecvChain) zeroize(candNextRecvChain);
      throw err;
    } finally {
      if (dhRecv) zeroize(dhRecv);
      if (candRoot1) zeroize(candRoot1);
      if (candRecvChain) zeroize(candRecvChain);
      if (candMsgKey) zeroize(candMsgKey);
    }
  }

  /**
   * Export a JSON-safe snapshot of the current cryptographic state
   * (used exclusively for Experiment 8: Forward Secrecy compromise simulation).
   */
  async exportSnapshot() {
    return {
      conversationId: this.conversationId,
      sessionId: this.sessionIdBase64,
      rootKey: toBase64(this.rootKey),
      sendChainKey: this.sendChainKey ? toBase64(this.sendChainKey) : null,
      recvChainKey: this.recvChainKey ? toBase64(this.recvChainKey) : null,
      dhSelfPub: toBase64(this.dhSelf.publicKeyBytes),
      dhSelfPrivPkcs8: await exportPrivateKeyBase64(this.dhSelf.privateKey),
      peerDhPub: this.peerDhPub ? toBase64(this.peerDhPub) : null,
      sendNum: this.sendNum,
      recvNum: this.recvNum,
      prevChainLen: this.prevChainLen,
    };
  }

  /** Wipe all in-memory secrets when a session is halted or reset. */
  destroy() {
    if (this.rootKey) zeroize(this.rootKey);
    if (this.sendChainKey) zeroize(this.sendChainKey);
    if (this.recvChainKey) zeroize(this.recvChainKey);
    this.rootKey = null;
    this.sendChainKey = null;
    this.recvChainKey = null;
    this.dhSelf = null;
  }
}
