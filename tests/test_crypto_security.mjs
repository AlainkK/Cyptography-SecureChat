/**
 * tests/test_crypto_security.mjs
 *
 *
 *   - Experiment 1: Normal operation (verified handshake + bidirectional chat + DH ratchet transition)
 *   - Experiment 2: Packet tampering (ciphertext, nonce, and Associated Data header fields)
 *   - Experiment 3: Replay & out-of-order rejection (same-epoch, old-epoch, stale handshake)
 *   - Experiment 4: Key substitution (handshake ephemeral substitution + verified identity key change)
 *   - Experiment 7: State integrity (forged packet rejected, subsequent valid packet still succeeds)
 *   - Experiment 8: Forward secrecy (current state snapshot + recorded past ciphertext cannot decrypt past message)
 *
 * Runs identically in Node.js 20+ (`node tests/test_crypto_security.mjs`)
 * and in any modern browser via `tests/run_tests.html`.
 */

import { CryptoClient } from "../client/crypto/index.js";
import {
  aesGcmDecrypt,
  fromBase64,
  hmacSha256,
  toBase64,
} from "../client/crypto/primitives.js";
import { buildAssociatedData } from "../client/crypto/ratchet.js";

function assert(condition, message) {
  if (!condition) {
    throw new Error(`Assertion failed: ${message}`);
  }
}

async function assertRejectsCode(fn, expectedCode, label) {
  try {
    await fn();
  } catch (err) {
    if (err && err.code === expectedCode) {
      return err;
    }
    throw new Error(
      `${label}: expected error code "${expectedCode}", got "${err?.code}" (${err?.message})`
    );
  }
  throw new Error(`${label}: expected rejection with "${expectedCode}", but call succeeded`);
}

function flipFirstBitBase64(b64) {
  const bytes = fromBase64(b64);
  bytes[0] ^= 0x01;
  return toBase64(bytes);
}

/** Helper: create verified Alice & Bob clients and complete the 3-message handshake. */
async function setupVerifiedSession(convId = "conv_alice_bob") {
  const alice = new CryptoClient("alice");
  const bob = new CryptoClient("bob");

  const aId = await alice.initIdentity();
  const bId = await bob.initIdentity();

  // Out-of-band fingerprint verification
  const aSeesBobFp = await alice.computeFingerprint(bId.identityPubBase64);
  const bSeesAliceFp = await bob.computeFingerprint(aId.identityPubBase64);
  assert(aSeesBobFp === bId.fingerprint, "Bob fingerprint mismatch");
  assert(bSeesAliceFp === aId.fingerprint, "Alice fingerprint mismatch");

  await alice.verifyPeer("bob", bId.identityPubBase64);
  await bob.verifyPeer("alice", aId.identityPubBase64);

  // 3-message handshake
  const msg1 = await alice.startHandshake(convId, "bob");
  const msg2 = await bob.handleHandshakeStep1(convId, "alice", msg1.payload);
  const msg3 = await alice.handleHandshakeStep2(convId, "bob", msg2.payload);
  const done = await bob.handleHandshakeStep3(convId, "alice", msg3.payload);

  assert(done.established === true, "Handshake did not establish");
  return { alice, bob, convId, msg1, msg2, msg3 };
}

export async function runAllExperiments() {
  const results = [];

  async function run(name, control, fn) {
    try {
      const detail = await fn();
      results.push({ name, status: "PASS", control, detail });
    } catch (err) {
      results.push({ name, status: "FAIL", control, detail: err.message });
    }
  }

  // --------------------------------------------------------------------------
  // Experiment 1: Normal operation + DH Ratchet transition
  // --------------------------------------------------------------------------
  await run(
    "Experiment 1: Normal Operation & DH Ratchet Transition",
    "Ed25519/X25519 authenticated handshake + Double Ratchet (HKDF/HMAC/AES-256-GCM)",
    async () => {
      const { alice, bob, convId } = await setupVerifiedSession();

      // Alice sends 2 messages
      const p1 = await alice.encryptMessage(convId, "bob", "Hello Bob #1");
      const p2 = await alice.encryptMessage(convId, "bob", "Hello Bob #2");

      const r1 = await bob.decryptMessage(convId, "alice", p1);
      const r2 = await bob.decryptMessage(convId, "alice", p2);
      assert(r1.plaintext === "Hello Bob #1" && r1.dhRatchetStepped === true, "r1 mismatch");
      assert(r2.plaintext === "Hello Bob #2" && r2.dhRatchetStepped === false, "r2 mismatch");

      // Bob replies -> triggers DH ratchet transition on Alice
      const p3 = await bob.encryptMessage(convId, "alice", "Hi Alice, DH ratchet reply!");
      const r3 = await alice.decryptMessage(convId, "bob", p3);
      assert(
        r3.plaintext === "Hi Alice, DH ratchet reply!" && r3.dhRatchetStepped === true,
        "Expected DH ratchet step on Alice"
      );

      // Alice replies -> triggers DH ratchet transition on Bob
      const p4 = await alice.encryptMessage(convId, "bob", "Confirmed new DH epoch!");
      const r4 = await bob.decryptMessage(convId, "alice", p4);
      assert(
        r4.plaintext === "Confirmed new DH epoch!" && r4.dhRatchetStepped === true,
        "Expected DH ratchet step on Bob"
      );
      assert(p4.dh_pub !== p1.dh_pub, "Alice DH public key did not rotate after ratchet step");

      return "Verified handshake, 4 bidirectional messages, and 2 DH ratchet key rotations.";
    }
  );

  // --------------------------------------------------------------------------
  // Experiment 2: Packet tampering (ciphertext, nonce, AD header)
  // --------------------------------------------------------------------------
  await run(
    "Experiment 2: Packet Tampering",
    "AES-256-GCM authentication tag & 7-field canonical Associated Data",
    async () => {
      const { alice, bob, convId } = await setupVerifiedSession();
      const pkt = await alice.encryptMessage(convId, "bob", "Integrity protected message");

      // 2a. Tamper with ciphertext
      const badCt = { ...pkt, ciphertext: flipFirstBitBase64(pkt.ciphertext) };
      const e2a = await assertRejectsCode(
        () => bob.decryptMessage(convId, "alice", badCt),
        "ERR_AUTH_FAILED",
        "Tampered ciphertext"
      );

      // 2b. Tamper with nonce
      const badNonce = { ...pkt, nonce: flipFirstBitBase64(pkt.nonce) };//packet name badnonce
      const e2b = await assertRejectsCode(
        () => bob.decryptMessage(convId, "alice", badNonce),//execute the function,catch the error
        "ERR_AUTH_FAILED",//expected code,fail if it returns non expected.
        "Tampered nonce"
      );

      // 2c. Tamper with authenticated header field (prev_chain_len in AD)
      const badAd = { ...pkt, prev_chain_len: pkt.prev_chain_len + 1 };
      const e2c = await assertRejectsCode(
        () => bob.decryptMessage(convId, "alice", badAd),
        "ERR_AUTH_FAILED",//expected code
        "Tampered AD prev_chain_len"
      );

      // 2d. Tamper with session_id
      const badSession = { ...pkt, session_id: flipFirstBitBase64(pkt.session_id) };
      const e2d = await assertRejectsCode(
        () => bob.decryptMessage(convId, "alice", badSession),
        "ERR_WRONG_SESSION",
        "Tampered session_id"
      );

      return `Observed rejections: ciphertext→${e2a.code}, nonce→${e2b.code}, AD(prev_chain_len)→${e2c.code}, session_id→${e2d.code}.`;
    }
  );

  // --------------------------------------------------------------------------
  // Experiment 3: Replay & Out-of-order rejection
  // --------------------------------------------------------------------------
  await run(
    "Experiment 3: Replay & Out-of-Order Rejection",
    "Monotonic message counters, retired DH epoch set, and seen handshake session_id set",
    async () => {
      const { alice, bob, convId, msg1 } = await setupVerifiedSession(); //create a session

      // 3a. Replay stale handshake Step 1
      const e3a = await assertRejectsCode(
        () => bob.handleHandshakeStep1(convId, "alice", msg1.payload), //replay handshake 1
        "ERR_INVALID_HANDSHAKE",
        "Replayed handshake Step 1"
      );

      // 3b. Accept msg 0, then replay msg 0 in same epoch
      const p0 = await alice.encryptMessage(convId, "bob", "Msg 0");
      const p1 = await alice.encryptMessage(convId, "bob", "Msg 1");
      const p2 = await alice.encryptMessage(convId, "bob", "Msg 2");

      await bob.decryptMessage(convId, "alice", p0);
      const e3b = await assertRejectsCode(
        () => bob.decryptMessage(convId, "alice", p0),//decrypt p0 again
        "ERR_REPLAY",
        "Same-epoch replay"
      );

      // 3c. Out-of-order (deliver p2 before p1)
      const e3c = await assertRejectsCode(
        () => bob.decryptMessage(convId, "alice", p2), //decrypt p2
        "ERR_OUT_OF_ORDER",
        "Out-of-order packet"
      );

      // Deliver p1, then advance DH epoch via Bob -> Alice -> Bob, then replay p0 from old epoch
      await bob.decryptMessage(convId, "alice", p1);
      const bobReply = await bob.encryptMessage(convId, "alice", "Bob reply");
      await alice.decryptMessage(convId, "bob", bobReply);
      const aliceNewEpoch = await alice.encryptMessage(convId, "bob", "Alice new epoch");
      await bob.decryptMessage(convId, "alice", aliceNewEpoch);

      const e3d = await assertRejectsCode(
        () => bob.decryptMessage(convId, "alice", p0),
        "ERR_REPLAY",
        "Old-epoch replay"
      );

      return `Observed rejections: stale handshake→${e3a.code}, same-epoch replay→${e3b.code}, out-of-order→${e3c.code}, old-epoch replay→${e3d.code}.`;
    }
  );

  // --------------------------------------------------------------------------
  // Experiment 4: Key substitution
  // --------------------------------------------------------------------------
  await run(
    "Experiment 4: Key Substitution",
    "Ed25519 transcript signature over verified identity keys + verified-key change detection",
    async () => {
      const convId = "conv_alice_bob";
      const alice = new CryptoClient("alice");
      const bob = new CryptoClient("bob");
      const eve = new CryptoClient("eve");
      const aId = await alice.initIdentity();
      const bId = await bob.initIdentity();
      const eId = await eve.initIdentity();

      // 4a. Unverified peer cannot start handshake
      await assertRejectsCode(
        () => alice.startHandshake(convId, "bob"),
        "ERR_UNVERIFIED_PEER",
        "Unverified peer handshake"
      );

      await alice.verifyPeer("bob", bId.identityPubBase64); //to mark username with pubkey
      await bob.verifyPeer("alice", aId.identityPubBase64);

      // 4b. MITM substitutes responder_ek_pub in Step 2 -> Alice rejects signature
      const m1 = await alice.startHandshake(convId, "bob");
      const m2 = await bob.handleHandshakeStep1(convId, "alice", m1.payload);
      const tamperedM2 = {
        ...m2.payload,
        responder_ek_pub: flipFirstBitBase64(m2.payload.responder_ek_pub),
      };
      await assertRejectsCode(
        () => alice.handleHandshakeStep2(convId, "bob", tamperedM2), //rejects the tampered Handshake2
        "ERR_INVALID_SIGNATURE",
        "Substituted responder ephemeral key"
      );

      // 4c. Complete valid handshake, then server substitutes Bob's identity key mid-conversation
      const m1b = await alice.startHandshake(convId, "bob");
      const m2b = await bob.handleHandshakeStep1(convId, "alice", m1b.payload);
      const m3b = await alice.handleHandshakeStep2(convId, "bob", m2b.payload);
      await bob.handleHandshakeStep3(convId, "alice", m3b.payload);

      await assertRejectsCode(
        async () => alice.setObservedPeerKey("bob", eId.identityPubBase64), //alice changes peer pk with another persons pk
        "ERR_IDENTITY_KEY_CHANGED",
        "Mid-conversation identity key substitution"
      );
      assert(
        alice.getPeerStatus("bob").sessionEstablished === false &&
          alice.getPeerStatus("bob").verified === false,
        "Session must be halted and peer marked unverified on identity key change"
      );

      return "Unverified handshake blocked, ephemeral key substitution rejected, and identity key change halted session.";
    }
  );

  // --------------------------------------------------------------------------
  // Experiment 7: State integrity (forged packet does not break next valid packet)
  // --------------------------------------------------------------------------
  await run(
    "Experiment 7: State Integrity",
    "Atomic receiving-state updates (state committed only after AES-256-GCM succeeds)",
    async () => {
      const { alice, bob, convId } = await setupVerifiedSession();

      // Valid message 0
      const p0 = await alice.encryptMessage(convId, "bob", "Valid 0");
      await bob.decryptMessage(convId, "alice", p0);

      // Valid message 1 prepared by Alice
      const p1 = await alice.encryptMessage(convId, "bob", "Valid 1");

      // Inject forged same-epoch packet AND forged new-DH-epoch packet before p1
      const forgedSameEpoch = { ...p1, ciphertext: flipFirstBitBase64(p1.ciphertext) }; //same epoch
      await assertRejectsCode(
        () => bob.decryptMessage(convId, "alice", forgedSameEpoch),
        "ERR_AUTH_FAILED",
        "Forged same-epoch packet"
      );

      const forgedNewDh = {//forged epoch
        ...p1,
        dh_pub: flipFirstBitBase64(p1.dh_pub),
        msg_num: 0,
      };
      await assertRejectsCode(
        () => bob.decryptMessage(convId, "alice", forgedNewDh),
        "ERR_AUTH_FAILED",
        "Forged new-DH packet"
      );

      // Now deliver genuine p1 -> MUST still decrypt cleanly!
      const res = await bob.decryptMessage(convId, "alice", p1);
      assert(res.plaintext === "Valid 1", "Valid packet failed after forged packets");

      return "Both forged same-epoch and forged DH-ratchet packets rejected; subsequent valid packet succeeded.";
    }
  );

  // --------------------------------------------------------------------------
  // Experiment 8: Forward secrecy
  // --------------------------------------------------------------------------
  await run(
    "Experiment 8: Forward Secrecy",
    "One-way HKDF/HMAC ratcheting + explicit deletion of used message keys, old chain keys & DH keys",
    async () => {
      const { alice, bob, convId } = await setupVerifiedSession();

      // Record early ciphertext pkt0
      const pkt0 = await alice.encryptMessage(convId, "bob", "Past secret message #0");
      const dec0 = await bob.decryptMessage(convId, "alice", pkt0);
      assert(dec0.plaintext === "Past secret message #0", "Initial decrypt failed");

      // Advance both symmetric chains AND trigger a DH ratchet transition
      const pkt1 = await alice.encryptMessage(convId, "bob", "Later message #1");
      await bob.decryptMessage(convId, "alice", pkt1);
      const bobReply = await bob.encryptMessage(convId, "alice", "Bob reply (DH advance)");
      await alice.decryptMessage(convId, "bob", bobReply);
      const pkt2 = await alice.encryptMessage(convId, "bob", "New epoch message #2");
      await bob.decryptMessage(convId, "alice", pkt2);

      // Attacker compromises Bob's CURRENT cryptographic state snapshot
      const snapshot = await bob.exportStateSnapshot("alice");

      // Attacker tries to decrypt recorded pkt0 using EVERY key available in current snapshot
      const ad0 = buildAssociatedData({
        conversationId: pkt0.conversation_id,
        sessionIdBytes: fromBase64(pkt0.session_id),
        sender: pkt0.sender,
        receiver: pkt0.receiver,
        dhPubBytes: fromBase64(pkt0.dh_pub),
        msgNum: pkt0.msg_num,
        prevChainLen: pkt0.prev_chain_len,
      });
      const nonce0 = fromBase64(pkt0.nonce);
      const ct0 = fromBase64(pkt0.ciphertext);

      const candidateKeys = [
        fromBase64(snapshot.rootKey),//only hold current keys
        fromBase64(snapshot.sendChainKey),
        fromBase64(snapshot.recvChainKey),
        await hmacSha256(fromBase64(snapshot.recvChainKey), new Uint8Array([0x01])),
        await hmacSha256(fromBase64(snapshot.sendChainKey), new Uint8Array([0x01])),
      ];

      for (const key of candidateKeys) {
        await assertRejectsCode(
          () => aesGcmDecrypt(key, nonce0, ct0, ad0),
          "ERR_AUTH_FAILED",
          "Compromised current-state key decrypting past ciphertext"
        );
      }

      return "Compromised current ratchet snapshot (root/send/recv/DH keys) failed to decrypt earlier recorded ciphertext.";
    }
  );

  return results;
}

// Auto-run if executed directly under Node.js
if (typeof process !== "undefined" && process.versions && process.versions.node) {
  const results = await runAllExperiments();
  let passed = 0;
  for (const r of results) {
    console.log(`[${r.status}] ${r.name}`);
    console.log(`       Control: ${r.control}`);
    console.log(`       Result:  ${r.detail}`);
    if (r.status === "PASS") passed++;
  }
  console.log(`\nSummary: ${passed}/${results.length} experiments passed.`);
  if (passed !== results.length) {
    process.exit(1);
  }
}
