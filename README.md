 SecureChat

Authenticated end to end encrypted messaging project.

All message encryption, decryption, signing, and key management run **client-side** in the browser (`client/crypto/`). The server (`server/`) handles accounts,
authentication, authorization, and relaying public keys and ciphertext without ever seeing plaintext messages or client private keys.

---

 Project Structure

```text
securechat/
├── server/          # Backend server
├── client/
│   ├── crypto/      # Client-side cryptography, handshake & Double Ratchet 
│   └── ui/          # Web interface & client-server integration 
├── tests/           # Automated security experiments (Experiments 1–8)

```

---

Setup & Running the Application

 Backend Server 
Do:----------------------------------

 Web Interface & Usage 
Do:------------------------------

---

 Client-Side Cryptography (`client/crypto/`)

All cryptographic primitives use the built-in **Web Crypto API (`crypto.subtle`)** with zero external JavaScript dependencies:

- **`primitives.js`**:Necessary cryptographic functions(SHA-256,Ed25519,X25519,HKDF,HMAC,AES-GCM, and zeroize function).
- **`transcript.js`**: 3 Message X25519 ECDH handshake. (`Initiator` before `Responder`), Deletion of handshake secrets ,signatures, HKDF derivation with seed transcript hash, HMAC key confirmation.
- **`ratchet.js`**: The double ratchet algorithm and symmetric message chains(sender can send multiple messages with no reply using hkdf next key).  Encryption done with aes-gcm with fresh key. a 12-byte random nonce, and 7 authenticated header fields as Associated Data. Rejects replays, cross-session packets, and out-of-order packets atomically (committing state only after AEAD succeeds) and discards used keys for forward secrecy.
- **`index.js`**: Public `CryptoClient` class managing  Ed25519 identity keys,  SHA-256 fingerprint verification, identity key change detection (`ERR_IDENTITY_KEY_CHANGED`), handshake state, and Double Ratchet sessions.

---

 Running the Security Experiments

 1. Client Cryptography Experiments (Experiments 1, 2, 3, 4, 7, 8)

You can run all 6 automated crypto security experiments in any of these ways:

- **Windows**
  Double-click `tests/run_tests.bat`. It starts a small local HTTP server and automatically opens `http://127.0.0.1:8765/tests/run_tests.html` in the browser.
- **Any OS with Node.js  (command line):**
 
  node tests/test_crypto_security.mjs

- **Any OS with Python (browser):**
  write :
  python -m http.server 8765
 
  Then open `http://127.0.0.1:8765/tests/run_tests.html` in any browser.

| Experiment | What It Tests |
| :--- | :--- |
| **1. Normal operation** | Does the app work with no tampering/replaying etc. |
| **2. Packet tampering** | How does the app work with modified ciphertext,AD,nonce,session data etc. |
| **3. Replay** | Replaying a handshake step, a Ratchet epoch, and out of order messages. |
| **4. Key substitution** | Unverified users cannot start a handshake, modified handshake public keys fail Ed25519 verification, and a changed verified identity key halts the session. |
| **7. State integrity** | Does forged DH packets on session corrupt the state and the next valid packet? . |
| **8. Forward secrecy** | Can a current ratchet state cause decryption of previous ciphertexts whose keys are discarded? |

 2. Server Security Experiments (Experiments 5 & 6)
Do:------------------
