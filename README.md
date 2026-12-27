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
The server is written in Python in Flask framework and uses SQLite for database management. The python version is >= 3.11.

Run these commands from the repository root to setup:

```
python -m venv .venv
.venv\Scripts\activate
pip install -r server/requirements.txt
python server/app.py
```

On Linux or macOS, use `source .venv/bin/activate` for the second line. Finally, server is open on http://localhost:8000. Press Ctrl+C on command line to stop the server.

- **`app.py`**: API routes, login and membership checks, and serving the client files.
- **`auth.py`**: Password hashing, login sessions and rate limiting.
- **`db.py`**: SQLite tables and queries.

| Protection | How it works |
| --- | --- |
| Passwords | Argon2id (`argon2-cffi`): time cost 3, 64 MiB memory, parallelism 1, 32-byte hash, random 16-byte salt per password |
| Sessions | Random 256-bit token, stored only as a SHA-256 hash. It ends at logout or after 8 hours |
| Login limits | Per 60 seconds: 5 failed logins per username and IP address, 20 per username |
| Authorization | The user is always taken from the session token. Only the two participants can use a conversation |

The server creates `server/securechat.db` and `server/securechat.log`. They contain no message plaintext, passwords or client private keys. The server can still see the metadata.

### Web Interface & Usage 
Our interfce consists of plain HTML, CSS and JavaScript, so there is nothing to install. The server delivers it at  http://localhost:8000.

To try it on 1 computer, open it using 2 tabs on your browser. 

**1.Register and log in.** Create `alice` in 1 and `bob` in the other, then log in as each. To create usernames use lowercase letters, digits and `_`. Passwords need at least 8 characters.

**2.Verify each other.** In each tab, you need to click the other user in the list. Compare the fingerprint shown there with "Your fingerprint" at the top of the other tab. Then click **Verify** only if they match. The badge changes from *Unverified* to *Verified* instantly. 

**3.Start the session** In Alice's chat, click **Start secure session**. After a few seconds, both tabs show "Secure session established".

**4.Chat.** The user that started the session has to send the first message themselves. After that, both can send messages. "DH ratchet step" under a message means that it brought new ratchet keys.

Reloading the tab or logging out erases its keys and messages. After the next login that user has a new identity key which is completely different from the older one, the other party gets a warning. `ERR_IDENTITY_KEY_CHANGED` shows in red and both users must verify again. 

**Security demo tools**,inside an open chat, show attacks live:

| Button | What it does | What the other tab shows |
| --- | --- | --- |
| Send tampered copy | Sends a changed packet, then the real one | ERR_AUTH_FAILED, then the real message |
| Replay last message | Sends the last packet again | ERR_REPLAY |
| Export key state | Downloads this tab's current keys (secret, never share) | Nothing |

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

Install the server requirements first (see Backend Server). Experiment 6 also needs Node.js, because it runs the real client code. We tested with Node.js 22.

```
python -m unittest tests/test_server_security.py -v -b
```

Expected result: `Ran 30 tests` followed by `OK`. The other tests cover passwords, sessions, rate limiting and the API.

| Experiment | What we do | Expected and observed | Security control |
| :--- | :--- | :--- | :--- |
| **5. Unauthorized access** | A third user, Mallory, tries to read and send messages in Alice and Bob's conversation, pose as Alice, and guess conversation IDs | Every attempt gets `403 Forbidden`, and nothing is delivered | Membership check on every conversation request, and the packet's sender must match the session token |
| **6. Server inspection** | Alice and Bob chat with the real client. We then search the database and log for messages, passwords, tokens and every key used | No secrets are found. The ciphertext and public keys are found, which shows that the search works | Encryption happens only in the client, and the server refuses unexpected fields |
