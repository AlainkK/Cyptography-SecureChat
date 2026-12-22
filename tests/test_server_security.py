"""Security tests for the SecureChat server.

Run from the repository root:
    python -m unittest tests/test_server_security.py -v -b
(-b hides the login warnings that the tests cause on purpose.)
"""

import base64
import json
import logging
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest import mock

from werkzeug.serving import make_server

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "server"))

import app
import auth
import db

PASSWORD = "correct horse battery"
WRONG = "wrong password"


class ServerTestCase(unittest.TestCase):
    """Gives every test its own empty database."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.db_path = str(Path(folder.name) / "test.db")
        db.init_db(self.db_path)
        self.conn = db.connect(self.db_path)
        self.addCleanup(self.conn.close)
        self.limiter = auth.LoginLimiter()

    def login(self, username="alice", password=PASSWORD, ip="10.0.0.1"):
        return auth.login(self.conn, self.limiter, username, password, ip)


class PasswordTests(ServerTestCase):
    def test_hash_uses_the_agreed_argon2id_settings(self):
        auth.register(self.conn, "alice", PASSWORD)
        stored = db.get_user(self.conn, "alice")["password_hash"]
        self.assertTrue(stored.startswith("$argon2id$v=19$m=65536,t=3,p=1$"))
        self.assertNotIn(PASSWORD, stored)

    def test_same_password_gets_different_hashes(self):
        auth.register(self.conn, "alice", PASSWORD)
        auth.register(self.conn, "bob", PASSWORD)
        self.assertNotEqual(
            db.get_user(self.conn, "alice")["password_hash"],
            db.get_user(self.conn, "bob")["password_hash"],
        )

    def test_taken_username_keeps_the_original_password(self):
        self.assertTrue(auth.register(self.conn, "alice", PASSWORD))
        self.assertFalse(auth.register(self.conn, "alice", "mallory's password"))
        self.assertIsNotNone(self.login())

    def test_input_rules(self):
        for name in ["alice", "a_b", "user42"]:
            self.assertTrue(auth.is_valid_username(name), name)
        for name in ["", "a-b", "Alice", "a b", "alice\n", "a" * 33, None, 5]:
            self.assertFalse(auth.is_valid_username(name), repr(name))
        for password in ["", "short", "x" * 129, None, 12345678, "\ud800" * 8]:
            self.assertFalse(auth.is_valid_password(password), repr(password))

    def test_unknown_user_still_costs_a_password_check(self):
        with mock.patch.object(auth, "check_password", return_value=True) as check:
            self.assertIsNone(self.login("nobody"))
        check.assert_called_once_with(auth.FAKE_HASH, PASSWORD)


class SessionTests(ServerTestCase):
    def setUp(self):
        super().setUp()
        auth.register(self.conn, "alice", PASSWORD)

    def test_token_identifies_its_user_until_logout(self):
        token = self.login()
        self.assertEqual(len(token), 64)
        self.assertEqual(auth.get_current_user(self.conn, token), "alice")
        auth.logout(self.conn, token)
        self.assertIsNone(auth.get_current_user(self.conn, token))

    def test_wrong_password_and_fake_token_are_refused(self):
        self.assertIsNone(self.login(password=WRONG))
        self.assertIsNone(auth.get_current_user(self.conn, "0" * 64))

    def test_database_holds_only_the_token_hash(self):
        token = self.login()
        stored = self.conn.execute("SELECT token_hash FROM sessions").fetchone()[0]
        self.assertNotEqual(stored, token)
        self.assertIsNone(auth.get_current_user(self.conn, stored))

    def test_expired_session_is_refused(self):
        with mock.patch.object(auth, "SESSION_SECONDS", -1):
            token = self.login()
        self.assertIsNone(auth.get_current_user(self.conn, token))


class RateLimitTests(ServerTestCase):
    def setUp(self):
        super().setUp()
        auth.register(self.conn, "alice", PASSWORD)

    def fail_logins(self, count, ip="10.0.0.1"):
        for _ in range(count):
            self.assertIsNone(self.login(password=WRONG, ip=ip))

    def test_sixth_attempt_is_blocked_even_with_the_right_password(self):
        self.fail_logins(5)
        with self.assertRaises(auth.RateLimited):
            self.login()

    def test_one_ip_cannot_lock_alice_out_elsewhere(self):
        self.fail_logins(5)
        for _ in range(50):
            with self.assertRaises(auth.RateLimited):
                self.login(password=WRONG)
        self.assertIsNotNone(self.login(ip="10.0.0.2"))

    def test_many_ips_reach_the_username_limit(self):
        for n in range(4):
            self.fail_logins(5, ip=f"10.0.1.{n}")
        with self.assertRaises(auth.RateLimited):
            self.login(password=WRONG, ip="10.0.2.1")

    def test_successful_logins_do_not_count(self):
        for _ in range(7):
            self.assertIsNotNone(self.login())

    def test_limit_ends_after_the_window(self):
        with mock.patch.object(auth.time, "monotonic", return_value=1000):
            self.fail_logins(5)
        with mock.patch.object(auth.time, "monotonic", return_value=1061):
            self.assertIsNotNone(self.login())

    def test_simultaneous_attempts_cannot_pass_the_limit(self):
        def attempt(_):
            conn = db.connect(self.db_path)
            try:
                auth.login(conn, self.limiter, "alice", WRONG, "10.0.0.1")
                return "checked"
            except auth.RateLimited:
                return "blocked"
            finally:
                conn.close()

        with ThreadPoolExecutor(max_workers=20) as pool:
            results = list(pool.map(attempt, range(20)))
        self.assertEqual(results.count("checked"), 5)
        self.assertEqual(results.count("blocked"), 15)


class LoginLogTests(ServerTestCase):
    def test_refused_logins_are_logged_without_secrets(self):
        auth.register(self.conn, "alice", PASSWORD)
        with self.assertLogs("securechat.auth", "WARNING") as logs:
            for _ in range(5):
                self.login(password=WRONG)
            with self.assertRaises(auth.RateLimited):
                self.login()
            self.login("hunter22_typed_in_wrong_box", WRONG)
        text = "\n".join(logs.output)
        self.assertEqual(text.count("login failed: user=alice ip=10.0.0.1"), 5)
        self.assertEqual(text.count("login blocked: user=alice ip=10.0.0.1"), 1)
        self.assertIn("(unknown user)", text)
        for secret in [PASSWORD, WRONG, "hunter22"]:
            self.assertNotIn(secret, text)


# ---- HTTP API ----

PUBLIC_KEY = base64.b64encode(bytes(range(32))).decode()
STEP_1 = {
    "protocol_version": "SecureChat-v1", "algorithms": "test", "session_id": "c2Vzc2lvbg==",
    "initiator_id": "alice", "responder_id": "bob",
    "initiator_ek_pub": PUBLIC_KEY, "initiator_nonce": PUBLIC_KEY,
}


def make_packet(sender="alice", receiver="bob", conversation_id="conv_alice_bob"):
    return {
        "conversation_id": conversation_id, "session_id": "c2Vzc2lvbg==",
        "sender": sender, "receiver": receiver, "dh_pub": PUBLIC_KEY,
        "msg_num": 0, "prev_chain_len": 0,
        "nonce": "bm9uY2Vub25jZQ==", "ciphertext": "Y2lwaGVydGV4dA==",
    }


class ApiTestCase(ServerTestCase):
    """Sends requests to the app as alice, bob and mallory."""

    def setUp(self):
        super().setUp()
        for patch in [
            mock.patch.dict(app.app.config, DATABASE=self.db_path),
            mock.patch.object(app, "login_limiter", self.limiter),
        ]:
            patch.start()
            self.addCleanup(patch.stop)
        self.http = app.app.test_client()
        self.tokens = {}
        for name in ["alice", "bob", "mallory"]:
            account = {"username": name, "password": PASSWORD}
            self.assertEqual(self.call(None, "POST", "/api/register", account)[0], 201)
            self.tokens[name] = self.call(None, "POST", "/api/login", account)[1]["token"]

    def call(self, user, method, path, body=None):
        """Send a request as this user (None: logged out). Return (status, JSON)."""
        headers = {"Authorization": f"Bearer {self.tokens[user]}"} if user else {}
        response = self.http.open(path, method=method, json=body, headers=headers)
        return response.status_code, response.get_json(silent=True)

    def status(self, *args):
        return self.call(*args)[0]


class ApiTests(ApiTestCase):
    def test_register_and_login_errors(self):
        def register(username, password):
            return self.status(None, "POST", "/api/register",
                               {"username": username, "password": password})
        self.assertEqual(register("alice", PASSWORD), 409)
        self.assertEqual(register("a-b", PASSWORD), 400)
        self.assertEqual(register("carol", "short"), 400)
        self.assertEqual(self.status(None, "POST", "/api/register", ["not", "an", "object"]), 400)

        wrong = {"username": "alice", "password": WRONG}
        answers = [self.status(None, "POST", "/api/login", wrong) for _ in range(6)]
        self.assertEqual(answers, [401] * 5 + [429])

    def test_every_other_api_route_needs_a_login(self):
        checked = 0
        for rule in app.app.url_map.iter_rules():
            if rule.endpoint in app.PUBLIC_ROUTES:
                continue
            path = rule.rule.replace("<username>", "bob").replace(
                "<conversation_id>", "conv_alice_bob")
            method = "POST" if "POST" in rule.methods else "GET"
            self.assertEqual(self.status(None, method, path, {}), 401, path)
            checked += 1
        self.assertEqual(checked, 9)

    def test_logout_ends_only_that_session(self):
        self.assertEqual(self.call("alice", "POST", "/api/logout"), (200, {"ok": True}))
        self.assertEqual(self.status("alice", "GET", "/api/users"), 401)
        self.assertEqual(self.status("bob", "GET", "/api/users"), 200)

    def test_public_key_directory(self):
        self.assertEqual(self.status("bob", "POST", "/api/keys/identity",
                                     {"identity_pub": PUBLIC_KEY}), 200)
        for bad in ["", "not base64!", base64.b64encode(bytes(31)).decode(), None, 5]:
            self.assertEqual(self.status("bob", "POST", "/api/keys/identity",
                                         {"identity_pub": bad}), 400, repr(bad))
        self.assertEqual(self.call("alice", "GET", "/api/users")[1], {"users": [
            {"username": "bob", "identity_pub": PUBLIC_KEY},
            {"username": "mallory", "identity_pub": None},
        ]})
        self.assertEqual(self.call("alice", "GET", "/api/users/bob/key"),
                         (200, {"username": "bob", "identity_pub": PUBLIC_KEY}))
        self.assertEqual(self.status("alice", "GET", "/api/users/nobody/key"), 404)

    def test_opening_conversations(self):
        def open_with(user, peer):
            return self.call(user, "POST", "/api/conversations", {"peer_username": peer})
        expected = (200, {"conversation_id": "conv_alice_bob", "participants": ["alice", "bob"]})
        self.assertEqual(open_with("alice", "bob"), expected)
        self.assertEqual(open_with("bob", "alice"), expected)
        self.assertEqual(open_with("alice", "alice")[0], 400)
        self.assertEqual(open_with("alice", "nobody")[0], 404)
        self.assertEqual(open_with("alice", None)[0], 404)

    def test_relay_delivers_to_the_receiver_in_order(self):
        self.call("alice", "POST", "/api/conversations", {"peer_username": "bob"})
        base = "/api/conversations/conv_alice_bob"
        status, first = self.call("alice", "POST", base + "/handshake",
                                  {"step": 1, "payload": STEP_1})
        self.assertEqual(status, 201)
        status, second = self.call("alice", "POST", base + "/messages", {"packet": make_packet()})
        self.assertEqual(status, 201)

        handshake = {"event_id": first["event_id"], "type": "handshake", "step": 1,
                     "conversation_id": "conv_alice_bob", "from_user": "alice", "payload": STEP_1}
        message = {"event_id": second["event_id"], "type": "message",
                   "conversation_id": "conv_alice_bob", "from_user": "alice",
                   "packet": make_packet()}
        self.assertEqual(self.call("bob", "GET", "/api/events?after_id=0")[1],
                         {"events": [handshake, message]})
        self.assertEqual(self.call("bob", "GET", f"/api/events?after_id={first['event_id']}")[1],
                         {"events": [message]})
        self.assertEqual(self.call("alice", "GET", "/api/events")[1], {"events": []})
        self.assertEqual(self.call("bob", "GET", base + "/messages")[1], {"messages": [
            {"event_id": second["event_id"], "packet": make_packet()}]})
        self.assertEqual(self.status("bob", "GET", "/api/events?after_id=-1"), 400)

    def test_unexpected_fields_are_refused(self):
        self.call("alice", "POST", "/api/conversations", {"peer_username": "bob"})
        base = "/api/conversations/conv_alice_bob"
        missing = make_packet()
        del missing["nonce"]
        for packet in [{**make_packet(), "plaintext": "hi"}, missing,
                       {**make_packet(), "msg_num": "0"}, {**make_packet(), "msg_num": True}, None]:
            self.assertEqual(self.status("alice", "POST", base + "/messages",
                                         {"packet": packet}), 400)
        for step, payload in [(1, {**STEP_1, "private_key": "x"}), (2, STEP_1),
                              (4, STEP_1), (True, STEP_1), (1, None)]:
            self.assertEqual(self.status("alice", "POST", base + "/handshake",
                                         {"step": step, "payload": payload}), 400)
        self.assertEqual(self.call("bob", "GET", "/api/events")[1], {"events": []})

    def test_server_files_cannot_be_downloaded(self):
        for path in ["/server/app.py", "/ui/../../server/db.py", "/crypto/..%2f..%2fserver/db.py",
                     "/ui/..%5c..%5cserver%5cdb.py"]:
            self.assertEqual(self.status(None, "GET", path), 404, path)


class Experiment5UnauthorizedAccess(ApiTestCase):
    """Mallory has an account but is not part of Alice and Bob's conversation."""

    def setUp(self):
        super().setUp()
        self.call("alice", "POST", "/api/conversations", {"peer_username": "bob"})
        self.call("bob", "POST", "/api/conversations", {"peer_username": "mallory"})
        self.base = "/api/conversations/conv_alice_bob"
        self.assertEqual(self.status("alice", "POST", self.base + "/messages",
                                     {"packet": make_packet()}), 201)
        self.bobs_events = self.call("bob", "GET", "/api/events")[1]

    def assert_nothing_injected(self):
        self.assertEqual(self.call("bob", "GET", "/api/events")[1], self.bobs_events)
        self.assertEqual(self.call("alice", "GET", "/api/events")[1], {"events": []})

    def test_mallory_cannot_read(self):
        self.assertEqual(self.status("mallory", "GET", self.base + "/messages"), 403)
        self.assertEqual(self.call("mallory", "GET", "/api/events?after_id=0")[1], {"events": []})

    def test_mallory_cannot_inject(self):
        for sender in ["alice", "bob", "mallory"]:
            self.assertEqual(self.status("mallory", "POST", self.base + "/messages",
                                         {"packet": make_packet(sender)}), 403, sender)
        self.assertEqual(self.status("mallory", "POST", self.base + "/handshake",
                                     {"step": 1, "payload": STEP_1}), 403)
        self.assert_nothing_injected()

    def test_mallory_cannot_pose_as_alice_in_her_own_conversation(self):
        self.assertEqual(self.status(
            "mallory", "POST", "/api/conversations/conv_bob_mallory/messages",
            {"packet": make_packet("alice", "bob", "conv_alice_bob")}), 403)
        self.assert_nothing_injected()

    def test_changing_the_id_reveals_nothing(self):
        real = self.call("mallory", "GET", self.base + "/messages")
        for fake_id in ["conv_alice_zed", "conv_bob_alice", "1", "conv_alice_bob' OR '1'='1"]:
            self.assertEqual(
                self.call("mallory", "GET", f"/api/conversations/{fake_id}/messages"), real)


# ---- Experiment 6: what someone who steals the server's files can find ----

# Runs in Node.js. Alice and Bob chat through the server with the real
# CryptoClient, then every secret their clients used is printed for Python.
CHAT_SCRIPT = """
import { readFileSync } from "node:fs";
const { serverUrl, clientUrl, password, wrongPassword, texts } =
  JSON.parse(readFileSync(0, "utf8"));

// Record every key as it is created or used, even ones deleted right after.
const keys = [];
const record = (kind, bytes) =>
  keys.push({ kind, base64: Buffer.from(bytes).toString("base64") });
const subtle = globalThis.crypto.subtle;
const generateKey = subtle.generateKey.bind(subtle);
const importKey = subtle.importKey.bind(subtle);
subtle.generateKey = async (algorithm, ...rest) => {
  const pair = await generateKey(algorithm, ...rest);
  const pkcs8 = await subtle.exportKey("pkcs8", pair.privateKey);
  record(algorithm.name + " private key", pkcs8.slice(-32)); // the key is the last 32 bytes
  return pair;
};
subtle.importKey = (format, bytes, algorithm, ...rest) => {
  const name = algorithm.name ?? algorithm;
  if (["HKDF", "HMAC", "AES-GCM"].includes(name)) record(name + " key", bytes);
  return importKey(format, bytes, algorithm, ...rest);
};

const { CryptoClient } = await import(clientUrl);

async function call(user, method, path, body) {
  const response = await fetch(serverUrl + path, {
    method,
    headers: { "Content-Type": "application/json", Authorization: `Bearer ${user?.token}` },
    body: body && JSON.stringify(body),
  });
  return { status: response.status, data: await response.json() };
}

async function join(username) {
  await call(null, "POST", "/api/register", { username, password });
  const wrong = await call(null, "POST", "/api/login", { username, password: wrongPassword });
  if (wrong.status !== 401) throw new Error("wrong password was not refused");
  const { data } = await call(null, "POST", "/api/login", { username, password });
  const user = { username, token: data.token, crypto: new CryptoClient(username), lastId: 0 };
  user.identityPub = (await user.crypto.initIdentity()).identityPubBase64;
  await call(user, "POST", "/api/keys/identity", { identity_pub: user.identityPub });
  return user;
}

async function nextEvent(user) {
  const { data } = await call(user, "GET", `/api/events?after_id=${user.lastId}`);
  user.lastId = data.events[0].event_id;
  return data.events[0];
}

const alice = await join("alice");
const bob = await join("bob");
const { data } = await call(alice, "POST", "/api/conversations", { peer_username: "bob" });
const id = data.conversation_id;
const path = `/api/conversations/${id}`;
for (const [me, peer] of [[alice, "bob"], [bob, "alice"]]) {
  const key = await call(me, "GET", `/api/users/${peer}/key`);
  await me.crypto.verifyPeer(peer, key.data.identity_pub);
}

const step1 = await alice.crypto.startHandshake(id, "bob");
await call(alice, "POST", path + "/handshake", step1);
const step2 = await bob.crypto.handleHandshakeStep1(id, "alice", (await nextEvent(bob)).payload);
await call(bob, "POST", path + "/handshake", step2);
const step3 = await alice.crypto.handleHandshakeStep2(id, "bob", (await nextEvent(alice)).payload);
await call(alice, "POST", path + "/handshake", step3);
await bob.crypto.handleHandshakeStep3(id, "alice", (await nextEvent(bob)).payload);

const ciphertexts = [];
const received = [];
for (const [i, text] of texts.entries()) {
  const [from, to] = i % 2 ? [bob, alice] : [alice, bob];
  const packet = await from.crypto.encryptMessage(id, to.username, text);
  ciphertexts.push(packet.ciphertext);
  await call(from, "POST", path + "/messages", { packet });
  const event = await nextEvent(to);
  received.push((await to.crypto.decryptMessage(id, from.username, event.packet)).plaintext);
}

console.log(JSON.stringify({
  keys, received, ciphertexts,
  tokens: [alice.token, bob.token],
  identityPubs: [alice.identityPub, bob.identityPub],
}));
"""


def encoded_forms(secret):
    """The raw, hex and Base64 forms in which these bytes could be stored."""
    forms = [secret, secret.hex().encode(), secret.hex().upper().encode()]
    # Base64 text changes with the position of the bytes inside a longer value,
    # and there are three possible positions. Characters that also depend on
    # the neighbouring bytes are cut off.
    for before, skip in [(0, 0), (1, 2), (2, 3)]:
        text = base64.b64encode(bytes(before) + secret).rstrip(b"=")
        if (before + len(secret)) % 3:
            text = text[:-1]
        forms.append(text[skip:])
    return forms


def contains(files, secret):
    return any(form in data for data in files.values() for form in encoded_forms(secret))


class Experiment6ServerInspection(ServerTestCase):
    TEXTS = ["SENTINEL-one from alice", "SENTINEL-two from bob", "SENTINEL-three from alice"]

    def run_real_chat(self):
        """Chat through a real server. Return the clients' secrets and the server's files."""
        log_path = Path(self.db_path).with_name("test.log")
        handler = logging.FileHandler(log_path, encoding="utf-8")
        root = logging.getLogger()
        old_level = root.level
        root.addHandler(handler)
        root.setLevel(logging.INFO)
        try:
            with mock.patch.dict(app.app.config, DATABASE=self.db_path), \
                    mock.patch.object(app, "login_limiter", self.limiter):
                server = make_server("127.0.0.1", 0, app.app, threaded=True)  # 0: any free port
                thread = threading.Thread(target=server.serve_forever)
                thread.start()
                try:
                    result = subprocess.run(
                        ["node", "--input-type=module", "-e", CHAT_SCRIPT],
                        input=json.dumps({
                            "serverUrl": f"http://127.0.0.1:{server.server_port}",
                            "clientUrl": (app.CLIENT_DIR / "crypto" / "index.js").as_uri(),
                            "password": PASSWORD, "wrongPassword": WRONG, "texts": self.TEXTS,
                        }),
                        capture_output=True, encoding="utf-8", timeout=60,
                    )
                finally:
                    server.shutdown()
                    thread.join()
                    server.server_close()
        finally:
            root.removeHandler(handler)
            root.setLevel(old_level)
            handler.close()
        self.assertEqual(result.returncode, 0, result.stderr)

        files = {path.name: path.read_bytes() for path in log_path.parent.iterdir()}
        return json.loads(result.stdout), files

    @unittest.skipUnless(shutil.which("node"), "Node.js is needed to run the real client")
    def test_stolen_files_contain_no_secrets(self):
        chat, files = self.run_real_chat()
        self.assertEqual(chat["received"], self.TEXTS)  # the chat really worked

        # Positive control: the search must find what the server does store.
        self.assertIn(b"POST /api/conversations/conv_alice_bob/messages", files["test.log"])
        self.assertIn(b"login failed: user=alice", files["test.log"])
        for public in chat["ciphertexts"] + chat["identityPubs"]:
            self.assertTrue(contains({"db": files["test.db"]}, base64.b64decode(public)))

        # All kinds of key must have been recorded, or we would be missing some.
        self.assertEqual({key["kind"] for key in chat["keys"]}, {
            "Ed25519 private key", "X25519 private key", "HKDF key", "HMAC key", "AES-GCM key"})

        secrets = [(key["kind"], base64.b64decode(key["base64"])) for key in chat["keys"]]
        secrets += [("message", text.encode()) for text in self.TEXTS]
        secrets += [("password", PASSWORD.encode()), ("wrong password", WRONG.encode())]
        for token in chat["tokens"]:
            secrets += [("token text", token.encode()), ("token bytes", bytes.fromhex(token))]
        for kind, secret in secrets:
            self.assertFalse(contains(files, secret), f"{kind} found in the server's files")

    def test_the_search_would_notice_a_leak(self):
        secret = bytes(range(100, 132))
        self.assertFalse(contains({"file": b"nothing here"}, secret))
        for before in [b"", b"a", b"ab", b"abc"]:
            value = before + secret + b"xyz"
            for leak in [value, value.hex().encode(), value.hex().upper().encode(),
                         base64.b64encode(value)]:
                self.assertTrue(contains({"file": b'{"key": "' + leak + b'"}'}, secret), leak)


if __name__ == "__main__":
    unittest.main()
