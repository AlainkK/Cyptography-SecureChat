"""Security tests for the SecureChat server.

Run from the repository root:
    python -m unittest tests/test_server_security.py -v
"""

import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "server"))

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


if __name__ == "__main__":
    unittest.main()
