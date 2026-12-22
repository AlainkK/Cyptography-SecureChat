"""Passwords, login sessions and login rate limiting for SecureChat."""

import hashlib
import logging
import re
import secrets
import threading
import time

from argon2 import PasswordHasher, Type
from argon2.exceptions import VerifyMismatchError

import db

log = logging.getLogger("securechat.auth")

SESSION_SECONDS = 8 * 60 * 60

# "-" must stay forbidden: db.make_conversation_id uses it to escape "_".
USERNAME_PATTERN = re.compile(r"[a-z0-9_]{1,32}")
MIN_PASSWORD_LENGTH = 8
MAX_PASSWORD_LENGTH = 128


# ---- Input rules ----

def is_valid_username(username):
    return isinstance(username, str) and USERNAME_PATTERN.fullmatch(username) is not None


def is_valid_password(password):
    if not isinstance(password, str):
        return False
    try:
        password.encode("utf-8")
    except UnicodeEncodeError:  # broken Unicode cannot be hashed
        return False
    return MIN_PASSWORD_LENGTH <= len(password) <= MAX_PASSWORD_LENGTH


# ---- Passwords ----

# Argon2id. The library creates a new random salt for every hash and stores the
# salt and these settings inside the resulting text.
password_hasher = PasswordHasher(
    time_cost=3,         # passes over the memory
    memory_cost=65536,   # KiB, so 64 MiB per guess
    parallelism=1,
    hash_len=32,
    salt_len=16,
    type=Type.ID,
)

# Checked when a username does not exist, so that login takes about as long as
# it does for a real user and the response time does not reveal who exists.
FAKE_HASH = password_hasher.hash(secrets.token_hex(32))


def check_password(password_hash, password):
    try:
        return password_hasher.verify(password_hash, password)
    except VerifyMismatchError:
        return False


# ---- Login rate limiting ----

class RateLimited(Exception):
    """Too many recent failed logins."""


class LoginLimiter:
    """Limits failed logins per username+IP and, more loosely, per username.

    Counts live in memory, so restarting the server resets them.
    """

    def __init__(self, per_username_and_ip=5, per_username=20, window_seconds=60):
        self.per_username_and_ip = per_username_and_ip
        self.per_username = per_username
        self.window_seconds = window_seconds
        self.attempts = []             # (time, username, ip)
        self.lock = threading.Lock()   # only one request may change the list at a time

    def start_attempt(self, username, ip):
        """Count this attempt, or raise RateLimited if a limit is reached.

        This runs before the password check. Counting afterwards would let many
        simultaneous requests all pass while the count is still zero.
        """
        with self.lock:
            now = time.monotonic()
            self.attempts = [a for a in self.attempts if now - a[0] < self.window_seconds]

            same_user = [a for a in self.attempts if a[1] == username]
            same_user_and_ip = [a for a in same_user if a[2] == ip]
            if (len(same_user_and_ip) >= self.per_username_and_ip
                    or len(same_user) >= self.per_username):
                # Not added to the list, so one blocked IP cannot use up the
                # username's larger limit.
                raise RateLimited()

            attempt = (now, username, ip)
            self.attempts.append(attempt)
            return attempt

    def forget_attempt(self, attempt):
        """Only failures should count, so remove an attempt that succeeded."""
        with self.lock:
            if attempt in self.attempts:
                self.attempts.remove(attempt)


# ---- Register, log in, log out ----

def hash_token(token):
    # Fast SHA-256 is enough here: a random 256-bit token cannot be guessed.
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def register(conn, username, password):
    """Return True, or False if the username is taken. Validate input first."""
    return db.create_user(conn, username, password_hasher.hash(password))


def log_refused_login(reason, user, ip):
    """Record a refused login. Never pass a password or token to this function.

    The username is logged only if the account exists, because people sometimes
    type their password into the username box.
    """
    name = user["username"] if user else "(unknown user)"
    log.warning("login %s: user=%s ip=%s", reason, name, ip)


def login(conn, limiter, username, password, ip):
    """Return a new session token, or None if the username or password is wrong.

    Raises RateLimited when there were too many recent failures.
    """
    if not is_valid_username(username) or not is_valid_password(password):
        return None  # registration never accepts these, so no account can match

    user = db.get_user(conn, username)
    try:
        attempt = limiter.start_attempt(username, ip)
    except RateLimited:
        log_refused_login("blocked", user, ip)
        raise

    password_hash = user["password_hash"] if user else FAKE_HASH
    password_ok = check_password(password_hash, password)
    if user is None or not password_ok:
        log_refused_login("failed", user, ip)
        return None

    limiter.forget_attempt(attempt)
    token = secrets.token_hex(32)  # 32 random bytes = 256 bits
    db.create_session(conn, hash_token(token), username, time.time() + SESSION_SECONDS)
    return token


def get_current_user(conn, token):
    """Return the username this token belongs to, or None."""
    return db.get_session_user(conn, hash_token(token))


def logout(conn, token):
    db.delete_session(conn, hash_token(token))
