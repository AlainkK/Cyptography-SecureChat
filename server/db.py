"""SQLite storage for SecureChat.

This file only stores and loads data. Deciding who is allowed to do what is
the job of auth.py and app.py.

Every query uses "?" placeholders, so user input is always treated as data and
never as SQL code (this prevents SQL injection).
"""

import json
import sqlite3
import time

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    username      TEXT PRIMARY KEY,
    password_hash TEXT NOT NULL,      -- Argon2id output, never the password
    identity_pub  TEXT                -- public key only; NULL until uploaded
);

CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,      -- SHA-256 of the token, never the token
    username   TEXT NOT NULL REFERENCES users(username),
    expires_at REAL NOT NULL
);

-- The two names are stored in sorted order, so alice+bob and bob+alice are
-- the same row.
CREATE TABLE IF NOT EXISTS conversations (
    id     TEXT PRIMARY KEY,
    user_a TEXT NOT NULL REFERENCES users(username),
    user_b TEXT NOT NULL REFERENCES users(username),
    CHECK (user_a < user_b),
    UNIQUE (user_a, user_b)
);

-- Handshake messages and encrypted packets share one table, so they share one
-- increasing event_id. AUTOINCREMENT means an id is never used twice.
CREATE TABLE IF NOT EXISTS events (
    event_id        INTEGER PRIMARY KEY AUTOINCREMENT,
    conversation_id TEXT NOT NULL REFERENCES conversations(id),
    type            TEXT NOT NULL CHECK (type IN ('handshake', 'message')),
    from_user       TEXT NOT NULL REFERENCES users(username),
    to_user         TEXT NOT NULL REFERENCES users(username),
    step            INTEGER,          -- 1, 2 or 3 for handshakes, else NULL
    body            TEXT NOT NULL     -- JSON of the handshake payload or packet
);

CREATE INDEX IF NOT EXISTS events_by_receiver ON events (to_user, event_id);
"""


def connect(path):
    """Open the database. Each web request uses its own connection."""
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row             # lets us write row["username"]
    conn.execute("PRAGMA foreign_keys = ON")   # SQLite leaves this off by default
    return conn


def init_db(path):
    """Create any missing tables. Existing data is kept."""
    conn = connect(path)
    try:
        conn.executescript(SCHEMA)
    finally:
        conn.close()


# ---- Users ----

def create_user(conn, username, password_hash):
    """Return True if the user was created, False if the name is taken.

    The database checks uniqueness while inserting. Checking first and inserting
    afterwards would let two simultaneous requests both see the name as free.
    """
    with conn:
        cursor = conn.execute(
            "INSERT INTO users (username, password_hash) VALUES (?, ?)"
            " ON CONFLICT (username) DO NOTHING",
            (username, password_hash),
        )
    return cursor.rowcount == 1


def get_user(conn, username):
    return conn.execute(
        "SELECT * FROM users WHERE username = ?", (username,)
    ).fetchone()


def list_other_users(conn, me):
    return conn.execute(
        "SELECT username, identity_pub FROM users WHERE username != ? ORDER BY username",
        (me,),
    ).fetchall()


def set_identity_key(conn, username, identity_pub):
    with conn:
        conn.execute(
            "UPDATE users SET identity_pub = ? WHERE username = ?",
            (identity_pub, username),
        )


# ---- Sessions ----

def create_session(conn, token_hash, username, expires_at):
    with conn:
        conn.execute(
            "INSERT INTO sessions (token_hash, username, expires_at) VALUES (?, ?, ?)",
            (token_hash, username, expires_at),
        )


def get_session_user(conn, token_hash):
    """Return the username that owns this session, or None if invalid/expired."""
    row = conn.execute(
        "SELECT username FROM sessions WHERE token_hash = ? AND expires_at > ?",
        (token_hash, time.time()),
    ).fetchone()
    return row["username"] if row else None


def delete_session(conn, token_hash):
    with conn:
        conn.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))


# ---- Conversations ----

def make_conversation_id(user_a, user_b):
    """Build an id such as conv_alice_bob.

    "_" separates the two names, so a "_" inside a name is escaped as "-".
    Without this, (a_b, c) and (a, b_c) would both become conv_a_b_c.
    It is only safe because registration does not allow "-" in usernames.
    """
    first, second = sorted([user_a, user_b])
    return "conv_{}_{}".format(first.replace("_", "-"), second.replace("_", "-"))


def get_or_create_conversation(conn, me, peer):
    first, second = sorted([me, peer])
    conversation_id = make_conversation_id(first, second)
    with conn:
        conn.execute(
            "INSERT INTO conversations (id, user_a, user_b) VALUES (?, ?, ?)"
            " ON CONFLICT (user_a, user_b) DO NOTHING",
            (conversation_id, first, second),
        )
    return get_conversation(conn, conversation_id)


def get_conversation(conn, conversation_id):
    return conn.execute(
        "SELECT * FROM conversations WHERE id = ?", (conversation_id,)
    ).fetchone()


# ---- Events (handshakes and encrypted packets) ----

def add_event(conn, conversation_id, event_type, from_user, to_user, body, step=None):
    """Store one event and return its event_id."""
    with conn:
        cursor = conn.execute(
            "INSERT INTO events (conversation_id, type, from_user, to_user, step, body)"
            " VALUES (?, ?, ?, ?, ?, ?)",
            (conversation_id, event_type, from_user, to_user, step, json.dumps(body)),
        )
    return cursor.lastrowid


def get_events_for(conn, username, after_id):
    """Events addressed to this user that are newer than after_id."""
    return conn.execute(
        "SELECT * FROM events WHERE to_user = ? AND event_id > ? ORDER BY event_id",
        (username, after_id),
    ).fetchall()


def get_messages(conn, conversation_id):
    return conn.execute(
        "SELECT event_id, body FROM events"
        " WHERE conversation_id = ? AND type = 'message' ORDER BY event_id",
        (conversation_id,),
    ).fetchall()
