"""SecureChat server: the HTTP API and the static client files.

Run from the repository root:
    python server/app.py
Then open http://localhost:8000

The server only passes on public keys, handshake messages and encrypted
packets. It has no message keys, so it cannot read messages or notice that a
packet was tampered with or replayed. The receiving client checks that.
"""

import base64
import binascii
import json
import logging
import mimetypes
from pathlib import Path

from flask import Flask, abort, g, jsonify, request, send_from_directory
from werkzeug.exceptions import HTTPException

import auth
import db

SERVER_DIR = Path(__file__).resolve().parent
CLIENT_DIR = SERVER_DIR.parent / "client"

# Browsers refuse to run JavaScript modules sent with the wrong type, and some
# Windows installations have the wrong type for .js in their settings.
mimetypes.add_type("text/javascript", ".js")

app = Flask(__name__, static_folder=None)
app.config["DATABASE"] = str(SERVER_DIR / "securechat.db")
app.config["MAX_CONTENT_LENGTH"] = 64 * 1024  # larger requests get 413

login_limiter = auth.LoginLimiter()

# The exact fields from the contract. Anything else is refused, so a faulty
# client cannot make us store an extra field such as "plaintext".
HANDSHAKE_FIELDS = {
    1: {
        "protocol_version": str, "algorithms": str, "session_id": str,
        "initiator_id": str, "responder_id": str,
        "initiator_ek_pub": str, "initiator_nonce": str,
    },
    2: {
        "session_id": str, "responder_ek_pub": str, "responder_nonce": str,
        "responder_sig": str, "responder_kc": str,
    },
    3: {"session_id": str, "initiator_sig": str, "initiator_kc": str},
}
PACKET_FIELDS = {
    "conversation_id": str, "session_id": str, "sender": str, "receiver": str,
    "dh_pub": str, "msg_num": int, "prev_chain_len": int,
    "nonce": str, "ciphertext": str,
}


# ---- Database connection: opened when a request needs it, then closed ----

def get_conn():
    if "conn" not in g:  # g is Flask's storage for the current request only
        g.conn = db.connect(app.config["DATABASE"])
    return g.conn


@app.teardown_appcontext
def close_conn(_error):
    conn = g.pop("conn", None)
    if conn is not None:
        conn.close()


# ---- Checks shared by the routes ----

# Every route needs a login unless its function is named here. A forgotten
# route is therefore locked, not open.
PUBLIC_ROUTES = {"home", "ui_file", "crypto_file", "register", "login"}


@app.before_request
def require_login():
    """Find the acting user from the token. Routes must only ever use g.me."""
    if request.endpoint is None or request.endpoint in PUBLIC_ROUTES:
        return  # endpoint None means no such route; Flask answers 404 or 405

    scheme, _, token = request.headers.get("Authorization", "").partition(" ")
    me = auth.get_current_user(get_conn(), token) if scheme == "Bearer" else None
    if me is None:
        abort(401, "Not logged in.")
    g.me = me
    g.token = token


def require_membership(conversation_id):
    """Return the other participant, or stop with 403.

    A conversation that does not exist gets the same answer as somebody else's.
    The id contains both usernames, so a 404 would reveal who talks to whom.
    """
    conversation = db.get_conversation(get_conn(), conversation_id)
    if conversation is None or g.me not in (conversation["user_a"], conversation["user_b"]):
        abort(403, "You are not part of this conversation.")
    if g.me == conversation["user_a"]:
        return conversation["user_b"]
    return conversation["user_a"]


def read_json():
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        abort(400, "The request body must be a JSON object.")
    return body


def require_fields(data, fields, name):
    """Stop with 400 unless data has exactly these fields with these types."""
    # type(...) is used because isinstance(True, int) is True in Python.
    if (not isinstance(data, dict)
            or data.keys() != fields.keys()
            or any(type(data[key]) is not kind for key, kind in fields.items())):
        abort(400, f"The {name} does not have the expected fields.")


@app.errorhandler(HTTPException)
def json_error(err):
    return jsonify(error=err.description), err.code


# ---- Accounts and public keys ----

@app.post("/api/register")
def register():
    body = read_json()
    username, password = body.get("username"), body.get("password")
    if not auth.is_valid_username(username):
        abort(400, "Usernames must be 1-32 characters: lowercase letters, digits or _.")
    if not auth.is_valid_password(password):
        abort(400, f"Passwords must be {auth.MIN_PASSWORD_LENGTH}-"
                   f"{auth.MAX_PASSWORD_LENGTH} characters.")
    if not auth.register(get_conn(), username, password):
        abort(409, "Username already exists.")
    return jsonify(username=username), 201


@app.post("/api/login")
def login():
    body = read_json()
    username = body.get("username")
    try:
        token = auth.login(get_conn(), login_limiter, username,
                           body.get("password"), request.remote_addr)
    except auth.RateLimited:
        abort(429, "Too many failed logins. Try again in a minute.")
    if token is None:
        abort(401, "Invalid username or password.")
    return jsonify(token=token, username=username)


@app.post("/api/logout")
def logout():
    auth.logout(get_conn(), g.token)
    return jsonify(ok=True)


@app.post("/api/keys/identity")
def upload_identity_key():
    identity_pub = read_json().get("identity_pub")
    try:
        key = base64.b64decode(identity_pub, validate=True)
    except (TypeError, ValueError, binascii.Error):
        key = b""
    if len(key) != 32:
        abort(400, "identity_pub must be 32 bytes in Base64.")
    db.set_identity_key(get_conn(), g.me, identity_pub)
    return jsonify(ok=True)


@app.get("/api/users")
def list_users():
    return jsonify(users=[dict(row) for row in db.list_other_users(get_conn(), g.me)])


@app.get("/api/users/<username>/key")
def get_user_key(username):
    user = db.get_user(get_conn(), username)
    if user is None:
        abort(404, "User not found.")
    return jsonify(username=user["username"], identity_pub=user["identity_pub"])


# ---- Conversations and the encrypted relay ----

@app.post("/api/conversations")
def open_conversation():
    peer = read_json().get("peer_username")
    if peer == g.me:
        abort(400, "You cannot chat with yourself.")
    if not auth.is_valid_username(peer) or db.get_user(get_conn(), peer) is None:
        abort(404, "User not found.")
    row = db.get_or_create_conversation(get_conn(), g.me, peer)
    return jsonify(conversation_id=row["id"], participants=[row["user_a"], row["user_b"]])


@app.post("/api/conversations/<conversation_id>/handshake")
def send_handshake(conversation_id):
    peer = require_membership(conversation_id)
    body = read_json()
    step, payload = body.get("step"), body.get("payload")
    if type(step) is not int or step not in HANDSHAKE_FIELDS:
        abort(400, "step must be 1, 2 or 3.")
    require_fields(payload, HANDSHAKE_FIELDS[step], "handshake payload")
    event_id = db.add_event(get_conn(), conversation_id, "handshake", g.me, peer, payload, step)
    return jsonify(event_id=event_id), 201


@app.post("/api/conversations/<conversation_id>/messages")
def send_message(conversation_id):
    peer = require_membership(conversation_id)
    packet = read_json().get("packet")
    require_fields(packet, PACKET_FIELDS, "packet")
    if packet["sender"] != g.me:
        abort(403, "The packet's sender is not the logged-in user.")
    event_id = db.add_event(get_conn(), conversation_id, "message", g.me, peer, packet)
    return jsonify(event_id=event_id), 201


@app.get("/api/conversations/<conversation_id>/messages")
def get_messages(conversation_id):
    require_membership(conversation_id)
    rows = db.get_messages(get_conn(), conversation_id)
    return jsonify(messages=[
        {"event_id": row["event_id"], "packet": json.loads(row["body"])} for row in rows
    ])


@app.get("/api/events")
def get_events():
    after_id = request.args.get("after_id", "0")
    if not after_id.isdecimal() or len(after_id) > 15:
        abort(400, "after_id must be a non-negative whole number.")

    events = []
    # The query filters on to_user, so users only ever get their own events.
    for row in db.get_events_for(get_conn(), g.me, int(after_id)):
        event = {
            "event_id": row["event_id"],
            "type": row["type"],
            "conversation_id": row["conversation_id"],
            "from_user": row["from_user"],
        }
        if row["type"] == "handshake":
            event["step"] = row["step"]
            event["payload"] = json.loads(row["body"])
        else:
            event["packet"] = json.loads(row["body"])
        events.append(event)
    return jsonify(events=events)


# ---- Client files ----
# Only these two folders are public. send_from_directory refuses paths such as
# "../server/securechat.db" that try to leave them.

@app.get("/")
def home():
    return send_from_directory(CLIENT_DIR / "ui", "index.html")


@app.get("/ui/<path:filename>")
def ui_file(filename):
    return send_from_directory(CLIENT_DIR / "ui", filename)


@app.get("/crypto/<path:filename>")
def crypto_file(filename):
    return send_from_directory(CLIENT_DIR / "crypto", filename)


if __name__ == "__main__":
    # Flask logs each request's address and result, never its body or headers.
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        handlers=[
            logging.StreamHandler(),
            logging.FileHandler(SERVER_DIR / "securechat.log", encoding="utf-8"),
        ],
    )
    db.init_db(app.config["DATABASE"])
    # 127.0.0.1: only this computer can connect. Debug mode stays off because
    # its error page would let a visitor run code on the server.
    app.run(host="127.0.0.1", port=8000, debug=False)
