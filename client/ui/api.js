// client/ui/api.js
// HTTP client for the SecureChat server (docs/contract.md section 3).
//
// - The session token lives ONLY in this module's memory (never cookies or
//   localStorage), so reloading the tab always starts a fresh session.
// - Mock mode: open the page with "?mock" in the URL (e.g. index.html?mock)
//   and every request is answered by a tiny fake server that runs in the
//   browser. Its data is shared between tabs of the same browser, so Alice
//   and Bob can chat in two tabs without the real Python server.

export const IS_MOCK_SERVER = new URLSearchParams(location.search).has('mock');

let token = null;

export function setToken(newToken) {
  token = newToken;
}

export function clearToken() {
  token = null;
}

// Error thrown for any non-2xx response. `status` is the HTTP status code.
export class ApiError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

async function request(method, path, body) {
  if (IS_MOCK_SERVER) {
    const { status, data } = await mockRequest(method, path, body, token);
    if (status >= 400) throw new ApiError(status, data.error || `HTTP ${status}`);
    return data;
  }

  const headers = { 'Content-Type': 'application/json' };
  if (token) headers['Authorization'] = `Bearer ${token}`;

  let response;
  try {
    response = await fetch(path, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch (networkError) {
    throw new ApiError(0, 'Cannot reach the server. Is it running on http://localhost:8000 ?');
  }

  let data = {};
  try {
    data = await response.json();
  } catch {
    // Empty or non-JSON body: keep {}.
  }

  if (!response.ok) {
    const message = data.error || data.detail || data.message || `HTTP ${response.status}`;
    throw new ApiError(response.status, typeof message === 'string' ? message : JSON.stringify(message));
  }
  return data;
}

const enc = encodeURIComponent;

// ---- Section 3.1: auth & users ----
export const register = (username, password) =>
  request('POST', '/api/register', { username, password });

export const login = (username, password) =>
  request('POST', '/api/login', { username, password });

export const logout = () => request('POST', '/api/logout');

export const uploadIdentityKey = (identityPubBase64) =>
  request('POST', '/api/keys/identity', { identity_pub: identityPubBase64 });

export const listUsers = () => request('GET', '/api/users');

export const getUserKey = (username) => request('GET', `/api/users/${enc(username)}/key`);

// ---- Section 3.2: conversations, handshake relay, messages, events ----
export const openConversation = (peerUsername) =>
  request('POST', '/api/conversations', { peer_username: peerUsername });

export const sendHandshake = (conversationId, step, payload) =>
  request('POST', `/api/conversations/${enc(conversationId)}/handshake`, { step, payload });

export const sendMessage = (conversationId, packet) =>
  request('POST', `/api/conversations/${enc(conversationId)}/messages`, { packet });

export const getMessages = (conversationId) =>
  request('GET', `/api/conversations/${enc(conversationId)}/messages`);

export const getEvents = (afterId) => request('GET', `/api/events?after_id=${Number(afterId) || 0}`);

// =====================================================================
// MOCK SERVER (only used with ?mock). Not secure, only for clicking
// through the UI before the real server exists. Data is kept in
// localStorage so two tabs can talk to each other.
// =====================================================================

const MOCK_DB_KEY = 'securechat-mock-db';

function loadDb() {
  const raw = localStorage.getItem(MOCK_DB_KEY);
  if (raw) return JSON.parse(raw);
  return { users: {}, tokens: {}, conversations: {}, events: [], nextEventId: 1 };
}

function saveDb(db) {
  localStorage.setItem(MOCK_DB_KEY, JSON.stringify(db));
}

async function sha256Hex(text) {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

function randomHex(bytes) {
  return [...crypto.getRandomValues(new Uint8Array(bytes))]
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

async function mockRequest(method, fullPath, body, authToken) {
  await new Promise((r) => setTimeout(r, 50)); // feel a bit like a network
  const db = loadDb();
  const [path, query = ''] = fullPath.split('?');
  const parts = path.split('/').filter(Boolean).map(decodeURIComponent); // ["api", ...]
  const ok = (data, status = 200) => ({ status, data });
  const fail = (status, error) => ({ status, data: { error } });

  // Public routes
  if (method === 'POST' && path === '/api/register') {
    const username = (body?.username || '').trim();
    const password = body?.password || '';
    if (!username || !password) return fail(400, 'Username and password are required.');
    if (db.users[username]) return fail(409, 'Username already exists.');
    const salt = randomHex(16);
    db.users[username] = { salt, hash: await sha256Hex(salt + password), identity_pub: null };
    saveDb(db);
    return ok({ username }, 201);
  }

  if (method === 'POST' && path === '/api/login') {
    const user = db.users[body?.username];
    if (!user || (await sha256Hex(user.salt + (body?.password || ''))) !== user.hash) {
      return fail(401, 'Invalid username or password.');
    }
    const newToken = randomHex(32);
    db.tokens[newToken] = body.username;
    saveDb(db);
    return ok({ token: newToken, username: body.username });
  }

  // Everything else needs a valid token
  const me = db.tokens[authToken];
  if (!me) return fail(401, 'Not logged in.');

  if (method === 'POST' && path === '/api/logout') {
    delete db.tokens[authToken];
    saveDb(db);
    return ok({ ok: true });
  }

  if (method === 'POST' && path === '/api/keys/identity') {
    db.users[me].identity_pub = body?.identity_pub || null;
    saveDb(db);
    return ok({ ok: true });
  }

  if (method === 'GET' && path === '/api/users') {
    const users = Object.keys(db.users)
      .filter((name) => name !== me)
      .map((name) => ({ username: name, identity_pub: db.users[name].identity_pub }));
    return ok({ users });
  }

  if (method === 'GET' && parts[1] === 'users' && parts[3] === 'key') {
    const user = db.users[parts[2]];
    if (!user) return fail(404, 'User not found.');
    return ok({ username: parts[2], identity_pub: user.identity_pub });
  }

  if (method === 'POST' && path === '/api/conversations') {
    const peer = body?.peer_username;
    if (peer === me) return fail(400, 'Cannot chat with yourself.');
    if (!db.users[peer]) return fail(404, 'User not found.');
    const participants = [me, peer].sort();
    const id = `conv_${participants[0]}_${participants[1]}`;
    db.conversations[id] = { participants };
    saveDb(db);
    return ok({ conversation_id: id, participants });
  }

  if (parts[1] === 'conversations' && parts.length === 4) {
    const conv = db.conversations[parts[2]];
    if (!conv || !conv.participants.includes(me)) return fail(403, 'Forbidden.');
    const other = conv.participants.find((p) => p !== me);

    if (method === 'POST' && parts[3] === 'handshake') {
      const event = {
        event_id: db.nextEventId++,
        type: 'handshake',
        conversation_id: parts[2],
        from_user: me, // stamped from the token, like the real server
        to_user: other,
        step: body?.step,
        payload: body?.payload,
      };
      db.events.push(event);
      saveDb(db);
      return ok({ event_id: event.event_id }, 201);
    }

    if (method === 'POST' && parts[3] === 'messages') {
      if (body?.packet?.sender !== me) return fail(403, 'Packet sender does not match logged-in user.');
      const event = {
        event_id: db.nextEventId++,
        type: 'message',
        conversation_id: parts[2],
        from_user: me,
        to_user: other,
        packet: body.packet,
      };
      db.events.push(event);
      saveDb(db);
      return ok({ event_id: event.event_id }, 201);
    }

    if (method === 'GET' && parts[3] === 'messages') {
      const messages = db.events
        .filter((e) => e.type === 'message' && e.conversation_id === parts[2])
        .map((e) => ({ event_id: e.event_id, packet: e.packet }));
      return ok({ messages });
    }
  }

  if (method === 'GET' && path === '/api/events') {
    const afterId = Number(new URLSearchParams(query).get('after_id')) || 0;
    const events = db.events
      .filter((e) => e.to_user === me && e.event_id > afterId)
      .map(({ to_user, ...rest }) => rest);
    return ok({ events });
  }

  return fail(404, `Mock server: no route for ${method} ${path}`);
}
