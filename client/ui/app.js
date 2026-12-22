// client/ui/app.js
// Connects the page (index.html) <-> server API (api.js) <-> CryptoClient.
// All encryption/decryption happens inside CryptoClient in this browser tab;
// the server only ever sees public keys, handshake messages and ciphertext.

import * as api from './api.js';

// ==== ONE-LINE SWITCH ====================================================
// true  = fake crypto from ./mockCrypto.js (for building/testing the UI)
// false = Member 2's real crypto from ../crypto/index.js
const USE_MOCK_CRYPTO = false;
// ========================================================================

const { CryptoClient } = await import(USE_MOCK_CRYPTO ? './mockCrypto.js' : '../crypto/index.js');

const POLL_INTERVAL_MS = 1000;
const USER_REFRESH_EVERY_N_POLLS = 5;

// Friendly text for every standard error code (contract section 6).
const ERROR_TEXT = {
  ERR_UNVERIFIED_PEER: "You must verify this contact's fingerprint before starting a secure session.",
  ERR_IDENTITY_KEY_CHANGED:
    "This contact's identity key CHANGED since you verified it. Someone may be impersonating them. The secure session was stopped. Compare fingerprints again before re-verifying.",
  ERR_INVALID_HANDSHAKE:
    'Invalid handshake message (bad public key, wrong session or identity, duplicate or stale step). The handshake was stopped.',
  ERR_INVALID_SIGNATURE: 'Handshake signature check FAILED. The other side could not prove its identity.',
  ERR_KEY_CONFIRMATION_FAILED: 'Key confirmation FAILED. The two sides did not derive the same keys.',
  ERR_WRONG_SESSION: 'A message that does not belong to the current secure session was rejected.',
  ERR_REPLAY: 'A REPLAYED message (one that was already received) was rejected.',
  ERR_OUT_OF_ORDER: 'A message arrived out of order (an earlier message is missing) and was rejected.',
  ERR_AUTH_FAILED: 'A TAMPERED message was rejected: decryption/authentication failed.',
};

// ------------------------------------------------------------------------
// State. Everything lives in memory only, so reload = fresh session.
// ------------------------------------------------------------------------
function freshState() {
  return {
    username: null,
    crypto: null,
    myFingerprint: null,
    users: [], // [{ username, identity_pub }]
    peers: {}, // name -> per-peer UI state (see peerState)
    selectedPeer: null,
    lastEventId: 0,
    pollCount: 0,
    pollTimer: null,
  };
}

let state = freshState();
let sessionGen = 0; // bumped on logout so old async work stops touching the UI

function peerState(name) {
  if (!state.peers[name]) {
    state.peers[name] = {
      conversationId: null,
      identityPub: null, // last key seen from the server
      fingerprint: null,
      keyChanged: false,
      handshake: 'none', // none | waiting | established | failed
      pendingStep1: null, // step 1 received before we verified them
      messages: [], // { kind: 'mine'|'theirs'|'system'|'error', text, ratchet }
      unread: 0,
      lastPacket: null, // last packet we sent in this session (for the replay demo)
      demoBusy: false, // true while a demo attack is being sent
      waitForFirst: false, // true for the responder until the initiator's first message arrives
      queue: Promise.resolve(), // see runInOrder
    };
  }
  return state.peers[name];
}

// Runs crypto work for one peer strictly one task at a time. The real ratchet
// is async: two overlapping calls would use the same message number and key.
function runInOrder(name, task) {
  const gen = sessionGen;
  const p = peerState(name);
  const result = p.queue.then(() => (gen === sessionGen ? task() : undefined));
  p.queue = result.catch(() => {}); // a failed task must not block the next one
  return result;
}

// ------------------------------------------------------------------------
// Small DOM helpers. Only textContent is used for user data (no innerHTML),
// so a malicious username or message cannot inject HTML/JS.
// ------------------------------------------------------------------------
const $ = (id) => document.getElementById(id);

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

// ------------------------------------------------------------------------
// Banners
// ------------------------------------------------------------------------
function showBanner(kind, title, detail) {
  const banner = el('div', `banner ${kind}`);
  banner.setAttribute('role', kind === 'error' ? 'alert' : 'status');
  const text = el('div', 'text');
  text.append(el('span', 'code', title));
  if (detail) text.append(el('span', 'detail', detail));
  const close = el('button', '', '×');
  close.type = 'button';
  close.title = 'Dismiss';
  close.addEventListener('click', () => banner.remove());
  banner.append(text, close);
  $('banners').prepend(banner);

  const all = $('banners').children;
  while (all.length > 6) all[all.length - 1].remove();
  if (kind === 'info') setTimeout(() => banner.remove(), 5000);
}

const showInfo = (message) => showBanner('info', message);

// Shows a red banner for any error. `context` says what we were doing.
function showError(err, context) {
  if (err?.shown) return;
  if (err?.code && err.code.startsWith('ERR_')) {
    const explanation = ERROR_TEXT[err.code] || err.message;
    showBanner('error', `${err.code}${context ? ` (${context})` : ''}`, `${explanation}${err.message && err.message !== explanation ? ` Details: ${err.message}` : ''}`);
  } else if (err instanceof api.ApiError) {
    showBanner('error', `Server error ${err.status || ''}${context ? ` (${context})` : ''}`, err.message);
  } else {
    showBanner('error', context ? `Error (${context})` : 'Error', err?.message || String(err));
  }
}

// ------------------------------------------------------------------------
// Rendering
// ------------------------------------------------------------------------
function render() {
  const loggedIn = Boolean(state.username);
  $('auth-view').hidden = loggedIn;
  $('chat-view').hidden = !loggedIn;
  $('me-box').hidden = !loggedIn;
  if (!loggedIn) return;

  $('me-name').textContent = state.username;
  $('me-fp').textContent = state.myFingerprint || '';
  renderUserList();
  renderPeerPanel();
}

function badgeFor(name) {
  const p = peerState(name);
  if (p.keyChanged) return { cls: 'changed', text: 'Key changed!' };
  if (!p.identityPub) return { cls: 'nokey', text: 'No key' };
  return state.crypto.getPeerStatus(name).verified
    ? { cls: 'verified', text: 'Verified' }
    : { cls: 'unverified', text: 'Unverified' };
}

function renderUserList() {
  const list = $('user-list');
  list.replaceChildren();
  if (state.users.length === 0) {
    list.append(el('li', 'offline', 'No other users yet.'));
    return;
  }
  for (const user of state.users) {
    const p = peerState(user.username);
    const li = el('li', user.username === state.selectedPeer ? 'selected' : '');
    li.append(el('span', 'name', user.username));
    if (p.unread > 0) li.append(el('span', 'unread', String(p.unread)));
    const badge = badgeFor(user.username);
    li.append(el('span', `badge ${badge.cls}`, badge.text));
    li.addEventListener('click', () => selectPeer(user.username));
    list.append(li);
  }
}

function renderPeerPanel() {
  const name = state.selectedPeer;
  $('no-peer').hidden = Boolean(name);
  $('peer-panel').hidden = !name;
  if (!name) return;

  const p = peerState(name);
  const status = state.crypto.getPeerStatus(name);
  const established = status.sessionEstablished;

  $('peer-name').textContent = name;
  const badge = badgeFor(name);
  $('peer-badge').className = `badge ${badge.cls}`;
  $('peer-badge').textContent = badge.text;

  $('peer-fp').textContent = p.fingerprint || '(this user has not logged in yet, so there is no key to show)';
  $('verify-btn').hidden = status.verified || !p.identityPub;

  const sessionEl = $('session-status');
  if (established) {
    sessionEl.className = 'session-status ok';
    sessionEl.textContent = 'Secure session established';
  } else if (p.handshake === 'waiting') {
    sessionEl.className = 'session-status';
    sessionEl.textContent = 'Handshake in progress…';
  } else if (p.handshake === 'failed') {
    sessionEl.className = 'session-status bad';
    sessionEl.textContent = 'Handshake failed / session stopped';
  } else {
    sessionEl.className = 'session-status';
    sessionEl.textContent = 'No secure session';
  }

  const hsBtn = $('handshake-btn');
  hsBtn.hidden = established;
  hsBtn.disabled = !status.verified || p.handshake === 'waiting';
  hsBtn.textContent = p.handshake === 'failed' ? 'Restart secure session' : 'Start secure session';
  let hint = '';
  if (!established) {
    if (!p.identityPub) hint = 'They need to log in first.';
    else if (p.pendingStep1) hint = `${name} wants to start a secure session. Verify their fingerprint to accept.`;
    else if (!status.verified) hint = 'Verify their fingerprint first.';
    else if (p.handshake === 'waiting') hint = 'Waiting for the other side…';
  } else if (p.waitForFirst) {
    hint = `${name} started this session, so ${name} must send the first message.`;
  }
  $('handshake-hint').textContent = hint;

  const canSend = established && !p.waitForFirst;
  $('message-input').disabled = !canSend;
  $('send-btn').disabled = !canSend || p.demoBusy;
  $('tamper-btn').disabled = !canSend || p.demoBusy;
  $('replay-btn').disabled = !established || p.demoBusy || !p.lastPacket;
  $('export-btn').disabled = !established;

  renderMessages(p);
}

function renderMessages(p) {
  const list = $('messages');
  const nearBottom = list.scrollHeight - list.scrollTop - list.clientHeight < 40;
  list.replaceChildren();
  for (const m of p.messages) {
    if (m.kind === 'system' || m.kind === 'error') {
      list.append(el('li', `msg system${m.kind === 'error' ? ' error' : ''}`, m.text));
      continue;
    }
    const li = el('li', `msg ${m.kind === 'mine' ? 'mine' : ''}`, m.text);
    const meta = el('span', 'meta', m.time);
    if (m.ratchet) {
      meta.append(' · ');
      meta.append(el('span', 'ratchet', 'DH ratchet step'));
    }
    li.append(meta);
    list.append(li);
  }
  if (nearBottom) list.scrollTop = list.scrollHeight;
}

function addChatLine(peer, kind, text, ratchet = false) {
  const p = peerState(peer);
  p.messages.push({ kind, text, ratchet, time: new Date().toLocaleTimeString() });
  if (peer !== state.selectedPeer && kind === 'theirs') p.unread += 1;
}

// ------------------------------------------------------------------------
// Login / register / logout
// ------------------------------------------------------------------------
async function onRegister(event) {
  event.preventDefault();
  const form = event.target;
  const username = form.username.value.trim();
  try {
    await api.register(username, form.password.value);
    form.reset();
    $('login-form').username.value = username;
    showInfo(`Account "${username}" created. Now log in.`);
  } catch (err) {
    showError(err, 'register');
  }
}

async function onLogin(event) {
  event.preventDefault();
  const form = event.target;
  const button = form.querySelector('button');
  button.disabled = true;
  try {
    const { token, username } = await api.login(form.username.value.trim(), form.password.value);
    api.setToken(token);
    form.reset();

    // Fresh in-memory identity key pair for this session; upload the public half.
    const crypto = new CryptoClient(username);
    const identity = await crypto.initIdentity();
    await api.uploadIdentityKey(identity.identityPubBase64);

    // Skip events from earlier sessions: they were made for old keys.
    const { events } = await api.getEvents(0);
    const lastEventId = events.reduce((max, e) => Math.max(max, e.event_id), 0);

    sessionGen += 1;
    state = freshState();
    state.username = username;
    state.crypto = crypto;
    state.myFingerprint = identity.fingerprint;
    state.lastEventId = lastEventId;

    await refreshUsers();
    render();
    startPolling();
  } catch (err) {
    api.clearToken();
    showError(err, 'login');
  } finally {
    button.disabled = false;
  }
}

async function onLogout() {
  try {
    await api.logout();
  } catch {
    // Even if the server call fails we still wipe everything locally.
  }
  resetSession();
  showInfo('Logged out. All keys and messages in this tab were erased.');
}

// Drops every key, session and message from memory.
function resetSession() {
  sessionGen += 1;
  clearTimeout(state.pollTimer);
  api.clearToken();
  state = freshState();
  $('banners').replaceChildren();
  render();
}

function handleAuthExpired() {
  resetSession();
  showBanner('error', 'Session expired', 'The server rejected your login token. Please log in again.');
}

// ------------------------------------------------------------------------
// Users & peer keys
// ------------------------------------------------------------------------
async function refreshUsers() {
  const gen = sessionGen;
  const { users } = await api.listUsers();
  if (gen !== sessionGen) return;
  state.users = users.sort((a, b) => a.username.localeCompare(b.username));
  for (const user of users) {
    const p = peerState(user.username);
    if (user.identity_pub && user.identity_pub !== p.identityPub) {
      await observePeerKey(user.username, user.identity_pub);
    }
  }
}

// Fetches the newest key for one peer from the server.
async function refreshPeerKey(name) {
  const { identity_pub } = await api.getUserKey(name);
  if (identity_pub) await observePeerKey(name, identity_pub, true);
  return identity_pub;
}

// Tells CryptoClient about a key the server gave us. If it differs from a
// verified key, CryptoClient throws ERR_IDENTITY_KEY_CHANGED.
async function observePeerKey(name, identityPub, rethrow = false) {
  const p = peerState(name);
  const isNewKey = identityPub !== p.identityPub;
  p.identityPub = identityPub;
  p.fingerprint = await state.crypto.computeFingerprint(identityPub);
  try {
    state.crypto.setObservedPeerKey(name, identityPub);
  } catch (err) {
    if (err.code === 'ERR_IDENTITY_KEY_CHANGED') {
      p.keyChanged = true;
      p.handshake = 'failed';
      p.pendingStep1 = null;
      if (isNewKey) {
        addChatLine(name, 'error', `${name}'s identity key changed. Session stopped.`);
        showError(err, name);
        err.shown = true; // so callers don't show the same banner twice
      }
    }
    if (rethrow) throw err;
    if (err.code !== 'ERR_IDENTITY_KEY_CHANGED') showError(err, name);
  }
}

async function ensureConversation(name) {
  const p = peerState(name);
  if (!p.conversationId) {
    const { conversation_id } = await api.openConversation(name);
    p.conversationId = conversation_id;
  }
  return p.conversationId;
}

async function selectPeer(name) {
  state.selectedPeer = name;
  peerState(name).unread = 0;
  render();
  try {
    await ensureConversation(name);
    await refreshPeerKey(name);
  } catch (err) {
    reportError(err, name);
  }
  render();
}

async function onVerify() {
  const name = state.selectedPeer;
  const p = peerState(name);
  const key = p.identityPub;
  if (!key) return;
  try {
    await state.crypto.verifyPeer(name, key);
    // If a newer key arrived meanwhile, this reports the change again.
    if (p.identityPub !== key) state.crypto.setObservedPeerKey(name, p.identityPub);
    p.keyChanged = false;
    if (p.handshake === 'failed') p.handshake = 'none';
    addChatLine(name, 'system', `You verified ${name}'s fingerprint.`);
    showInfo(`${name} is now verified.`);
  } catch (err) {
    showError(err, `verify ${name}`);
  }
  render();
  // If they already sent us step 1, answer it now.
  if (p.pendingStep1) {
    const payload = p.pendingStep1;
    p.pendingStep1 = null;
    runInOrder(name, () => respondToStep1(name, payload)).finally(render);
  }
}

// ------------------------------------------------------------------------
// Handshake (contract section 4) – live 3-step routing
// ------------------------------------------------------------------------
function onStartHandshake() {
  const name = state.selectedPeer;
  return runInOrder(name, () => startHandshakeWith(name));
}

async function startHandshakeWith(name) {
  const p = peerState(name);
  try {
    const conversationId = await ensureConversation(name);
    await refreshPeerKey(name); // stops here if their key changed
    const out = await state.crypto.startHandshake(conversationId, name);
    await api.sendHandshake(conversationId, out.step, out.payload);
    p.handshake = 'waiting';
    addChatLine(name, 'system', 'Handshake step 1 sent. Waiting for reply…');
  } catch (err) {
    p.handshake = 'failed';
    reportError(err, `handshake with ${name}`);
  }
  render();
}

async function respondToStep1(name, payload) {
  const p = peerState(name);
  try {
    const out = await state.crypto.handleHandshakeStep1(p.conversationId, name, payload);
    await api.sendHandshake(p.conversationId, out.step, out.payload);
    p.handshake = 'waiting';
    addChatLine(name, 'system', 'Handshake step 1 received, step 2 sent.');
  } catch (err) {
    p.handshake = 'failed';
    reportError(err, `handshake step 1 from ${name}`);
  }
}

async function onHandshakeEvent(name, step, payload) {
  const p = peerState(name);
  try {
    if (step === 1) {
      await refreshPeerKey(name);
      if (!state.crypto.getPeerStatus(name).verified) {
        p.pendingStep1 = payload;
        addChatLine(name, 'system', `${name} wants to start a secure session. Verify their fingerprint to continue.`);
        showInfo(`${name} wants to start a secure session. Open their chat and verify their fingerprint.`);
        return;
      }
      await respondToStep1(name, payload);
    } else if (step === 2) {
      await refreshPeerKey(name);
      const out = await state.crypto.handleHandshakeStep2(p.conversationId, name, payload);
      await api.sendHandshake(p.conversationId, out.step, out.payload);
      p.handshake = 'established';
      p.lastPacket = null;
      p.waitForFirst = false;
      addChatLine(name, 'system', 'Handshake step 2 received and checked, step 3 sent. Secure session established.');
      showInfo(`Secure session with ${name} established.`);
    } else if (step === 3) {
      await state.crypto.handleHandshakeStep3(p.conversationId, name, payload);
      p.handshake = 'established';
      p.lastPacket = null;
      p.waitForFirst = true;
      addChatLine(name, 'system', 'Handshake step 3 received and checked. Secure session established.');
      showInfo(`Secure session with ${name} established.`);
    } else {
      throw Object.assign(new Error(`Unknown handshake step ${step}`), { code: 'ERR_INVALID_HANDSHAKE' });
    }
  } catch (err) {
    p.handshake = 'failed';
    reportError(err, `handshake step ${step} from ${name}`);
  }
}

// ------------------------------------------------------------------------
// Messages (contract section 5)
// ------------------------------------------------------------------------
async function onSend(event) {
  event.preventDefault();
  const name = state.selectedPeer;
  const input = $('message-input');
  const text = input.value;
  if (!name || !text.trim()) return;
  const p = peerState(name);
  if (p.demoBusy) return;
  input.value = ''; // cleared at once, so pressing Enter twice sends it only once
  try {
    await runInOrder(name, async () => {
      const packet = await state.crypto.encryptMessage(p.conversationId, name, text);
      await api.sendMessage(p.conversationId, packet);
      p.lastPacket = packet;
      addChatLine(name, 'mine', text);
    });
  } catch (err) {
    if (!input.value && state.selectedPeer === name) input.value = text;
    reportError(err, `send to ${name}`);
  }
  render();
  input.focus();
}

async function onMessageEvent(name, packet) {
  const p = peerState(name);
  try {
    const { plaintext, dhRatchetStepped } = await state.crypto.decryptMessage(p.conversationId, name, packet);
    p.waitForFirst = false;
    addChatLine(name, 'theirs', plaintext, dhRatchetStepped);
  } catch (err) {
    if (err.code) addChatLine(name, 'error', `Rejected a message from ${name} (${err.code}).`);
    reportError(err, `message from ${name}`);
  }
}

// ------------------------------------------------------------------------
// Security demo tools: tampering, replay, key state export
//
// These act like an attacker on the network: they only change or resend
// packets. The checks that reject them are in CryptoClient on the other side.
// ------------------------------------------------------------------------

// Flips one bit in the first byte of a Base64 value.
function flipBit(base64) {
  const bytes = Uint8Array.from(atob(base64), (c) => c.charCodeAt(0));
  bytes[0] ^= 1;
  return btoa(String.fromCharCode(...bytes));
}

function tamperPacket(packet, field) {
  const changed = field === 'prev_chain_len' ? packet[field] + 1 : flipBit(packet[field]);
  return { ...packet, [field]: changed };
}

// Runs one demo attack with sending blocked, so packets keep their order.
async function runDemo(context, attack) {
  const name = state.selectedPeer;
  const p = peerState(name);
  if (p.demoBusy) return;
  p.demoBusy = true;
  render();
  try {
    await runInOrder(name, () => attack(name, p));
  } catch (err) {
    reportError(err, `${context} ${name}`);
  } finally {
    p.demoBusy = false;
    render();
  }
}

// The changed copy goes first and the real packet second. This also shows
// state integrity: a forged packet must not break the next valid one.
const onTamper = () =>
  runDemo('tamper demo with', async (name, p) => {
    const input = $('message-input');
    const text = input.value.trim() ? input.value : 'Tamper test message';
    const field = $('tamper-field').value;
    const packet = await state.crypto.encryptMessage(p.conversationId, name, text);
    await api.sendMessage(p.conversationId, tamperPacket(packet, field));
    addChatLine(name, 'system', `Demo: sent a copy with a changed ${field}, then the real message.`);
    await api.sendMessage(p.conversationId, packet);
    p.lastPacket = packet;
    input.value = '';
    addChatLine(name, 'mine', text);
  });

const onReplay = () =>
  runDemo('replay demo with', async (name, p) => {
    await api.sendMessage(p.conversationId, p.lastPacket);
    addChatLine(name, 'system', `Demo: sent packet number ${p.lastPacket.msg_num} a second time.`);
  });

// Forward secrecy test: everything an attacker would have after stealing
// this tab's current keys and recording all ciphertext from the server.
async function onExportState() {
  const name = state.selectedPeer;
  const p = peerState(name);
  try {
    const keyState = await runInOrder(name, () => state.crypto.exportStateSnapshot(name));
    const { messages } = await api.getMessages(p.conversationId);
    const file = {
      warning: 'Contains secret keys. For the forward secrecy test only. Do not push or share.',
      exported_at: new Date().toISOString(),
      exported_by: state.username,
      peer: name,
      conversation_id: p.conversationId,
      key_state: keyState,
      recorded_messages: messages,
    };
    const url = URL.createObjectURL(new Blob([JSON.stringify(file, null, 2)], { type: 'application/json' }));
    const link = el('a');
    link.href = url;
    link.download = `keystate-${state.username}-${name}.json`;
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    addChatLine(name, 'system', 'Demo: exported the current key state to a file.');
  } catch (err) {
    reportError(err, `export key state for ${name}`);
  }
  render();
}

// ------------------------------------------------------------------------
// 1-second event polling
// ------------------------------------------------------------------------
function startPolling() {
  clearTimeout(state.pollTimer);
  pollOnce();
}

async function pollOnce() {
  const gen = sessionGen;
  try {
    const { events } = await api.getEvents(state.lastEventId);
    if (gen !== sessionGen) return;
    for (const ev of events.sort((a, b) => a.event_id - b.event_id)) {
      if (ev.event_id <= state.lastEventId) continue;
      state.lastEventId = ev.event_id; // move on even if handling fails
      await handleEvent(ev);
      if (gen !== sessionGen) return;
    }
    state.pollCount += 1;
    if (state.pollCount % USER_REFRESH_EVERY_N_POLLS === 0) await refreshUsers();
    setConnection(true);
  } catch (err) {
    if (gen !== sessionGen) return;
    if (err instanceof api.ApiError && err.status === 401) {
      handleAuthExpired();
      return;
    }
    setConnection(false, err.message);
  } finally {
    if (gen === sessionGen) {
      render();
      state.pollTimer = setTimeout(pollOnce, POLL_INTERVAL_MS);
    }
  }
}

async function handleEvent(ev) {
  const name = ev.from_user;
  if (!state.users.some((u) => u.username === name)) {
    await refreshUsers().catch(() => {});
  }
  const p = peerState(name);
  p.conversationId = ev.conversation_id;
  await runInOrder(name, async () => {
    if (ev.type === 'handshake') await onHandshakeEvent(name, ev.step, ev.payload);
    else if (ev.type === 'message') await onMessageEvent(name, ev.packet);
  });
}

function setConnection(ok, message) {
  const node = $('connection');
  node.className = ok ? 'connection' : 'connection down';
  node.textContent = ok ? 'Connected · checking every second' : `Connection problem: ${message}`;
}

function reportError(err, context) {
  if (err instanceof api.ApiError && err.status === 401) {
    handleAuthExpired();
    return;
  }
  showError(err, context);
}

// ------------------------------------------------------------------------
// Wire up the page
// ------------------------------------------------------------------------
$('register-form').addEventListener('submit', onRegister);
$('login-form').addEventListener('submit', onLogin);
$('logout-btn').addEventListener('click', onLogout);
$('refresh-users-btn').addEventListener('click', () =>
  refreshUsers().then(render).catch((err) => reportError(err, 'refresh users')),
);
$('verify-btn').addEventListener('click', onVerify);
$('handshake-btn').addEventListener('click', onStartHandshake);
$('composer').addEventListener('submit', onSend);
$('tamper-btn').addEventListener('click', onTamper);
$('replay-btn').addEventListener('click', onReplay);
$('export-btn').addEventListener('click', onExportState);

const modes = [];
if (api.IS_MOCK_SERVER) modes.push('MOCK SERVER');
if (USE_MOCK_CRYPTO) modes.push('MOCK CRYPTO (NOT SECURE)');
if (modes.length) {
  $('mode-tag').textContent = modes.join(' + ');
  $('mode-tag').hidden = false;
}

render();
