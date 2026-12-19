// MV3 service worker: owns the direct WebSocket link to the local Agy Connector
// loopback broker, mutual HMAC pairing, exact conversation->tab bindings,
// companion session queries, and fail-closed browser action execution.
// Adapted from Hermes Connector (https://github.com/CorsenAI/hermes-connector, by Corsen AI), MIT License.

import {
  ACTION,
  DEFAULT_BLOCKED_DOMAINS,
  DEFAULT_BRIDGE_URL,
  DEFAULT_PROFILE_ID,
  DEFAULT_SETTINGS,
  EXPECTED_BROKER_VERSION,
  IN,
  OUT,
  PROTOCOL_VERSION,
  QUERY,
  STORE,
  normalizeLoopbackWsUrl,
} from "./protocol.js";
import {
  buildSnapshot,
  clickRef,
  collectRedactionGeometry,
  dragRefs,
  findText,
  focusRef,
  hoverRef,
  pressKey,
  readText,
  refRect,
  scrollPage,
  selectOption,
  setOverlay,
  typeRef,
} from "./page-actions.js";
import {
  attachTab,
  bindingList,
  detachTab,
  normalizeRegistry,
  removeScope,
  removeTabEverywhere,
  sameRegistry,
  scopeKey,
  setActiveTab,
} from "./bindings.js";
import * as cdp from "./cdp.js";

let ws = null;
let paired = false;
let pairedIntent = false;
let brokerState = { protocol: PROTOCOL_VERSION, browsers: [], agentProfiles: [], bindings: [] };
let companionDetected = false;
let reconnectTimer = null;
let pingTimer = null;
let actionQueue = Promise.resolve();
let queueDepth = 0;
let sessionGen = 0;
let desiredName = "Chrome";
let bindingTransaction = Promise.resolve();
let authorizationGen = 0;
let paused = false;

const MAX_QUEUED = 32;
const MAX_WAIT_MS = 15_000;
const MAX_MUTATING_ACTIONS_PER_MIN = 30;
const MAX_UNPAIRED_PENDING_FRAMES = 8;
const MAX_UNPAIRED_PENDING_CHARS = 2_500_000;
const MAX_PAIRED_PENDING_FRAMES = 32;
const MAX_PAIRED_PENDING_CHARS = 8_000_000;
const SESSION_QUERY_TIMEOUT_MS = 15_000;

const MUTATING_ACTIONS = new Set([
  ACTION.NAVIGATE,
  ACTION.CLICK,
  ACTION.TYPE,
  ACTION.KEY,
  ACTION.HOVER,
  ACTION.SELECT_OPTION,
  ACTION.DRAG,
  ACTION.BACK,
  ACTION.FORWARD,
  ACTION.RELOAD,
  ACTION.NEW_TAB,
  ACTION.SWITCH_TAB,
  ACTION.CLOSE_TAB,
]);

export class ActionRateLimiter {
  constructor(maxPerMinute = MAX_MUTATING_ACTIONS_PER_MIN) {
    this.maxPerMinute = maxPerMinute;
    this.buckets = new Map();
  }

  allow(key, nowMs = Date.now()) {
    const list = this.buckets.get(key) || [];
    const cutoff = nowMs - 60_000;
    const recent = list.filter((ts) => ts >= cutoff);
    if (recent.length >= this.maxPerMinute) {
      this.buckets.set(key, recent);
      return false;
    }
    recent.push(nowMs);
    this.buckets.set(key, recent);
    return true;
  }

  reset(key = null) {
    if (key) this.buckets.delete(key);
    else this.buckets.clear();
  }
}

const actionRateLimiter = new ActionRateLimiter(MAX_MUTATING_ACTIONS_PER_MIN);

export function isExtensionSender(sender, extId = chrome?.runtime?.id, extBaseUrl = chrome?.runtime?.getURL?.("")) {
  if (!sender || !extId || !extBaseUrl) return false;
  return sender.id === extId && typeof sender.url === "string" && sender.url.startsWith(extBaseUrl);
}

export function publicSettings(settings) {
  const full = { ...DEFAULT_SETTINGS, ...(settings || {}) };
  return {
    ...full,
    hasPairingCode: Boolean(String(full.pairingCode || "").trim()),
    pairingCode: "",
  };
}

function updateActionBadge() {
  if (typeof chrome === "undefined" || !chrome.action?.setBadgeText) return;
  if (paused) {
    chrome.action.setBadgeText({ text: "OFF" }).catch(() => {});
    chrome.action.setBadgeBackgroundColor({ color: "#b91c1c" }).catch(() => {});
  } else if (paired) {
    chrome.action.setBadgeText({ text: "ON" }).catch(() => {});
    chrome.action.setBadgeBackgroundColor({ color: "#059669" }).catch(() => {});
  } else {
    chrome.action.setBadgeText({ text: "" }).catch(() => {});
  }
}

async function setPaused(nextPaused, reason = "") {
  const next = Boolean(nextPaused);
  paused = next;
  authorizationGen++;
  if (typeof chrome !== "undefined" && chrome.storage?.local) {
    await chrome.storage.local.set({ [STORE.PAUSED]: paused });
  }
  if (paused) {
    try { await cdp.detachAll(); } catch (_) {}
  } else {
    actionRateLimiter.reset();
  }
  updateActionBadge();
  broadcast({ cmd: "pausedChanged", paused, reason });
}

function bindingsArea() {
  // Store tab bindings ONLY in chrome.storage.session so raw integer tabIds
  // never survive browser restarts and collide with unrelated restored tabs.
  return (typeof chrome !== "undefined" && chrome.storage && chrome.storage.session) || null;
}

const activationGeneration = new Map();
let activeTabEventGeneration = 0;
const attachedTabEventGeneration = new Map();

const sessionQueries = new Map();
let sessionQueryCounter = 0;
let sessionQueryInFlight = null;

// ---- storage & identity -----------------------------------------------------

async function getSettings() {
  const stored = (await chrome.storage.local.get(STORE.SETTINGS))[STORE.SETTINGS] || {};
  return { ...DEFAULT_SETTINGS, ...stored };
}

async function getPairingCode() {
  const s = await getSettings();
  return String(s.pairingCode || "").trim();
}

async function getBridgeUrl() {
  const s = await getSettings();
  try {
    return normalizeLoopbackWsUrl(s.bridgeUrl || DEFAULT_BRIDGE_URL);
  } catch (_) {
    return DEFAULT_BRIDGE_URL;
  }
}

async function getIdentity() {
  const stored = (await chrome.storage.local.get(STORE.IDENTITY))[STORE.IDENTITY] || {};
  const browserId = stored.browserId || crypto.randomUUID();
  const browserName = stored.browserName || `Chrome ${browserId.slice(0, 6)}`;
  if (browserId !== stored.browserId || browserName !== stored.browserName) {
    await chrome.storage.local.set({ [STORE.IDENTITY]: { browserId, browserName } });
  }
  return { browserId, browserName };
}

async function loadBindings() {
  const area = bindingsArea();
  if (!area) return {};
  const stored = (await area.get(STORE.BINDINGS))[STORE.BINDINGS];
  return normalizeRegistry(stored);
}

function sameBinding(left, right) {
  return !!left && !!right &&
    left.profileId === right.profileId &&
    left.sessionId === right.sessionId &&
    left.activeTabId === right.activeTabId &&
    left.tabIds.length === right.tabIds.length &&
    left.tabIds.every((tabId, idx) => tabId === right.tabIds[idx]);
}

async function storeBindings(registry, sync = true, previous = null, shouldCommit = null) {
  const normalized = normalizeRegistry(registry);
  const before = previous === null ? null : normalizeRegistry(previous);
  await cdp.retainOnly(new Set(Object.values(normalized).map((b) => b.activeTabId)));
  if (shouldCommit && !shouldCommit()) return before || normalized;
  if (before !== null && sameRegistry(before, normalized)) return normalized;
  if (shouldCommit && !shouldCommit()) return before || normalized;
  const area = bindingsArea();
  if (area) await area.set({ [STORE.BINDINGS]: normalized });
  if (sync && paired) {
    if (before === null) {
      sendHost({ type: OUT.BINDING_SYNC, bindings: bindingList(normalized) });
    } else {
      for (const b of Object.values(before)) {
        if (!normalized[b.key]) {
          sendHost({ type: OUT.BINDING_REMOVE, profileId: b.profileId, sessionId: b.sessionId });
        }
      }
      for (const b of Object.values(normalized)) {
        if (!sameBinding(before[b.key], b)) {
          sendHost({
            type: OUT.BINDING_UPDATE,
            profileId: b.profileId,
            sessionId: b.sessionId,
            tabIds: b.tabIds,
            activeTabId: b.activeTabId,
          });
        }
      }
    }
  }
  broadcast({ cmd: "bindingsChanged", bindings: normalized });
  return normalized;
}

function mutateBindings(mutator, sync = true, shouldCommit = null, onAuthorizationChange = null) {
  const op = bindingTransaction.then(async () => {
    const current = await loadBindings();
    if (shouldCommit && !shouldCommit()) return current;
    const next = await mutator(current);
    if (shouldCommit && !shouldCommit()) return current;
    if (!sameRegistry(current, next)) {
      authorizationGen++;
      if (onAuthorizationChange) onAuthorizationChange(authorizationGen);
    }
    return storeBindings(next, sync, current, shouldCommit);
  });
  bindingTransaction = op.catch(() => {});
  return op;
}

async function validateBindings(sync = true) {
  return mutateBindings(async (registry) => {
    let next = registry;
    for (const binding of Object.values(registry)) {
      for (const tabId of binding.tabIds) {
        try {
          const tab = await chrome.tabs.get(tabId);
          if (!isRetainableTab(tab)) next = removeTabEverywhere(next, tabId);
        } catch (_) {
          next = removeTabEverywhere(next, tabId);
        }
      }
    }
    return next;
  }, sync);
}

// ---- crypto & URL sanitization ---------------------------------------------

async function hmacHex(keyStr, msgStr) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(keyStr || ""),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(String(msgStr)));
  return [...new Uint8Array(sig)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function randHex(n) {
  const a = new Uint8Array(n);
  crypto.getRandomValues(a);
  return [...a].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function weakCode(code) {
  if (!code || code.length < 16) return true;
  return new Set(code).size < 8;
}

export function sanitizeUrl(u) {
  try {
    const url = new URL(String(u));
    const KEY = /(^|[_-])(token|access[_-]?token|refresh[_-]?token|id[_-]?token|auth|authorization|code|auth[_-]?code|session|session[_-]?id|sid|key|api[_-]?key|secret|client[_-]?secret|password|pwd|passwd|signature|sig|jwt|bearer|otp|pin|csrf|xsrf|state|nonce|ticket|credential|assertion|saml[_-]?response|saml[_-]?request|x[_-]?amz[_-]?signature|x[_-]?amz[_-]?credential|x[_-]?amz[_-]?security[_-]?token)($|[_-])/i;
    const looksSecret = (v) =>
      !!v && (
        /^[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}$/.test(v) ||
        /^[0-9a-f]{32,}$/i.test(v) ||
        (/^[A-Za-z0-9_\-+/]{40,}={0,2}$/.test(v) && /[0-9]/.test(v) && /[A-Za-z]/.test(v))
      );
    const scrub = (params) => {
      let any = false;
      for (const k of [...params.keys()]) {
        if (KEY.test(k) || looksSecret(params.get(k))) { params.set(k, "REDACTED"); any = true; }
      }
      return any;
    };
    url.username = "";
    url.password = "";
    scrub(url.searchParams);
    if (url.hash && url.hash.includes("=")) {
      const h = new URLSearchParams(url.hash.replace(/^#/, ""));
      if (scrub(h)) url.hash = h.toString();
    }
    return url.href;
  } catch (_) {
    return String(u || "").slice(0, 500);
  }
}

// ---- WebSocket link & companion session queries ----------------------------

function failSessionQueries(error) {
  for (const [id, pending] of sessionQueries) {
    clearTimeout(pending.timer);
    sessionQueries.delete(id);
    pending.resolve({ ok: false, error });
  }
}

function resolveSessionQuery(msg) {
  const key = String(msg.id || "");
  const pending = sessionQueries.get(key);
  if (!pending) return;
  clearTimeout(pending.timer);
  sessionQueries.delete(key);
  if (msg.ok === true && msg.data && typeof msg.data === "object") {
    pending.resolve({ ok: true, data: msg.data });
  } else {
    pending.resolve({
      ok: false,
      error: String(msg.error || "the agy companion returned no data").slice(0, 300),
    });
  }
}

function querySessions(limit = 200) {
  if (sessionQueryInFlight) return sessionQueryInFlight;
  const sock = ws;
  if (!paired || !sock || sock.readyState !== WebSocket.OPEN || sock._paired !== true) {
    return Promise.resolve({ ok: false, error: "not paired" });
  }
  const id = `panel-${Date.now().toString(36)}-${++sessionQueryCounter}`;
  const bounded = Math.min(Math.max(Number(limit) || 200, 1), 200);
  const message = { type: OUT.BROWSER_QUERY, id, kind: QUERY.LIST_SESSIONS, limit: bounded };
  sessionQueryInFlight = new Promise((resolve) => {
    const timer = setTimeout(() => {
      sessionQueries.delete(id);
      resolve({ ok: false, error: "the agy companion did not answer" });
    }, SESSION_QUERY_TIMEOUT_MS);
    sessionQueries.set(id, { resolve, timer });
    if (!socketSend(sock, message)) {
      clearTimeout(timer);
      sessionQueries.delete(id);
      resolve({ ok: false, error: "the Connector link is not open" });
    }
  }).finally(() => { sessionQueryInFlight = null; });
  return sessionQueryInFlight;
}

function invalidateSession(sock = null) {
  sessionGen++;
  paired = false;
  brokerState = { protocol: PROTOCOL_VERSION, browsers: [], agentProfiles: [], bindings: [] };
  if (sock) sock._paired = false;
  failSessionQueries("the Connector link was reset");
  updateActionBadge();
}

function clearSocketKeepalive() {
  clearInterval(pingTimer);
  pingTimer = null;
}

function sendHost(msg) {
  if (ws && ws.readyState === WebSocket.OPEN) {
    ws.send(JSON.stringify(msg));
    return true;
  }
  return false;
}

function socketSend(sock, msg) {
  if (sock && sock === ws && sock.readyState === WebSocket.OPEN) {
    sock.send(JSON.stringify(msg));
    return true;
  }
  return false;
}

function sessionSocketSend(sock, generation, msg) {
  if (generation !== sessionGen || !paired || !sock._paired) return false;
  return socketSend(sock, msg);
}

function actionAuthorized(sock, epoch) {
  return epoch.session === sessionGen &&
    epoch.authorization === authorizationGen &&
    sock === ws &&
    paired &&
    sock._paired === true;
}

function actionSocketSend(sock, epoch, msg) {
  if (!actionAuthorized(sock, epoch)) return false;
  return socketSend(sock, msg);
}

function requireActionAuthorized(sock, epoch) {
  if (!actionAuthorized(sock, epoch)) throw new Error("tab authorization changed during the action");
}

function actionBindingMutation(sock, epoch, mutator) {
  const expected = epoch.authorization;
  return mutateBindings(
    mutator,
    true,
    () => actionAuthorized(sock, epoch),
    (nextGeneration) => {
      if (nextGeneration !== expected + 1) throw new Error("concurrent tab authorization change");
      epoch.authorization = nextGeneration;
    },
  );
}

function sendAuthorizationError(sock, epoch, actionId) {
  return sessionSocketSend(sock, epoch.session, {
    type: OUT.ACTION_RESULT,
    id: actionId,
    ok: false,
    error: "tab authorization changed while the browser action was running",
  });
}

async function connectBridge(probeOnly = false) {
  const url = await getBridgeUrl();
  if (ws && (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING)) return ws;
  if (ws) {
    const stale = ws;
    invalidateSession(stale);
    clearSocketKeepalive();
    try { stale.close(); } catch (_) {}
  }
  let sock;
  try {
    sock = new WebSocket(url);
  } catch (e) {
    broadcast({ cmd: "hostError", error: String(e) });
    return null;
  }
  sock._probeOnly = probeOnly;
  ws = sock;

  sock.onopen = () => {
    if (ws !== sock) { try { sock.close(); } catch (_) {} return; }
    clearInterval(pingTimer);
    pingTimer = setInterval(() => {
      if (ws === sock && sock.readyState === WebSocket.OPEN) {
        sock.send(JSON.stringify({ type: OUT.EVENT, name: "keepalive" }));
      }
    }, 20000);
  };

  sock.onmessage = (ev) => {
    if (ws !== sock) return;
    if (typeof ev.data !== "string" || ev.data.length > 2_000_000) {
      try { sock.close(); } catch (_) {}
      return;
    }
    let m;
    try {
      m = JSON.parse(ev.data);
    } catch (_) {
      try { sock.close(); } catch (_) {}
      return;
    }
    const pendingFrames = (sock._pendingFrames || 0) + 1;
    const pendingChars = (sock._pendingChars || 0) + ev.data.length;
    const isAuth = sock._paired === true;
    const maxFrames = isAuth ? MAX_PAIRED_PENDING_FRAMES : MAX_UNPAIRED_PENDING_FRAMES;
    const maxChars = isAuth ? MAX_PAIRED_PENDING_CHARS : MAX_UNPAIRED_PENDING_CHARS;
    if (pendingFrames > maxFrames || pendingChars > maxChars) {
      try { sock.close(); } catch (_) {}
      return;
    }
    sock._pendingFrames = pendingFrames;
    sock._pendingChars = pendingChars;
    const frameChars = ev.data.length;
    sock._messageChain = (sock._messageChain || Promise.resolve())
      .then(() => onHostMessage(m, sock))
      .catch((e) => console.error("agy-connector:", e))
      .finally(() => {
        sock._pendingFrames = Math.max(0, (sock._pendingFrames || 1) - 1);
        sock._pendingChars = Math.max(0, (sock._pendingChars || frameChars) - frameChars);
      });
  };

  sock.onclose = () => {
    if (ws !== sock) return;
    clearSocketKeepalive();
    ws = null;
    invalidateSession(sock);
    if (!sock._probeOnly) broadcast({ cmd: "disconnected", error: null });
    if (pairedIntent) scheduleReconnect();
  };

  sock.onerror = () => {
    if (ws === sock && !sock._probeOnly) {
      broadcast({ cmd: "hostError", error: "cannot reach the local Agy Connector broker" });
    }
  };
  return sock;
}

async function helloNow(browserName) {
  const identity = await getIdentity();
  desiredName = browserName || identity.browserName;
  await connectBridge();
}

async function reconnect() {
  const cur = (await chrome.storage.local.get(STORE.PAIRING))[STORE.PAIRING] || {};
  await helloNow(cur.browserName);
}

function scheduleReconnect() {
  if (reconnectTimer) return;
  reconnectTimer = setTimeout(() => {
    reconnectTimer = null;
    if (pairedIntent) reconnect();
  }, 1500);
}

async function onHostMessage(msg, sock) {
  const alive = () => ws === sock;
  const authenticated = () => alive() && paired && sock._paired === true;
  if (!alive()) return;

  switch (msg.type) {
    case IN.CHALLENGE: {
      if (sock._challenged) break;
      sock._challenged = true;
      const nonce = String(msg.nonce || "");
      if (nonce.length < 8 || nonce.length > 512 || !/^[A-Za-z0-9_.:-]+$/.test(nonce)) {
        if (alive()) { try { sock.close(); } catch (_) {} }
        break;
      }
      const compatErr = msg.protocol !== PROTOCOL_VERSION
        ? "Agy Connector broker and extension protocol versions differ."
        : (msg.brokerVersion !== EXPECTED_BROKER_VERSION
          ? `Agy Connector broker ${EXPECTED_BROKER_VERSION} is required (found ${msg.brokerVersion || "unknown"}).`
          : null);
      if (compatErr) {
        pairedIntent = false;
        invalidateSession(sock);
        try { sock.close(); } catch (_) {}
        if (!sock._probeOnly) broadcast({ cmd: "pairDenied", reason: compatErr });
        break;
      }
      companionDetected = true;
      broadcast({ cmd: "companionDetected", detected: true });
      const code = await getPairingCode();
      if (!alive()) return;
      if (weakCode(code)) {
        pairedIntent = false;
        invalidateSession(sock);
        sock._probeOnly = true;
        try { sock.close(); } catch (_) {}
        break;
      }
      const identity = await getIdentity();
      if (!alive()) return;
      const myNonce = randHex(16);
      sock._extNonce = myNonce;
      sock._browserId = identity.browserId;
      const proof = await hmacHex(code, `browser:${identity.browserId}:${nonce}`);
      if (!alive()) return;
      socketSend(sock, {
        type: OUT.HELLO,
        role: "browser",
        browserId: identity.browserId,
        browserName: desiredName || identity.browserName,
        proof,
        nonce: myNonce,
        extVersion: chrome.runtime.getManifest().version,
        protocol: PROTOCOL_VERSION,
      });
      break;
    }

    case IN.PAIRED: {
      const compatErr = msg.protocol !== PROTOCOL_VERSION
        ? "Agy Connector broker and extension protocol versions differ."
        : (msg.brokerVersion !== EXPECTED_BROKER_VERSION
          ? `Agy Connector broker ${EXPECTED_BROKER_VERSION} is required.`
          : null);
      if (compatErr) {
        pairedIntent = false;
        invalidateSession(sock);
        try { sock.close(); } catch (_) {}
        broadcast({ cmd: "pairDenied", reason: compatErr });
        return;
      }
      const code = await getPairingCode();
      if (!alive()) return;
      const expected = await hmacHex(code, `broker:browser:${sock._browserId || ""}:${sock._extNonce || ""}`);
      if (!alive()) return;
      if (!sock._extNonce || msg.proof !== expected) {
        pairedIntent = false;
        invalidateSession(sock);
        try { sock.close(); } catch (_) {}
        broadcast({ cmd: "pairDenied", reason: "broker identity check failed — wrong pairing code?" });
        return;
      }
      if (msg.ok !== true) {
        pairedIntent = false;
        invalidateSession(sock);
        try { sock.close(); } catch (_) {}
        broadcast({ cmd: "pairDenied", reason: "broker did not confirm pairing" });
        return;
      }
      paired = true;
      sock._paired = true;
      updateActionBadge();
      if (msg.brokerState && typeof msg.brokerState === "object") brokerState = msg.brokerState;
      const cur = (await chrome.storage.local.get(STORE.PAIRING))[STORE.PAIRING] || {};
      if (!alive()) return;
      await chrome.storage.local.set({ [STORE.PAIRING]: { ...cur, pairedAt: Date.now() } });
      await validateBindings(false);
      if (!alive()) return;
      const bindings = bindingList(await loadBindings());
      if (!authenticated()) return;
      socketSend(sock, { type: OUT.BINDING_SYNC, bindings });
      broadcast({ cmd: "paired", ...msg });
      break;
    }

    case IN.PAIR_DENIED:
      if (!alive() || !sock._challenged) break;
      pairedIntent = false;
      invalidateSession(sock);
      broadcast({ cmd: "pairDenied", ...msg });
      try { sock.close(); } catch (_) {}
      break;

    case IN.PING:
      if (authenticated()) socketSend(sock, { type: OUT.EVENT, name: "pong", id: msg.id });
      break;

    case IN.BROKER_STATE:
      if (!authenticated()) break;
      if (msg.data && typeof msg.data === "object") brokerState = msg.data;
      broadcast({ cmd: "brokerState", state: brokerState });
      break;

    case IN.BROWSER_QUERY_RESULT:
      if (!authenticated()) break;
      resolveSessionQuery(msg);
      break;

    case IN.BINDING_REVOKED: {
      if (!authenticated()) break;
      const profileId = String(msg.profileId || DEFAULT_PROFILE_ID);
      const sessionId = String(msg.sessionId || "");
      scopeKey(profileId, sessionId);
      await mutateBindings((current) => removeScope(current, profileId, sessionId), false, authenticated);
      if (!authenticated()) break;
      broadcast({
        cmd: "bindingRevoked",
        profileId,
        sessionId,
        reason: msg.reason || "this conversation was attached in another Chrome profile",
      });
      break;
    }

    case IN.ACTION: {
      if (!authenticated()) {
        socketSend(sock, { type: OUT.ACTION_RESULT, id: msg.id, ok: false, error: "not paired" });
        break;
      }
      if (queueDepth >= MAX_QUEUED) {
        socketSend(sock, { type: OUT.ACTION_RESULT, id: msg.id, ok: false, error: "action queue full" });
        break;
      }
      const epoch = { session: sessionGen, authorization: authorizationGen };
      queueDepth++;
      const dec = () => { queueDepth--; return new Promise((r) => setTimeout(r, 60)); };
      actionQueue = actionQueue
        .then(() => (actionAuthorized(sock, epoch)
          ? handleAction(msg, sock, epoch)
          : sendAuthorizationError(sock, epoch, msg.id)))
        .catch((e) => {
          try {
            if (!actionAuthorized(sock, epoch)) sendAuthorizationError(sock, epoch, msg.id);
            else actionSocketSend(sock, epoch, { type: OUT.ACTION_RESULT, id: msg.id, ok: false, error: String(e) });
          } catch (_) {}
        })
        .then(dec, dec);
      break;
    }
  }
}

// ---- tab policy & action execution -----------------------------------------

function effectiveTabUrl(tab) {
  return String((tab && (tab.pendingUrl || tab.url)) || "").trim();
}

export function urlControlReason(rawUrl) {
  let url;
  try { url = new URL(rawUrl); } catch (_) {
    return "This tab does not have a valid controllable URL.";
  }
  if (url.href.toLowerCase() === "about:blank") return null;
  const protocol = url.protocol.toLowerCase();
  const blocked = {
    "chrome:": "Chrome internal pages cannot be controlled by extensions.",
    "chrome-search:": "Chrome internal pages cannot be controlled by extensions.",
    "chrome-untrusted:": "Chrome internal pages cannot be controlled by extensions.",
    "edge:": "Edge internal pages cannot be controlled by extensions.",
    "about:": "Browser internal pages cannot be controlled by extensions.",
    "devtools:": "Developer Tools pages cannot be controlled by extensions.",
    "view-source:": "View-source pages cannot be controlled by extensions.",
    "chrome-extension:": "Extension pages cannot be controlled by other extensions.",
    "edge-extension:": "Extension pages cannot be controlled by other extensions.",
    "file:": "Local file pages are not supported.",
  };
  if (blocked[protocol]) return blocked[protocol];
  if (!["http:", "https:"].includes(protocol)) {
    return `Pages using the ${protocol.replace(/:$/, "")} scheme cannot be controlled.`;
  }
  const hostname = url.hostname.toLowerCase().replace(/\.$/, "");
  const pathname = url.pathname.toLowerCase();
  if (hostname === "chrome.google.com" && (pathname === "/webstore" || pathname.startsWith("/webstore/"))) {
    return "Chrome Web Store pages cannot be controlled by extensions.";
  }
  for (const domain of DEFAULT_BLOCKED_DOMAINS) {
    if (hostname === domain || hostname.endsWith(`.${domain}`)) {
      return `Sensitive site '${hostname}' is blocked by Agy Connector security policy.`;
    }
  }
  return null;
}

function tabControlStatus(tab) {
  if (!tab || !Number.isInteger(tab.id)) {
    return { controllable: false, reason: "No active Chrome tab is available." };
  }
  const currentUrl = String(tab.url || "").trim();
  const pendingUrl = String(tab.pendingUrl || "").trim();
  if (!currentUrl && !pendingUrl) {
    return {
      controllable: false,
      reason: tab.status === "loading"
        ? "Wait for the active page to finish loading before attaching it."
        : "This tab has no controllable URL yet.",
    };
  }
  const pendingReason = pendingUrl ? urlControlReason(pendingUrl) : null;
  if (pendingReason) return { controllable: false, reason: pendingReason };
  if (pendingUrl) return { controllable: false, reason: "Wait for the page to finish loading before attaching it." };
  const currentReason = currentUrl ? urlControlReason(currentUrl) : null;
  if (currentReason) return { controllable: false, reason: currentReason };
  return { controllable: true, reason: null };
}

const SITE_ACCESS_GUIDANCE =
  "Chrome site access is off for this page. Open chrome://extensions, choose Agy Connector > Details, and set Site access to On all sites.";

function hostPermissionPattern(rawUrl) {
  try {
    const url = new URL(String(rawUrl || ""));
    if (!["http:", "https:"].includes(url.protocol.toLowerCase())) return null;
    return `${url.protocol}//${url.hostname}/*`;
  } catch (_) {
    return null;
  }
}

async function siteAccessReason(rawUrl) {
  const origin = hostPermissionPattern(rawUrl);
  if (!origin) return null;
  try {
    if (await chrome.permissions.contains({ origins: [origin] })) return null;
  } catch (_) {}
  return SITE_ACCESS_GUIDANCE;
}

async function tabControlStatusWithSiteAccess(tab) {
  const control = tabControlStatus(tab);
  if (!control.controllable) return control;
  const reason = await siteAccessReason(effectiveTabUrl(tab));
  return reason ? { controllable: false, reason } : control;
}

function isControllableTab(tab) {
  return tabControlStatus(tab).controllable;
}

function isRetainableTab(tab) {
  if (!tab || !Number.isInteger(tab.id)) return false;
  const pendingUrl = String(tab.pendingUrl || "").trim();
  if (pendingUrl) return !urlControlReason(pendingUrl);
  if (!String(tab.url || "").trim()) return true;
  return isControllableTab(tab);
}

function describeTab(tab, owner = null) {
  const control = tabControlStatus(tab);
  if (!tab) {
    return { tabId: null, windowId: null, index: null, title: "No active tab", url: "", active: false, owner: null, ...control };
  }
  return {
    tabId: tab.id,
    windowId: tab.windowId,
    index: tab.index,
    title: tab.title || "Untitled",
    url: sanitizeUrl(effectiveTabUrl(tab)),
    active: !!tab.active,
    owner,
    ...control,
  };
}

async function describeTabWithSiteAccess(tab, owner = null) {
  const described = describeTab(tab, owner);
  if (!described.controllable || !tab) return described;
  const reason = await siteAccessReason(effectiveTabUrl(tab));
  return reason ? { ...described, controllable: false, reason } : described;
}

function scheduleActiveTabBroadcast(tabId, knownTab = null) {
  const gen = ++activeTabEventGeneration;
  (async () => {
    let tab = knownTab;
    if (!tab && Number.isInteger(tabId)) {
      try { tab = await chrome.tabs.get(tabId); } catch (_) { tab = null; }
    }
    if (!tab) {
      try { [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true }); } catch (_) {}
    }
    if (gen !== activeTabEventGeneration) return;
    if (tab && !tab.active) return;
    const described = await describeTabWithSiteAccess(tab || null);
    if (gen !== activeTabEventGeneration) return;
    broadcast({ cmd: "activeTabChanged", activeTab: described });
  })().catch(() => {});
}

function scheduleAttachedTabRefresh(tabId) {
  if (!Number.isInteger(tabId)) return;
  const gen = (attachedTabEventGeneration.get(tabId) || 0) + 1;
  attachedTabEventGeneration.set(tabId, gen);
  mutateBindings(async (registry) => {
    const attached = Object.values(registry).some((b) => b.tabIds.includes(tabId));
    if (!attached || attachedTabEventGeneration.get(tabId) !== gen) return registry;
    let tab;
    try { tab = await chrome.tabs.get(tabId); } catch (_) {
      return removeTabEverywhere(registry, tabId);
    }
    if (attachedTabEventGeneration.get(tabId) !== gen) return registry;
    return isRetainableTab(tab) ? registry : removeTabEverywhere(registry, tabId);
  }, true, () => attachedTabEventGeneration.get(tabId) === gen)
    .then((registry) => {
      if (attachedTabEventGeneration.get(tabId) !== gen) return;
      if (Object.values(registry).some((b) => b.tabIds.includes(tabId))) {
        broadcast({ cmd: "attachedTabChanged", tabId });
      }
    })
    .catch(() => {});
}

async function getRetainableTargetTab(msg) {
  const scope = msg && msg.scope;
  if (!scope || !scope.profileId || !scope.sessionId) throw new Error("action has no agy conversation scope");
  if (!Number.isInteger(msg.targetTabId)) throw new Error("action has no explicit target tab");
  const registry = await loadBindings();
  const binding = registry[scopeKey(scope.profileId, scope.sessionId)];
  if (!binding || !binding.tabIds.includes(msg.targetTabId) || binding.activeTabId !== msg.targetTabId) {
    throw new Error("target tab is not attached as the active tab for this agy conversation");
  }
  let tab;
  try { tab = await chrome.tabs.get(msg.targetTabId); } catch (_) {
    await mutateBindings((cur) => removeTabEverywhere(cur, msg.targetTabId));
    throw new Error("attached target tab no longer exists");
  }
  if (!isRetainableTab(tab)) {
    throw new Error(`attached target tab cannot be retained: ${tabControlStatus(tab).reason}`);
  }
  return tab;
}

async function getTargetTab(msg) {
  const tab = await getRetainableTargetTab(msg);
  const control = tabControlStatus(tab);
  if (!control.controllable) throw new Error(`attached target tab cannot be controlled: ${control.reason}`);
  return tab;
}

async function inPage(tabId, func, args) {
  const safe = (args || []).map((x) => (x === undefined ? null : x));
  const [res] = await chrome.scripting.executeScript({
    target: { tabId },
    world: "ISOLATED",
    func,
    args: safe,
  });
  return res && res.result;
}

async function getScopeTabs(scope) {
  const registry = await validateBindings();
  const binding = registry[scopeKey(scope.profileId, scope.sessionId)];
  if (!binding) return { binding: null, tabs: [] };
  const tabs = [];
  for (const tabId of binding.tabIds) {
    try {
      const tab = await chrome.tabs.get(tabId);
      if (isRetainableTab(tab)) tabs.push(tab);
    } catch (_) {}
  }
  tabs.sort((a, b) => (a.windowId - b.windowId) || (a.index - b.index));
  return { binding, tabs };
}

function waitComplete(tabId, ms) {
  return new Promise((resolve) => {
    const fin = (v) => { clearTimeout(to); chrome.tabs.onUpdated.removeListener(l); resolve(v); };
    const l = (id, info) => { if (id === tabId && info.status === "complete") fin(true); };
    const to = setTimeout(() => fin(false), ms);
    chrome.tabs.onUpdated.addListener(l);
  });
}

export function boundedWaitMs(value) {
  const requested = value ?? 0;
  if (typeof requested !== "number" || !Number.isFinite(requested)) {
    throw new TypeError("wait.ms must be a finite number");
  }
  if (requested <= 0) return 0;
  if (requested >= MAX_WAIT_MS) return MAX_WAIT_MS;
  return requested;
}

async function captureRedactedScreenshot(tabId, windowId, sock, epoch) {
  requireActionAuthorized(sock, epoch);
  const before = await inPage(tabId, collectRedactionGeometry, []);
  if (!before || !Array.isArray(before.rects) ||
      ![before.pageX, before.pageY, before.width, before.height, before.innerWidth, before.innerHeight, before.dpr].every(Number.isFinite) ||
      before.width <= 0 || before.height <= 0 || before.dpr <= 0) {
    throw new Error("could not verify screenshot redaction geometry; failing closed");
  }
  requireActionAuthorized(sock, epoch);
  const capGen = activationGeneration.get(windowId) || 0;
  const rawDataUrl = await chrome.tabs.captureVisibleTab(windowId, { format: "png" });
  await new Promise((r) => setTimeout(r, 0));
  const [activeAfter] = await chrome.tabs.query({ active: true, windowId });
  await new Promise((r) => setTimeout(r, 0));
  if (!activeAfter || activeAfter.id !== tabId ||
      (activationGeneration.get(windowId) || 0) !== capGen) {
    throw new Error("the active tab changed during the screenshot; captured data was discarded");
  }
  requireActionAuthorized(sock, epoch);
  const after = await inPage(tabId, collectRedactionGeometry, []);
  if (!after || JSON.stringify(before) !== JSON.stringify(after)) {
    throw new Error("page geometry changed during screenshot redaction; captured data was discarded");
  }

  if (before.rects.length === 0) {
    return { dataUrl: rawDataUrl, redacted: false, redactedRegions: 0 };
  }

  const prefix = "data:image/png;base64,";
  if (typeof rawDataUrl !== "string" || !rawDataUrl.startsWith(prefix)) {
    throw new Error("unexpected screenshot format");
  }
  const rawBin = atob(rawDataUrl.slice(prefix.length));
  const rawBytes = new Uint8Array(rawBin.length);
  for (let i = 0; i < rawBin.length; i++) rawBytes[i] = rawBin.charCodeAt(i);
  const bitmap = await createImageBitmap(new Blob([rawBytes], { type: "image/png" }));
  try {
    const scale = before.dpr;
    if (Math.abs(bitmap.width - before.innerWidth * scale) > Math.max(2, scale * 2) ||
        Math.abs(bitmap.height - before.innerHeight * scale) > Math.max(2, scale * 2)) {
      throw new Error("screenshot dimensions do not match verified viewport");
    }
    const canvas = new OffscreenCanvas(bitmap.width, bitmap.height);
    const ctx = canvas.getContext("2d", { alpha: false });
    ctx.drawImage(bitmap, 0, 0);
    ctx.fillStyle = "#0f172a";
    for (const { left, top, right, bottom } of before.rects) {
      const px = Math.max(0, Math.floor(left * scale) - 2);
      const py = Math.max(0, Math.floor(top * scale) - 2);
      const pw = Math.min(bitmap.width - px, Math.ceil(right * scale) + 2 - px);
      const ph = Math.min(bitmap.height - py, Math.ceil(bottom * scale) + 2 - py);
      if (pw > 0 && ph > 0) ctx.fillRect(px, py, pw, ph);
    }
    const blob = await canvas.convertToBlob({ type: "image/png" });
    const outBytes = new Uint8Array(await blob.arrayBuffer());
    let binary = "";
    for (let offset = 0; offset < outBytes.length; offset += 8192) {
      binary += String.fromCharCode(...outBytes.subarray(offset, offset + 8192));
    }
    return {
      dataUrl: prefix + btoa(binary),
      redacted: true,
      redactedRegions: before.rects.length,
    };
  } finally {
    bitmap.close();
  }
}

async function isSameOriginAllowed(scope, targetUrl) {
  if (String(targetUrl || "").toLowerCase() === "about:blank") return true;
  let targetOrigin;
  try {
    targetOrigin = new URL(targetUrl).origin;
  } catch (_) {
    return false;
  }
  const scoped = await getScopeTabs(scope);
  const origins = new Set();
  for (const t of scoped.tabs) {
    const u = effectiveTabUrl(t);
    if (!u || u.toLowerCase() === "about:blank") continue;
    try {
      origins.add(new URL(u).origin);
    } catch (_) {}
  }
  // If only blank tab(s) are attached, allow the initial navigation to establish the first origin.
  if (origins.size === 0) return true;
  return origins.has(targetOrigin);
}

async function handleAction(msg, sock, epoch) {
  const a = msg.action || {};
  if (paused) {
    sessionSocketSend(sock, epoch.session, {
      type: OUT.ACTION_RESULT,
      id: msg.id,
      ok: false,
      error: "Agy Connector is paused; resume in the Chrome side panel to allow browser actions.",
    });
    return;
  }
  const pageIndependent = new Set([
    ACTION.NEW_TAB,
    ACTION.LIST_TABS,
    ACTION.SWITCH_TAB,
    ACTION.CLOSE_TAB,
    ACTION.CURRENT_URL,
    ACTION.WAIT,
  ]).has(a.kind);
  const allowPending = pageIndependent || a.kind === ACTION.NAVIGATE;

  let tab;
  try {
    tab = await (allowPending ? getRetainableTargetTab(msg) : getTargetTab(msg));
    const accessError = await siteAccessReason(effectiveTabUrl(tab));
    if (accessError) throw new Error(accessError);
  } catch (error) {
    sessionSocketSend(sock, epoch.session, {
      type: OUT.ACTION_RESULT,
      id: msg.id,
      ok: false,
      error: String(error.message || error),
    });
    return;
  }

  if (MUTATING_ACTIONS.has(a.kind)) {
    const limiterKey = scopeKey(msg.scope.profileId, msg.scope.sessionId);
    if (!actionRateLimiter.allow(limiterKey)) {
      await setPaused(true, `Circuit breaker tripped: exceeded ${MAX_MUTATING_ACTIONS_PER_MIN} actions/min`);
      sessionSocketSend(sock, epoch.session, {
        type: OUT.ACTION_RESULT,
        id: msg.id,
        ok: false,
        error: "Rate limit exceeded (30 actions/min); Agy Connector auto-paused to prevent a runaway loop.",
      });
      return;
    }
  }

  const fullSettings = await getSettings();
  const settings = pageIndependent
    ? { trustedInput: false, showOverlay: false, sameOriginOnly: !!fullSettings.sameOriginOnly }
    : fullSettings;
  requireActionAuthorized(sock, epoch);
  const useCdp = !!settings.trustedInput && await cdp.hasDebugger();
  const overlay = async (on) => {
    if (settings.showOverlay) {
      try { await inPage(tab.id, setOverlay, [on]); } catch (_) {}
    }
  };
  requireActionAuthorized(sock, epoch);
  await overlay(true);

  let data;
  try {
    switch (a.kind) {
      case ACTION.NAVIGATE: {
        const u = String(a.url || "");
        if (!/^https?:\/\//i.test(u)) { data = { ok: false, error: "only http/https URLs are allowed" }; break; }
        const policyError = urlControlReason(u);
        if (policyError) { data = { ok: false, error: policyError }; break; }
        if (settings.sameOriginOnly && !(await isSameOriginAllowed(msg.scope, u))) {
          data = { ok: false, error: "blocked: cross-origin navigation is disabled (Same-origin lock is enabled in Settings)" };
          break;
        }
        const accessError = await siteAccessReason(u);
        if (accessError) { data = { ok: false, error: accessError }; break; }
        if (useCdp) {
          try { await cdp.ensureAttached(tab.id, () => requireActionAuthorized(sock, epoch)); } catch (_) {}
        }
        const fromUrl = tab.url;
        const loadedP = waitComplete(tab.id, 15000);
        requireActionAuthorized(sock, epoch);
        await chrome.tabs.update(tab.id, { url: u });
        const loaded = await loadedP;
        const t = await chrome.tabs.get(tab.id).catch(() => null);
        const finalUrl = (t && (t.pendingUrl || t.url)) || u;
        const finalPolicyErr = urlControlReason(finalUrl);
        if (finalPolicyErr) {
          await mutateBindings((cur) => removeTabEverywhere(cur, tab.id));
          try { await cdp.detach(tab.id); } catch (_) {}
          data = { ok: false, error: `navigation landed on blocked page (${finalPolicyErr}); tab detached` };
        } else if (!loaded && t && t.url === fromUrl && t.status === "complete") {
          data = { ok: false, error: "navigation did not start (still on the previous page)" };
        } else {
          data = { url: sanitizeUrl(finalUrl), title: t && t.title, loaded };
        }
        break;
      }

      case ACTION.SNAPSHOT:
        requireActionAuthorized(sock, epoch);
        data = await inPage(tab.id, buildSnapshot, [a.maxChars]);
        break;

      case ACTION.READ_TEXT:
        requireActionAuthorized(sock, epoch);
        data = await inPage(tab.id, readText, [a.maxChars]);
        break;

      case ACTION.CLICK:
        if (useCdp) {
          requireActionAuthorized(sock, epoch);
          const r = await inPage(tab.id, refRect, [a.ref]);
          requireActionAuthorized(sock, epoch);
          data = r.ok ? await cdp.click(tab.id, r.x, r.y, () => requireActionAuthorized(sock, epoch)) : r;
        } else {
          requireActionAuthorized(sock, epoch);
          data = await inPage(tab.id, clickRef, [a.ref]);
        }
        break;

      case ACTION.TYPE:
        if (useCdp) {
          requireActionAuthorized(sock, epoch);
          const f = await inPage(tab.id, focusRef, [a.ref, true]);
          requireActionAuthorized(sock, epoch);
          if (!f.ok) data = f;
          else {
            data = await cdp.typeText(tab.id, a.text, () => requireActionAuthorized(sock, epoch));
            if (a.submit && data.ok !== false) {
              data = await cdp.key(tab.id, "Enter", () => requireActionAuthorized(sock, epoch));
            }
          }
        } else {
          requireActionAuthorized(sock, epoch);
          data = await inPage(tab.id, typeRef, [a.ref, a.text, !!a.submit]);
        }
        break;

      case ACTION.SCROLL:
        requireActionAuthorized(sock, epoch);
        data = await inPage(tab.id, scrollPage, [a.ref, a.dy, a.to]);
        break;

      case ACTION.SCREENSHOT: {
        requireActionAuthorized(sock, epoch);
        if (!tab.active) { try { await chrome.tabs.update(tab.id, { active: true }); } catch (_) {} }
        requireActionAuthorized(sock, epoch);
        await new Promise((r) => setTimeout(r, 0));
        const beforeGen = activationGeneration.get(tab.windowId) || 0;
        const [activeBefore] = await chrome.tabs.query({ active: true, windowId: tab.windowId });
        await new Promise((r) => setTimeout(r, 0));
        if (!activeBefore || activeBefore.id !== tab.id ||
            (activationGeneration.get(tab.windowId) || 0) !== beforeGen) {
          throw new Error("the attached tab could not be made active for the screenshot");
        }
        // Hide overlay during capture so it does not taint the screenshot
        await overlay(false);
        data = await captureRedactedScreenshot(tab.id, tab.windowId, sock, epoch);
        break;
      }

      case ACTION.CURRENT_URL:
        requireActionAuthorized(sock, epoch);
        data = { url: sanitizeUrl(effectiveTabUrl(tab)), title: tab.title };
        break;

      case ACTION.WAIT: {
        const delay = boundedWaitMs(a.ms);
        await new Promise((r) => setTimeout(r, delay));
        requireActionAuthorized(sock, epoch);
        data = { waited: delay };
        break;
      }

      case ACTION.HOVER:
        if (useCdp) {
          requireActionAuthorized(sock, epoch);
          const r = await inPage(tab.id, refRect, [a.ref]);
          requireActionAuthorized(sock, epoch);
          data = r.ok ? await cdp.hover(tab.id, r.x, r.y, () => requireActionAuthorized(sock, epoch)) : r;
        } else {
          requireActionAuthorized(sock, epoch);
          data = await inPage(tab.id, hoverRef, [a.ref]);
        }
        break;

      case ACTION.KEY:
        requireActionAuthorized(sock, epoch);
        if (a.ref != null && (typeof a.ref !== "string" || a.ref.length === 0)) {
          data = { ok: false, error: "key.ref must be a non-empty string when supplied" };
          break;
        }
        if (useCdp) {
          requireActionAuthorized(sock, epoch);
          const f = await inPage(tab.id, focusRef, [a.ref ?? null, false]);
          requireActionAuthorized(sock, epoch);
          if (!f || f.ok !== true) { data = f || { ok: false, error: "could not focus ref: " + a.ref }; break; }
          data = await cdp.key(tab.id, a.key, () => requireActionAuthorized(sock, epoch));
        } else {
          requireActionAuthorized(sock, epoch);
          data = await inPage(tab.id, pressKey, [a.key, a.ref]);
        }
        break;

      case ACTION.SELECT_OPTION:
        requireActionAuthorized(sock, epoch);
        data = await inPage(tab.id, selectOption, [a.ref, a.value, a.label]);
        break;

      case ACTION.DRAG:
        requireActionAuthorized(sock, epoch);
        data = await inPage(tab.id, dragRefs, [a.from, a.to]);
        break;

      case ACTION.FIND:
        requireActionAuthorized(sock, epoch);
        data = await inPage(tab.id, findText, [a.text]);
        break;

      case ACTION.BACK: {
        const p = waitComplete(tab.id, 5000);
        requireActionAuthorized(sock, epoch);
        await chrome.tabs.goBack(tab.id);
        const loaded = await p;
        const t = await chrome.tabs.get(tab.id).catch(() => null);
        const finalUrl = (t && (t.pendingUrl || t.url)) || "";
        const finalPolicyErr = finalUrl ? urlControlReason(finalUrl) : null;
        if (finalPolicyErr) {
          await mutateBindings((cur) => removeTabEverywhere(cur, tab.id));
          try { await cdp.detach(tab.id); } catch (_) {}
          data = { ok: false, error: `history navigation landed on blocked page (${finalPolicyErr}); tab detached` };
        } else {
          data = { url: sanitizeUrl(finalUrl), title: t && t.title, loaded };
        }
        break;
      }

      case ACTION.FORWARD: {
        const p = waitComplete(tab.id, 5000);
        requireActionAuthorized(sock, epoch);
        await chrome.tabs.goForward(tab.id);
        const loaded = await p;
        const t = await chrome.tabs.get(tab.id).catch(() => null);
        const finalUrl = (t && (t.pendingUrl || t.url)) || "";
        const finalPolicyErr = finalUrl ? urlControlReason(finalUrl) : null;
        if (finalPolicyErr) {
          await mutateBindings((cur) => removeTabEverywhere(cur, tab.id));
          try { await cdp.detach(tab.id); } catch (_) {}
          data = { ok: false, error: `history navigation landed on blocked page (${finalPolicyErr}); tab detached` };
        } else {
          data = { url: sanitizeUrl(finalUrl), title: t && t.title, loaded };
        }
        break;
      }

      case ACTION.RELOAD: {
        const p = waitComplete(tab.id, 15000);
        requireActionAuthorized(sock, epoch);
        await chrome.tabs.reload(tab.id);
        const loaded = await p;
        const t = await chrome.tabs.get(tab.id).catch(() => null);
        const finalUrl = (t && (t.pendingUrl || t.url)) || "";
        const finalPolicyErr = finalUrl ? urlControlReason(finalUrl) : null;
        if (finalPolicyErr) {
          await mutateBindings((cur) => removeTabEverywhere(cur, tab.id));
          try { await cdp.detach(tab.id); } catch (_) {}
          data = { ok: false, error: `reload landed on blocked page (${finalPolicyErr}); tab detached` };
        } else {
          data = { url: sanitizeUrl(finalUrl), title: t && t.title, loaded };
        }
        break;
      }

      case ACTION.NEW_TAB: {
        const nu = a.url ? String(a.url) : "about:blank";
        if (nu !== "about:blank" && !/^https?:\/\//i.test(nu)) {
          data = { ok: false, error: "only http/https URLs are allowed" };
          break;
        }
        const policyError = urlControlReason(nu);
        if (policyError) { data = { ok: false, error: policyError }; break; }
        if (settings.sameOriginOnly && !(await isSameOriginAllowed(msg.scope, nu))) {
          data = { ok: false, error: "blocked: opening a cross-origin tab is disabled (Same-origin lock is enabled in Settings)" };
          break;
        }
        const accessError = await siteAccessReason(nu);
        if (accessError) { data = { ok: false, error: accessError }; break; }
        requireActionAuthorized(sock, epoch);
        const t = await chrome.tabs.create({ url: nu, windowId: tab.windowId, active: true });
        let attached = false;
        try {
          requireActionAuthorized(sock, epoch);
          const bindings = await actionBindingMutation(
            sock,
            epoch,
            (cur) => attachTab(cur, msg.scope.profileId, msg.scope.sessionId, t.id),
          );
          const updated = bindings[scopeKey(msg.scope.profileId, msg.scope.sessionId)];
          attached = !!updated && updated.tabIds.includes(t.id);
          requireActionAuthorized(sock, epoch);
        } catch (error) {
          if (!attached) { try { await chrome.tabs.remove(t.id); } catch (_) {} }
          throw error;
        }
        const scoped = await getScopeTabs(msg.scope);
        data = { tabId: t.id, index: scoped.tabs.findIndex((item) => item.id === t.id) };
        break;
      }

      case ACTION.LIST_TABS: {
        requireActionAuthorized(sock, epoch);
        const scoped = await getScopeTabs(msg.scope);
        data = {
          tabs: await Promise.all(scoped.tabs.map(async (t, index) => {
            const control = await tabControlStatusWithSiteAccess(t);
            return {
              index,
              tabId: t.id,
              title: t.title,
              url: sanitizeUrl(effectiveTabUrl(t)),
              active: t.id === scoped.binding.activeTabId,
              controllable: control.controllable,
              ...(control.reason ? { reason: control.reason } : {}),
            };
          })),
        };
        break;
      }

      case ACTION.SWITCH_TAB: {
        const scoped = await getScopeTabs(msg.scope);
        const t = scoped.tabs[a.index];
        if (!t) {
          data = { ok: false, error: "no tab at index " + a.index };
        } else {
          const accessError = await siteAccessReason(effectiveTabUrl(t));
          if (accessError) { data = { ok: false, error: accessError }; break; }
          requireActionAuthorized(sock, epoch);
          await actionBindingMutation(
            sock,
            epoch,
            (cur) => setActiveTab(cur, msg.scope.profileId, msg.scope.sessionId, t.id),
          );
          requireActionAuthorized(sock, epoch);
          await chrome.windows.update(t.windowId, { focused: true }).catch(() => {});
          requireActionAuthorized(sock, epoch);
          await chrome.tabs.update(t.id, { active: true });
          data = { switched: a.index, tabId: t.id };
        }
        break;
      }

      case ACTION.CLOSE_TAB: {
        const scoped = await getScopeTabs(msg.scope);
        const localIdx = a.index != null ? a.index : scoped.tabs.findIndex((item) => item.id === tab.id);
        const t = scoped.tabs[localIdx];
        if (t) {
          const accessError = await siteAccessReason(effectiveTabUrl(t));
          if (accessError) { data = { ok: false, error: accessError }; break; }
          requireActionAuthorized(sock, epoch);
          await actionBindingMutation(
            sock,
            epoch,
            (cur) => detachTab(cur, msg.scope.profileId, msg.scope.sessionId, t.id),
          );
          requireActionAuthorized(sock, epoch);
          await chrome.tabs.remove(t.id);
        }
        data = { closed: t ? localIdx : null, tabId: t ? t.id : null };
        break;
      }

      default:
        data = { ok: false, error: "unknown action: " + a.kind };
    }
  } finally {
    await overlay(false);
    try {
      const latestSettings = await getSettings();
      if (!latestSettings.trustedInput) {
        await cdp.detachAll();
      } else {
        const latestBindings = await loadBindings();
        await cdp.retainOnly(new Set(Object.values(latestBindings).map((b) => b.activeTabId)));
      }
    } catch (_) {
      try { await cdp.detach(tab.id); } catch (_) {}
    }
  }

  if (data && data.ok === false) {
    if (!actionSocketSend(sock, epoch, {
      type: OUT.ACTION_RESULT,
      id: msg.id,
      ok: false,
      error: data.error || "action failed",
    })) {
      sendAuthorizationError(sock, epoch, msg.id);
    }
  } else if (!actionSocketSend(sock, epoch, { type: OUT.ACTION_RESULT, id: msg.id, ok: true, data })) {
    sendAuthorizationError(sock, epoch, msg.id);
  }
}

// ---- Chrome listeners & side panel messaging -------------------------------

function broadcast(msg) {
  chrome.runtime.sendMessage({ from: "bg", ...msg }).catch(() => {});
}

if (typeof chrome !== "undefined" && chrome.tabs) {
  chrome.tabs.onActivated.addListener(({ tabId, windowId }) => {
    if (Number.isInteger(windowId)) {
      activationGeneration.set(windowId, (activationGeneration.get(windowId) || 0) + 1);
    }
    scheduleActiveTabBroadcast(tabId);
  });

  chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
    if (!(Object.hasOwn(changeInfo || {}, "url") ||
        Object.hasOwn(changeInfo || {}, "pendingUrl") ||
        Object.hasOwn(changeInfo || {}, "status"))) return;
    scheduleAttachedTabRefresh(tabId);
    if (tab && tab.active) scheduleActiveTabBroadcast(tabId, tab);
  });

  chrome.tabs.onRemoved.addListener((tabId) => {
    mutateBindings((registry) => removeTabEverywhere(registry, tabId)).catch(() => {});
  });

  chrome.tabs.onReplaced.addListener((addedTabId, removedTabId) => {
    mutateBindings((registry) => {
      let next = normalizeRegistry(registry);
      for (const b of Object.values(registry)) {
        if (!b.tabIds.includes(removedTabId)) continue;
        next = detachTab(next, b.profileId, b.sessionId, removedTabId);
        next = attachTab(next, b.profileId, b.sessionId, addedTabId);
      }
      return next;
    }).catch(() => {});
  });
}

if (typeof chrome !== "undefined" && chrome.windows) {
  chrome.windows.onFocusChanged.addListener(() => scheduleActiveTabBroadcast(null));
}

if (typeof chrome !== "undefined" && chrome.alarms) {
  chrome.alarms.create("keepalive", { periodInMinutes: 0.5 });
  chrome.alarms.onAlarm.addListener((alarm) => {
    if (alarm.name !== "keepalive" || !pairedIntent) return;
    if (!ws || ws.readyState > WebSocket.OPEN) reconnect();
    else sendHost({ type: OUT.EVENT, name: "keepalive" });
  });
}

if (typeof chrome !== "undefined" && chrome.storage) {
  (async () => {
    chrome.storage.local.setAccessLevel?.({ accessLevel: "TRUSTED_CONTEXTS" }).catch(() => {});
    chrome.storage.session?.setAccessLevel?.({ accessLevel: "TRUSTED_CONTEXTS" }).catch(() => {});
    // Purge any legacy local tab bindings from prior versions so tabIds cannot collide across restarts.
    await chrome.storage.local.remove(STORE.BINDINGS).catch(() => {});
    const saved = await chrome.storage.local.get([STORE.PAIRING, STORE.PAUSED]);
    paused = Boolean(saved[STORE.PAUSED]);
    updateActionBadge();
    if (saved[STORE.PAIRING]) {
      pairedIntent = true;
      await reconnect();
    }
    await validateBindings(false);
  })().catch(() => {});
}

if (typeof chrome !== "undefined" && chrome.action && chrome.sidePanel) {
  chrome.action.onClicked.addListener(async (tab) => {
    try {
      await chrome.sidePanel.open({ windowId: tab.windowId });
    } catch (_) {}
  });
}

if (typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.onMessage) {
  chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    (async () => {
      if (!isExtensionSender(sender)) {
        sendResponse({ ok: false, error: "forbidden: messages must originate from Agy Connector extension pages" });
        return;
      }
      if (!msg || typeof msg.cmd !== "string") {
        sendResponse({ ok: false, error: "invalid command" });
        return;
      }
      switch (msg.cmd) {
        case "connect": {
          const cur = (await chrome.storage.local.get(STORE.PAIRING))[STORE.PAIRING] || {};
          const identity = await getIdentity();
          const browserName = String(msg.browserName || identity.browserName).trim().slice(0, 120) || identity.browserName;
          await chrome.storage.local.set({
            [STORE.PAIRING]: { ...cur, browserName },
            [STORE.IDENTITY]: { ...identity, browserName },
          });
          pairedIntent = true;
          await helloNow(browserName);
          sendResponse({ ok: true });
          break;
        }

        case "unpair": {
          pairedIntent = false;
          clearTimeout(reconnectTimer);
          reconnectTimer = null;
          sendHost({ type: OUT.BYE });
          invalidateSession(ws);
          clearSocketKeepalive();
          if (ws) { try { ws.close(); } catch (_) {} }
          ws = null;
          await cdp.detachAll();
          await chrome.storage.local.remove(STORE.PAIRING);
          sendResponse({ ok: true });
          break;
        }

        case "getState": {
          const st = await chrome.storage.local.get([
            STORE.IDENTITY, STORE.PAIRING, STORE.SETTINGS, STORE.SELECTED_SCOPE, STORE.PAUSED,
          ]);
          const bindings = await loadBindings();
          sendResponse({
            paired,
            paused: typeof st[STORE.PAUSED] === "boolean" ? st[STORE.PAUSED] : paused,
            companionDetected,
            brokerState,
            identity: st[STORE.IDENTITY] || await getIdentity(),
            pairing: st[STORE.PAIRING] || null,
            bindings,
            selectedScope: st[STORE.SELECTED_SCOPE] || null,
            settings: publicSettings(st[STORE.SETTINGS]),
          });
          break;
        }

        case "setPaused": {
          await setPaused(Boolean(msg.paused), msg.paused ? "Paused by user" : "");
          sendResponse({ ok: true, paused });
          break;
        }

        case "probeCompanion": {
          if (paired && ws && ws.readyState === WebSocket.OPEN) {
            companionDetected = true;
            broadcast({ cmd: "companionDetected", detected: true });
            sendResponse({ ok: true, detected: true });
            break;
          }
          companionDetected = false;
          const probe = await connectBridge(true);
          sendResponse({ ok: !!probe, detected: companionDetected });
          break;
        }

        case "listSessions": {
          const result = await querySessions(msg.limit || 200);
          sendResponse(result);
          break;
        }

        case "selectScope": {
          const scope = {
            profileId: String(msg.profileId || DEFAULT_PROFILE_ID),
            sessionId: String(msg.sessionId || ""),
          };
          scopeKey(scope.profileId, scope.sessionId);
          await chrome.storage.local.set({ [STORE.SELECTED_SCOPE]: scope });
          sendResponse({ ok: true, scope });
          break;
        }

        case "listTabs": {
          const registry = await validateBindings();
          const owners = new Map();
          for (const b of Object.values(registry)) {
            for (const tabId of b.tabIds) {
              owners.set(tabId, {
                profileId: b.profileId,
                sessionId: b.sessionId,
                active: b.activeTabId === tabId,
              });
            }
          }
          let rawTabs;
          if (msg.includeAvailable) {
            rawTabs = await chrome.tabs.query({});
          } else {
            const key = scopeKey(String(msg.profileId || DEFAULT_PROFILE_ID), String(msg.sessionId || ""));
            const binding = registry[key];
            const settled = await Promise.allSettled(
              (binding ? binding.tabIds : []).map((tabId) => chrome.tabs.get(tabId)),
            );
            rawTabs = settled.filter((x) => x.status === "fulfilled").map((x) => x.value);
          }
          let activeChromeTab = null;
          try { [activeChromeTab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true }); } catch (_) {}
          const orderedTabs = rawTabs
            .filter((tab) => msg.includeAvailable || isRetainableTab(tab))
            .sort((a, b) => (a.windowId - b.windowId) || (a.index - b.index));
          const tabs = await Promise.all(
            orderedTabs.map((tab) => describeTabWithSiteAccess(tab, owners.get(tab.id) || null)),
          );
          const activeTab = await describeTabWithSiteAccess(
            activeChromeTab || null,
            activeChromeTab ? (owners.get(activeChromeTab.id) || null) : null,
          );
          sendResponse({ ok: true, tabs, bindings: registry, activeTab });
          break;
        }

        case "attachActiveTab": {
          if (!paired) { sendResponse({ ok: false, error: "pair this Chrome profile before attaching tabs" }); break; }
          const scope = { profileId: String(msg.profileId || DEFAULT_PROFILE_ID), sessionId: String(msg.sessionId || "") };
          scopeKey(scope.profileId, scope.sessionId);
          if (!Number.isInteger(msg.expectedTabId)) {
            sendResponse({ ok: false, error: "refresh the panel before attaching the current tab" });
            break;
          }
          const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
          if (!tab || tab.id !== msg.expectedTabId) {
            sendResponse({ ok: false, error: "the active Chrome tab changed; review it and try again" });
            break;
          }
          const control = await tabControlStatusWithSiteAccess(tab);
          if (!control.controllable) { sendResponse({ ok: false, error: control.reason }); break; }
          const bindings = await mutateBindings((cur) => attachTab(cur, scope.profileId, scope.sessionId, tab.id));
          sendResponse({ ok: true, tabId: tab.id, bindings });
          break;
        }

        case "attachTab": {
          if (!paired) { sendResponse({ ok: false, error: "pair this Chrome profile before attaching tabs" }); break; }
          const scope = { profileId: String(msg.profileId || DEFAULT_PROFILE_ID), sessionId: String(msg.sessionId || "") };
          scopeKey(scope.profileId, scope.sessionId);
          const tab = await chrome.tabs.get(msg.tabId);
          const control = await tabControlStatusWithSiteAccess(tab);
          if (!control.controllable) { sendResponse({ ok: false, error: control.reason }); break; }
          const bindings = await mutateBindings((cur) => attachTab(cur, scope.profileId, scope.sessionId, tab.id));
          sendResponse({ ok: true, tabId: tab.id, bindings });
          break;
        }

        case "detachTab": {
          const scope = { profileId: String(msg.profileId || DEFAULT_PROFILE_ID), sessionId: String(msg.sessionId || "") };
          const bindings = await mutateBindings((cur) => detachTab(cur, scope.profileId, scope.sessionId, msg.tabId));
          sendResponse({ ok: true, bindings });
          break;
        }

        case "activateTab": {
          const scope = { profileId: String(msg.profileId || DEFAULT_PROFILE_ID), sessionId: String(msg.sessionId || "") };
          const tab = await chrome.tabs.get(msg.tabId);
          const bindings = await mutateBindings((cur) => setActiveTab(cur, scope.profileId, scope.sessionId, tab.id));
          await chrome.windows.update(tab.windowId, { focused: true }).catch(() => {});
          await chrome.tabs.update(tab.id, { active: true });
          sendResponse({ ok: true, bindings });
          break;
        }

        case "saveIdentity": {
          const current = await getIdentity();
          const browserName = String(msg.browserName || "").trim().slice(0, 120);
          if (!browserName) { sendResponse({ ok: false, error: "browser name is required" }); break; }
          await chrome.storage.local.set({ [STORE.IDENTITY]: { ...current, browserName } });
          desiredName = browserName;
          invalidateSession(ws);
          clearSocketKeepalive();
          if (ws) { try { ws.close(); } catch (_) {} ws = null; }
          if (pairedIntent) scheduleReconnect();
          sendResponse({ ok: true, identity: { ...current, browserName } });
          break;
        }

        case "saveSettings": {
          const cur = await getSettings();
          const patch = { ...(msg.settings || {}) };
          if (Object.hasOwn(patch, "bridgeUrl")) {
            patch.bridgeUrl = normalizeLoopbackWsUrl(patch.bridgeUrl);
          }
          const urlChanged = Object.hasOwn(patch, "bridgeUrl") && patch.bridgeUrl !== cur.bridgeUrl;
          const incomingCode = Object.hasOwn(patch, "pairingCode") ? String(patch.pairingCode || "").trim() : "";
          if (msg.clearPairingCode === true) {
            patch.pairingCode = "";
          } else if (incomingCode) {
            patch.pairingCode = incomingCode;
          } else if (urlChanged) {
            // Never carry a pairing code across a broker URL change.
            patch.pairingCode = "";
          } else {
            delete patch.pairingCode;
          }
          const next = { ...cur, ...patch };
          if (!!cur.trustedInput !== !!next.trustedInput || !!cur.sameOriginOnly !== !!next.sameOriginOnly) {
            authorizationGen++;
          }
          await chrome.storage.local.set({ [STORE.SETTINGS]: next });
          if (cur.trustedInput && !next.trustedInput) {
            try { await cdp.detachAll(); } catch (_) {}
          }
          if (next.bridgeUrl !== cur.bridgeUrl || next.pairingCode !== cur.pairingCode) {
            invalidateSession(ws);
            clearSocketKeepalive();
            if (ws) { try { ws.close(); } catch (_) {} ws = null; }
            if (pairedIntent && next.pairingCode) scheduleReconnect();
          }
          sendResponse({ ok: true, settings: publicSettings(next) });
          break;
        }

        default:
          sendResponse({ ok: false, error: "unknown cmd" });
      }
    })().catch((error) => sendResponse({ ok: false, error: String(error.message || error) }));
    return true;
  });
}
