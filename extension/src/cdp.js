// Optional user-enabled "Trusted input" mode via chrome.debugger (CDP).
// OFF by default so Chrome's debugger banner never appears unless opted in.
// Adapted from Hermes Connector (https://github.com/CorsenAI/hermes-connector, by Corsen AI), MIT License.

const attached = new Set();
const authorizers = new Map();
const cancelledDialogs = new Map();

function dialogSeq(tabId) {
  const rec = cancelledDialogs.get(tabId);
  return rec ? rec.seq : 0;
}

function dialogSince(tabId, beforeSeq) {
  const rec = cancelledDialogs.get(tabId);
  return rec && rec.seq > beforeSeq ? rec : null;
}

const authorizeNow = (authorize) => {
  if (typeof authorize === "function") authorize();
};

export async function hasDebugger() {
  try {
    return await chrome.permissions.contains({ permissions: ["debugger"] });
  } catch (_) {
    return false;
  }
}

export async function ensureAttached(tabId, authorize = null) {
  if (attached.has(tabId)) {
    authorizeNow(authorize);
    if (typeof authorize === "function") authorizers.set(tabId, authorize);
    return;
  }
  await chrome.debugger.attach({ tabId }, "1.3");
  try {
    authorizeNow(authorize);
    if (typeof authorize === "function") authorizers.set(tabId, authorize);
    attached.add(tabId);
    try { await chrome.debugger.sendCommand({ tabId }, "Page.enable"); } catch (_) {}
    authorizeNow(authorize);
    try {
      await chrome.debugger.sendCommand({ tabId }, "Emulation.setFocusEmulationEnabled", { enabled: true });
    } catch (_) {}
    authorizeNow(authorize);
  } catch (error) {
    attached.delete(tabId);
    authorizers.delete(tabId);
    try { await chrome.debugger.detach({ tabId }); } catch (_) {}
    throw error;
  }
}

export async function detach(tabId) {
  if (!attached.has(tabId)) return;
  attached.delete(tabId);
  authorizers.delete(tabId);
  try { await chrome.debugger.detach({ tabId }); } catch (_) {}
}

export async function detachAll() {
  for (const id of [...attached]) await detach(id);
}

export async function retainOnly(tabIds) {
  const allowed = new Set([...tabIds].filter(Number.isInteger));
  for (const id of [...attached]) {
    if (!allowed.has(id)) await detach(id);
  }
}

if (typeof chrome !== "undefined" && chrome.debugger && chrome.debugger.onEvent) {
  chrome.debugger.onEvent.addListener((source, method, params) => {
    if (method === "Page.javascriptDialogOpening" && source.tabId != null && attached.has(source.tabId)) {
      const authorize = authorizers.get(source.tabId);
      try {
        if (typeof authorize !== "function") throw new Error("missing tab authorization");
        authorize();
      } catch (_) {
        detach(source.tabId).catch(() => {});
        return;
      }
      const dialogType = (params && params.type) || "alert";
      const accept = dialogType === "alert" || dialogType === "beforeunload";
      chrome.debugger.sendCommand(
        { tabId: source.tabId },
        "Page.handleJavaScriptDialog",
        { accept, promptText: "" },
      ).catch(() => {});
      if (!accept) {
        const prev = cancelledDialogs.get(source.tabId);
        cancelledDialogs.set(source.tabId, {
          seq: (prev ? prev.seq : 0) + 1,
          type: dialogType,
          message: String((params && params.message) || "").slice(0, 200),
        });
      }
    }
  });
  chrome.debugger.onDetach.addListener((source) => {
    if (source.tabId != null) {
      attached.delete(source.tabId);
      authorizers.delete(source.tabId);
      cancelledDialogs.delete(source.tabId);
    }
  });
}

const cmd = (tabId, method, params) => chrome.debugger.sendCommand({ tabId }, method, params || {});
const settle = () => new Promise((resolve) => setTimeout(resolve, 25));

export async function click(tabId, x, y, authorize = null) {
  await ensureAttached(tabId, authorize);
  authorizeNow(authorize);
  const before = dialogSeq(tabId);
  const base = { x, y, button: "left" };
  await cmd(tabId, "Input.dispatchMouseEvent", { type: "mouseMoved", ...base, buttons: 0 });
  authorizeNow(authorize);
  const pressed = cmd(tabId, "Input.dispatchMouseEvent", { type: "mousePressed", ...base, buttons: 1, clickCount: 1 });
  const released = cmd(tabId, "Input.dispatchMouseEvent", { type: "mouseReleased", ...base, buttons: 0, clickCount: 1 });
  await Promise.all([pressed, released]);
  await settle();
  const dlg = dialogSince(tabId, before);
  if (dlg) return { ok: false, error: `a ${dlg.type} dialog was auto-cancelled`, dialog: dlg, trusted: true };
  return { ok: true, trusted: true };
}

export async function hover(tabId, x, y, authorize = null) {
  await ensureAttached(tabId, authorize);
  authorizeNow(authorize);
  await cmd(tabId, "Input.dispatchMouseEvent", { type: "mouseMoved", x, y });
  return { ok: true, trusted: true };
}

let platInfoP = null;
async function selectAllModifiers() {
  platInfoP = platInfoP || chrome.runtime.getPlatformInfo();
  return (await platInfoP).os === "mac" ? 4 : 2;
}

export async function typeText(tabId, text, authorize = null) {
  await ensureAttached(tabId, authorize);
  authorizeNow(authorize);
  const before = dialogSeq(tabId);
  const modifiers = await selectAllModifiers();
  authorizeNow(authorize);
  const a = { code: "KeyA", key: "a", windowsVirtualKeyCode: 65, modifiers };
  const down = cmd(tabId, "Input.dispatchKeyEvent", { type: "rawKeyDown", ...a });
  const up = cmd(tabId, "Input.dispatchKeyEvent", { type: "keyUp", ...a });
  await Promise.all([down, up]);
  authorizeNow(authorize);
  await cmd(tabId, "Input.insertText", { text: String(text) });
  await settle();
  const dlg = dialogSince(tabId, before);
  if (dlg) return { ok: false, error: `a ${dlg.type} dialog was auto-cancelled`, dialog: dlg, trusted: true };
  return { ok: true, trusted: true };
}

const KEYS = {
  Enter: { code: "Enter", vk: 13 },
  Tab: { code: "Tab", vk: 9 },
  Escape: { code: "Escape", vk: 27 },
  Backspace: { code: "Backspace", vk: 8 },
  Delete: { code: "Delete", vk: 46 },
  ArrowDown: { code: "ArrowDown", vk: 40 },
  ArrowUp: { code: "ArrowUp", vk: 38 },
  ArrowLeft: { code: "ArrowLeft", vk: 37 },
  ArrowRight: { code: "ArrowRight", vk: 39 },
  PageDown: { code: "PageDown", vk: 34 },
  PageUp: { code: "PageUp", vk: 33 },
  Home: { code: "Home", vk: 36 },
  End: { code: "End", vk: 35 },
};

export async function key(tabId, keyStr, authorize = null) {
  await ensureAttached(tabId, authorize);
  authorizeNow(authorize);
  const before = dialogSeq(tabId);
  const parts = String(keyStr).split("+");
  const k = parts.pop();
  const mods = parts.map((p) => p.toLowerCase());
  let m = 0;
  if (mods.includes("alt")) m |= 1;
  if (mods.includes("control") || mods.includes("ctrl")) m |= 2;
  if (mods.includes("meta") || mods.includes("cmd")) m |= 4;
  if (mods.includes("shift")) m |= 8;
  const known = KEYS[k];
  const info = known
    ? { key: k, code: known.code, windowsVirtualKeyCode: known.vk }
    : (k.length === 1
      ? { key: k, code: "Key" + k.toUpperCase(), windowsVirtualKeyCode: k.toUpperCase().charCodeAt(0) }
      : { key: k, code: k });
  const printable = k.length === 1 && !(m & 1) && !(m & 2) && !(m & 4);
  const keyDown = cmd(tabId, "Input.dispatchKeyEvent", {
    type: printable ? "keyDown" : "rawKeyDown",
    modifiers: m,
    ...info,
    ...(printable ? { text: k } : {}),
  });
  const keyUp = cmd(tabId, "Input.dispatchKeyEvent", { type: "keyUp", modifiers: m, ...info });
  await Promise.all([keyDown, keyUp]);
  await settle();
  const dlg = dialogSince(tabId, before);
  if (dlg) return { ok: false, error: `a ${dlg.type} dialog was auto-cancelled`, dialog: dlg, trusted: true };
  return { ok: true, trusted: true };
}
