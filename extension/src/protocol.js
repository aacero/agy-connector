// Shared wire protocol between the Agy Connector Chrome extension and the
// local loopback broker (127.0.0.1:8769).

export const DEFAULT_BRIDGE_URL = "ws://127.0.0.1:8769";
export const PROTOCOL_VERSION = 1;
export const EXPECTED_BROKER_VERSION = "0.2.0";
export const DEFAULT_PROFILE_ID = "agy";

export const OUT = Object.freeze({
  HELLO: "hello",
  ACTION_RESULT: "action_result",
  BINDING_SYNC: "binding_sync",
  BINDING_UPDATE: "binding_update",
  BINDING_REMOVE: "binding_remove",
  BROWSER_QUERY: "browser_query",
  EVENT: "event",
  BYE: "bye",
});

export const IN = Object.freeze({
  CHALLENGE: "challenge",
  PAIRED: "paired",
  PAIR_DENIED: "pair_denied",
  BROKER_STATE: "broker_state",
  BINDING_REVOKED: "binding_revoked",
  BROWSER_QUERY_RESULT: "browser_query_result",
  ACTION: "action",
  PING: "ping",
});

export const QUERY = Object.freeze({
  LIST_SESSIONS: "list_sessions",
});

export const ACTION = Object.freeze({
  NAVIGATE: "navigate",
  SNAPSHOT: "snapshot",
  READ_TEXT: "read_text",
  CLICK: "click",
  TYPE: "type",
  SCROLL: "scroll",
  SCREENSHOT: "screenshot",
  CURRENT_URL: "current_url",
  WAIT: "wait",
  HOVER: "hover",
  KEY: "key",
  SELECT_OPTION: "select_option",
  DRAG: "drag",
  FIND: "find",
  BACK: "back",
  FORWARD: "forward",
  RELOAD: "reload",
  NEW_TAB: "new_tab",
  LIST_TABS: "list_tabs",
  SWITCH_TAB: "switch_tab",
  CLOSE_TAB: "close_tab",
});

export const STORE = Object.freeze({
  IDENTITY: "identity",
  PAIRING: "pairing",
  SETTINGS: "settings",
  BINDINGS: "bindings",
  SELECTED_SCOPE: "selectedScope",
  PAUSED: "paused",
});

export const DEFAULT_SETTINGS = Object.freeze({
  bridgeUrl: DEFAULT_BRIDGE_URL,
  pairingCode: "",
  showOverlay: true,
  trustedInput: false,
  sameOriginOnly: false,
});

export const DEFAULT_BLOCKED_DOMAINS = Object.freeze([
  "chromewebstore.google.com",
  "1password.com",
  "my.1password.com",
  "vault.bitwarden.com",
  "bitwarden.com",
  "lastpass.com",
  "dashlane.com",
  "keepassxc.org",
  "passwords.google.com",
]);

export function normalizeLoopbackWsUrl(raw) {
  const value = String(raw || "").trim() || DEFAULT_BRIDGE_URL;
  let parsed;
  try {
    parsed = new URL(value);
  } catch (_) {
    throw new Error("Bridge URL must be a valid ws:// loopback address");
  }
  if (parsed.protocol !== "ws:") {
    throw new Error("Bridge URL must use ws:// on loopback");
  }
  const host = parsed.hostname.toLowerCase();
  if (host !== "127.0.0.1" && host !== "localhost" && host !== "[::1]") {
    throw new Error("Bridge URL must target loopback (127.0.0.1, localhost, or [::1])");
  }
  if (parsed.username || parsed.password) {
    throw new Error("Bridge URL must not include embedded credentials");
  }
  const port = Number(parsed.port || 8769);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error("Bridge URL port must be between 1 and 65535");
  }
  return `ws://${host}:${port}`;
}
