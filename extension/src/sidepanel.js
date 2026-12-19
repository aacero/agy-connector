// Companion-only side panel for Agy Connector.
// Lists real agy CLI conversations over the authenticated local broker and manages
// explicit Chrome tab attachments while your conversation stays in your terminal.

import { DEFAULT_BRIDGE_URL, DEFAULT_PROFILE_ID } from "./protocol.js";

const dotEl = document.getElementById("dot");
const statusEl = document.getElementById("status");
const bannerEl = document.getElementById("banner");
const pauseBtn = document.getElementById("pauseBtn");
const refreshBtn = document.getElementById("refreshBtn");
const settingsBtn = document.getElementById("settingsBtn");

const setupCard = document.getElementById("setupCard");
const companionDetectText = document.getElementById("companionDetectText");
const probeBtn = document.getElementById("probeBtn");
const openSettingsBtn = document.getElementById("openSettingsBtn");

const settingsCard = document.getElementById("settingsCard");
const closeSettingsBtn = document.getElementById("closeSettingsBtn");
const settingsForm = document.getElementById("settingsForm");
const browserNameInput = document.getElementById("browserNameInput");
const bridgeUrlInput = document.getElementById("bridgeUrlInput");
const pairingCodeInput = document.getElementById("pairingCodeInput");
const showOverlayInput = document.getElementById("showOverlayInput");
const sameOriginOnlyCheckbox = document.getElementById("sameOriginOnlyCheckbox");
const trustedInputCheckbox = document.getElementById("trustedInputCheckbox");
const unpairBtn = document.getElementById("unpairBtn");

const agentPill = document.getElementById("agentPill");
const sessionFilter = document.getElementById("sessionFilter");
const sessionSelect = document.getElementById("sessionSelect");
const scopeMeta = document.getElementById("scopeMeta");
const scopeIdText = document.getElementById("scopeIdText");
const copyIdBtn = document.getElementById("copyIdBtn");

const chooseTabsBtn = document.getElementById("chooseTabsBtn");
const activeTabTitle = document.getElementById("activeTabTitle");
const activeTabUrl = document.getElementById("activeTabUrl");
const attachCurrentBtn = document.getElementById("attachCurrentBtn");
const activeTabReason = document.getElementById("activeTabReason");
const attachedList = document.getElementById("attachedList");
const tabPicker = document.getElementById("tabPicker");
const closePickerBtn = document.getElementById("closePickerBtn");
const pickerList = document.getElementById("pickerList");

let state = {};
let sessions = [];
let selectedScope = null;
let currentActiveTab = null;
let pickerOpen = false;
let settingsOpen = false;
let refreshTimer = null;

function runtime(msg) {
  return chrome.runtime.sendMessage(msg);
}

function keyFor(scope) {
  return scope ? `${scope.profileId}\u001f${scope.sessionId}` : "";
}

function showBanner(text, isError = false) {
  if (!text) {
    bannerEl.textContent = "";
    bannerEl.classList.add("hidden");
    bannerEl.classList.remove("error");
    return;
  }
  bannerEl.textContent = text;
  bannerEl.classList.remove("hidden");
  bannerEl.classList.toggle("error", isError);
}

function setupRequired() {
  const s = state.settings || {};
  return !s.hasPairingCode && !String(s.pairingCode || "").trim();
}

function renderPauseButton() {
  const isPaused = Boolean(state.paused);
  pauseBtn.classList.toggle("paused", isPaused);
  pauseBtn.textContent = isPaused ? "▶" : "⏸";
  pauseBtn.title = isPaused ? "Resume browser actions" : "Pause all browser actions (Kill switch)";
  pauseBtn.setAttribute("aria-label", isPaused ? "Resume" : "Pause");
  pauseBtn.setAttribute("aria-pressed", String(isPaused));
}

function renderStatus() {
  renderPauseButton();
  const needsSetup = setupRequired();
  setupCard.classList.toggle("hidden", !needsSetup || settingsOpen);

  if (state.paused) {
    dotEl.className = "dot off";
    statusEl.textContent = "Paused · actions blocked";
    agentPill.textContent = "paused";
    agentPill.className = "pill off";
    return;
  }

  if (needsSetup) {
    dotEl.className = `dot ${state.companionDetected ? "warn" : "off"}`;
    statusEl.textContent = state.companionDetected
      ? "Broker detected — enter pairing code"
      : "Setup required";
    companionDetectText.textContent = state.companionDetected
      ? "Local Agy Connector broker is reachable on loopback. Enter the pairing code to connect."
      : "Local broker not detected yet on 127.0.0.1:8769. Run ./scripts/install.sh first.";
    agentPill.textContent = "not paired";
    agentPill.className = "pill off";
    return;
  }

  if (!state.paired) {
    dotEl.className = "dot off";
    statusEl.textContent = "Broker offline";
    agentPill.textContent = "offline";
    agentPill.className = "pill off";
    return;
  }

  const agentCount = Number((state.brokerState && state.brokerState.agentCount) || 0);
  if (agentCount > 0) {
    agentPill.textContent = `${agentCount} agy connected`;
    agentPill.className = "pill ok";
  } else {
    agentPill.textContent = "broker ready · waiting for agy";
    agentPill.className = "pill warn";
  }

  const binding = selectedScope && state.bindings ? state.bindings[keyFor(selectedScope)] : null;
  if (!selectedScope) {
    dotEl.className = "dot warn";
    statusEl.textContent = "Paired · select a conversation";
  } else if (!binding || !binding.tabIds.length) {
    dotEl.className = "dot warn";
    statusEl.textContent = "Paired · no tab attached";
  } else {
    dotEl.className = "dot ok";
    const count = binding.tabIds.length;
    statusEl.textContent = `Ready · ${count} tab${count === 1 ? "" : "s"} attached`;
  }
}

function formatSessionOption(s) {
  const live = s.is_active ? "● " : "";
  const ws = s.workspace ? `[${s.workspace}] ` : "";
  const title = s.title || s.id.slice(0, 8);
  const binding = state.bindings && state.bindings[keyFor({ profileId: s.profile || DEFAULT_PROFILE_ID, sessionId: s.id })];
  const tabsTag = binding && binding.tabIds.length ? ` (${binding.tabIds.length} tab${binding.tabIds.length === 1 ? "" : "s"})` : "";
  return `${live}${ws}${title}${tabsTag}`;
}

function renderSessionSelect() {
  const needle = String(sessionFilter.value || "").trim().toLowerCase();
  const filtered = needle
    ? sessions.filter((s) =>
        `${s.title || ""} ${s.workspace || ""} ${s.id || ""}`.toLowerCase().includes(needle))
    : sessions;

  sessionSelect.replaceChildren();
  if (!filtered.length) {
    const opt = document.createElement("option");
    opt.value = "";
    opt.textContent = state.paired
      ? (sessions.length ? "No conversations match filter" : "No agy conversations found yet")
      : "Pair with broker to list agy conversations";
    sessionSelect.appendChild(opt);
    sessionSelect.disabled = true;
    scopeMeta.classList.add("hidden");
    return;
  }

  sessionSelect.disabled = false;
  for (const s of filtered) {
    const opt = document.createElement("option");
    const profileId = s.profile || DEFAULT_PROFILE_ID;
    opt.value = `${profileId}\u001f${s.id}`;
    opt.textContent = formatSessionOption(s);
    sessionSelect.appendChild(opt);
  }

  const currentVal = selectedScope ? keyFor(selectedScope) : "";
  const hasCurrent = filtered.some((s) => `${s.profile || DEFAULT_PROFILE_ID}\u001f${s.id}` === currentVal);
  if (hasCurrent) {
    sessionSelect.value = currentVal;
  } else {
    const first = filtered[0];
    selectedScope = { profileId: first.profile || DEFAULT_PROFILE_ID, sessionId: first.id };
    sessionSelect.value = keyFor(selectedScope);
    runtime({ cmd: "selectScope", ...selectedScope }).catch(() => {});
  }

  if (selectedScope) {
    scopeMeta.classList.remove("hidden");
    scopeIdText.textContent = selectedScope.sessionId;
  } else {
    scopeMeta.classList.add("hidden");
  }
}

function renderActiveTab(tab) {
  currentActiveTab = tab || null;
  if (!tab || !Number.isInteger(tab.tabId)) {
    activeTabTitle.textContent = "No active Chrome tab";
    activeTabUrl.textContent = "";
    attachCurrentBtn.disabled = true;
    activeTabReason.classList.add("hidden");
    return;
  }
  activeTabTitle.textContent = tab.title || "Untitled";
  activeTabUrl.textContent = tab.url || "";

  const alreadyOwned = selectedScope && tab.owner &&
    tab.owner.profileId === selectedScope.profileId &&
    tab.owner.sessionId === selectedScope.sessionId;
  const canAttach = state.paired && !!selectedScope && tab.controllable && !alreadyOwned;
  attachCurrentBtn.disabled = !canAttach;
  attachCurrentBtn.textContent = alreadyOwned ? "Attached" : "Attach current";

  if (!tab.controllable && tab.reason) {
    activeTabReason.textContent = tab.reason;
    activeTabReason.classList.remove("hidden");
  } else if (tab.owner && !alreadyOwned) {
    activeTabReason.textContent = `Currently attached to conversation ${tab.owner.sessionId.slice(0, 8)} — attaching will transfer ownership.`;
    activeTabReason.classList.remove("hidden");
  } else {
    activeTabReason.classList.add("hidden");
  }
}

function buildTabRow(tab, { mode }) {
  const row = document.createElement("div");
  const isSelectedOwner = selectedScope && tab.owner &&
    tab.owner.profileId === selectedScope.profileId &&
    tab.owner.sessionId === selectedScope.sessionId;
  const isActiveTarget = isSelectedOwner && tab.owner.active;
  row.className = `tab-row${isActiveTarget ? " active-target" : ""}`;

  const meta = document.createElement("div");
  meta.className = "tab-meta";

  const title = document.createElement("div");
  title.className = "tab-title";
  title.textContent = `${isActiveTarget ? "★ " : ""}${tab.title || "Untitled"}`;
  meta.appendChild(title);

  const url = document.createElement("div");
  url.className = "tab-url muted";
  if (!tab.controllable && tab.reason) {
    url.textContent = `${tab.url || "(no url)"} — ${tab.reason}`;
  } else if (tab.owner && !isSelectedOwner) {
    url.textContent = `Attached to ${tab.owner.sessionId.slice(0, 8)} · ${tab.url}`;
  } else {
    url.textContent = tab.url || "";
  }
  meta.appendChild(url);
  row.appendChild(meta);

  const actions = document.createElement("div");
  actions.className = "tab-actions";

  if (mode === "attached") {
    if (!isActiveTarget) {
      const focusBtn = document.createElement("button");
      focusBtn.className = "btn secondary small";
      focusBtn.type = "button";
      focusBtn.textContent = "Use";
      focusBtn.addEventListener("click", async () => {
        const res = await runtime({ cmd: "activateTab", ...selectedScope, tabId: tab.tabId });
        if (!res.ok) showBanner(res.error || "Could not switch active tab", true);
        else { showBanner(""); await refreshTabs(); }
      });
      actions.appendChild(focusBtn);
    }
    const detachBtn = document.createElement("button");
    detachBtn.className = "btn secondary small";
    detachBtn.type = "button";
    detachBtn.textContent = "Detach";
    detachBtn.addEventListener("click", async () => {
      const res = await runtime({ cmd: "detachTab", ...selectedScope, tabId: tab.tabId });
      if (!res.ok) showBanner(res.error || "Could not detach tab", true);
      else { showBanner(""); await refreshTabs(); }
    });
    actions.appendChild(detachBtn);
  } else {
    const btn = document.createElement("button");
    btn.className = isSelectedOwner ? "btn secondary small" : "btn primary small";
    btn.type = "button";
    btn.disabled = !state.paired || !selectedScope || (!isSelectedOwner && !tab.controllable);
    btn.textContent = isSelectedOwner ? "Detach" : "Attach";
    btn.addEventListener("click", async () => {
      const cmd = isSelectedOwner ? "detachTab" : "attachTab";
      const res = await runtime({ cmd, ...selectedScope, tabId: tab.tabId });
      if (!res.ok) showBanner(res.error || "Tab action failed", true);
      else { showBanner(""); await refreshTabs(); }
    });
    actions.appendChild(btn);
  }

  row.appendChild(actions);
  return row;
}

async function refreshTabs() {
  if (!selectedScope) {
    attachedList.replaceChildren();
    const empty = document.createElement("p");
    empty.className = "muted";
    empty.textContent = "Select an agy conversation above to attach tabs.";
    attachedList.appendChild(empty);
    renderActiveTab(null);
    return;
  }

  const res = await runtime({
    cmd: "listTabs",
    profileId: selectedScope.profileId,
    sessionId: selectedScope.sessionId,
    includeAvailable: pickerOpen,
  });
  if (!res || !res.ok) return;

  state.bindings = res.bindings || state.bindings;
  renderActiveTab(res.activeTab);
  renderStatus();

  const scopeTabs = res.tabs.filter(
    (t) => t.owner && t.owner.profileId === selectedScope.profileId && t.owner.sessionId === selectedScope.sessionId,
  );
  attachedList.replaceChildren();
  if (!scopeTabs.length) {
    const p = document.createElement("p");
    p.className = "muted";
    p.textContent = "No tabs attached to this conversation yet.";
    attachedList.appendChild(p);
  } else {
    for (const tab of scopeTabs) {
      attachedList.appendChild(buildTabRow(tab, { mode: "attached" }));
    }
  }

  if (pickerOpen) {
    pickerList.replaceChildren();
    for (const tab of res.tabs) {
      pickerList.appendChild(buildTabRow(tab, { mode: "picker" }));
    }
  }
}

async function refreshSessions() {
  if (!state.paired) {
    sessions = [];
    renderSessionSelect();
    return;
  }
  const res = await runtime({ cmd: "listSessions", limit: 200 });
  if (res && res.ok && res.data && Array.isArray(res.data.sessions)) {
    sessions = res.data.sessions;
    renderSessionSelect();
  } else if (res && res.error) {
    showBanner(`Could not list agy conversations: ${res.error}`, true);
  }
}

function populateSettingsForm() {
  const id = state.identity || {};
  const s = state.settings || {};
  browserNameInput.value = id.browserName || "";
  bridgeUrlInput.value = s.bridgeUrl || DEFAULT_BRIDGE_URL;
  pairingCodeInput.value = "";
  pairingCodeInput.placeholder = s.hasPairingCode
    ? "Saved (paste new code to replace)"
    : "Paste code from installer";
  showOverlayInput.checked = s.showOverlay !== false;
  sameOriginOnlyCheckbox.checked = !!s.sameOriginOnly;
  trustedInputCheckbox.checked = !!s.trustedInput;
}

function toggleSettings(open) {
  settingsOpen = open;
  settingsCard.classList.toggle("hidden", !settingsOpen);
  if (settingsOpen) populateSettingsForm();
  renderStatus();
}

async function loadAll() {
  state = await runtime({ cmd: "getState" });
  if (state.selectedScope && state.selectedScope.sessionId) {
    selectedScope = state.selectedScope;
  }
  renderStatus();
  if (setupRequired()) {
    await runtime({ cmd: "probeCompanion" });
  }
  await refreshSessions();
  await refreshTabs();
}

// ---- event wiring ----------------------------------------------------------

pauseBtn.addEventListener("click", async () => {
  const nextPaused = !state.paused;
  const res = await runtime({ cmd: "setPaused", paused: nextPaused });
  if (res && res.ok) {
    state.paused = Boolean(res.paused);
    showBanner(state.paused ? "Paused — all browser actions are blocked until resumed." : "");
    renderStatus();
  }
});

refreshBtn.addEventListener("click", async () => {
  showBanner("");
  await loadAll();
});

settingsBtn.addEventListener("click", () => toggleSettings(!settingsOpen));
openSettingsBtn.addEventListener("click", () => toggleSettings(true));
closeSettingsBtn.addEventListener("click", () => toggleSettings(false));

probeBtn.addEventListener("click", async () => {
  companionDetectText.textContent = "Checking loopback broker…";
  await runtime({ cmd: "probeCompanion" });
  state = await runtime({ cmd: "getState" });
  renderStatus();
});

settingsForm.addEventListener("submit", async (ev) => {
  ev.preventDefault();
  showBanner("");
  const browserName = browserNameInput.value.trim();
  const bridgeUrl = bridgeUrlInput.value.trim() || DEFAULT_BRIDGE_URL;
  const pairingCode = pairingCodeInput.value.trim();

  if (browserName && (!state.identity || browserName !== state.identity.browserName)) {
    const idRes = await runtime({ cmd: "saveIdentity", browserName });
    if (!idRes.ok) { showBanner(idRes.error || "Invalid browser name", true); return; }
  }

  const savePayload = {
    bridgeUrl,
    showOverlay: showOverlayInput.checked,
    sameOriginOnly: sameOriginOnlyCheckbox.checked,
    trustedInput: trustedInputCheckbox.checked,
  };
  if (pairingCode) {
    savePayload.pairingCode = pairingCode;
  }
  const saveRes = await runtime({
    cmd: "saveSettings",
    settings: savePayload,
  });
  if (!saveRes.ok) {
    showBanner(saveRes.error || "Could not save settings", true);
    return;
  }
  if (pairingCode || (saveRes.settings && saveRes.settings.hasPairingCode && !state.paired)) {
    await runtime({ cmd: "connect", browserName });
  }
  toggleSettings(false);
  await loadAll();
});

unpairBtn.addEventListener("click", async () => {
  await runtime({ cmd: "unpair" });
  await runtime({ cmd: "saveSettings", clearPairingCode: true, settings: {} });
  showBanner("Unpaired this Chrome profile.");
  toggleSettings(false);
  await loadAll();
});

sessionFilter.addEventListener("input", () => renderSessionSelect());

sessionSelect.addEventListener("change", async () => {
  const val = sessionSelect.value;
  if (!val || !val.includes("\u001f")) return;
  const [profileId, sessionId] = val.split("\u001f");
  selectedScope = { profileId, sessionId };
  await runtime({ cmd: "selectScope", ...selectedScope });
  scopeIdText.textContent = sessionId;
  scopeMeta.classList.remove("hidden");
  renderStatus();
  await refreshTabs();
});

copyIdBtn.addEventListener("click", async () => {
  if (!selectedScope) return;
  try {
    await navigator.clipboard.writeText(selectedScope.sessionId);
    copyIdBtn.textContent = "Copied";
    setTimeout(() => { copyIdBtn.textContent = "Copy ID"; }, 1200);
  } catch (_) {}
});

attachCurrentBtn.addEventListener("click", async () => {
  if (!selectedScope || !currentActiveTab || !Number.isInteger(currentActiveTab.tabId)) return;
  const res = await runtime({
    cmd: "attachActiveTab",
    ...selectedScope,
    expectedTabId: currentActiveTab.tabId,
  });
  if (!res.ok) showBanner(res.error || "Could not attach current tab", true);
  else { showBanner(""); await refreshTabs(); }
});

chooseTabsBtn.addEventListener("click", async () => {
  pickerOpen = !pickerOpen;
  tabPicker.classList.toggle("hidden", !pickerOpen);
  chooseTabsBtn.textContent = pickerOpen ? "Hide tabs" : "Choose tabs";
  await refreshTabs();
});

closePickerBtn.addEventListener("click", async () => {
  pickerOpen = false;
  tabPicker.classList.add("hidden");
  chooseTabsBtn.textContent = "Choose tabs";
  await refreshTabs();
});

chrome.runtime.onMessage.addListener((msg) => {
  if (!msg || msg.from !== "bg") return;
  switch (msg.cmd) {
    case "companionDetected":
      state.companionDetected = !!msg.detected;
      renderStatus();
      break;
    case "paired":
      state.paired = true;
      if (msg.brokerState) state.brokerState = msg.brokerState;
      showBanner("");
      renderStatus();
      refreshSessions().then(() => refreshTabs()).catch(() => {});
      break;
    case "pairDenied":
      state.paired = false;
      showBanner(msg.reason || "Pairing rejected", true);
      renderStatus();
      break;
    case "disconnected":
    case "hostError":
      state.paired = false;
      renderStatus();
      break;
    case "brokerState":
      state.brokerState = msg.state;
      renderStatus();
      break;
    case "bindingsChanged":
      state.bindings = msg.bindings;
      renderSessionSelect();
      refreshTabs().catch(() => {});
      break;
    case "bindingRevoked":
      showBanner(msg.reason || "Tab ownership moved to another Chrome profile");
      refreshTabs().catch(() => {});
      break;
    case "activeTabChanged":
      renderActiveTab(msg.activeTab);
      break;
    case "attachedTabChanged":
      refreshTabs().catch(() => {});
      break;
    case "pausedChanged":
      state.paused = Boolean(msg.paused);
      if (msg.reason) showBanner(msg.reason, state.paused);
      renderStatus();
      break;
  }
});

loadAll().catch((e) => showBanner(String(e), true));
refreshTimer = setInterval(() => {
  if (state.paired) refreshSessions().catch(() => {});
}, 15000);
window.addEventListener("unload", () => clearInterval(refreshTimer));
