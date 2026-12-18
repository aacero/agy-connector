import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  attachTab,
  bindingList,
  detachTab,
  removeScope,
  removeTabEverywhere,
  sameRegistry,
  scopeKey,
  setActiveTab,
} from "../extension/src/bindings.js";
import { normalizeLoopbackWsUrl } from "../extension/src/protocol.js";
import { boundedWaitMs, sanitizeUrl, urlControlReason } from "../extension/src/background.js";

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

test("bindings: single-owner transfer and normalization", () => {
  let reg = {};
  reg = attachTab(reg, "agy", "conv-1", 10);
  reg = attachTab(reg, "agy", "conv-1", 11);
  assert.deepEqual(reg[scopeKey("agy", "conv-1")].tabIds, [10, 11]);
  assert.equal(reg[scopeKey("agy", "conv-1")].activeTabId, 11);

  // Attaching tab 11 to conv-2 transfers ownership out of conv-1
  reg = attachTab(reg, "agy", "conv-2", 11);
  assert.deepEqual(reg[scopeKey("agy", "conv-1")].tabIds, [10]);
  assert.equal(reg[scopeKey("agy", "conv-1")].activeTabId, 10);
  assert.deepEqual(reg[scopeKey("agy", "conv-2")].tabIds, [11]);

  // Setting active tab outside scope throws
  assert.throws(() => setActiveTab(reg, "agy", "conv-1", 11));

  const snapshot = structuredClone(reg);
  assert.equal(sameRegistry(reg, snapshot), true);

  reg = removeTabEverywhere(reg, 10);
  assert.equal(reg[scopeKey("agy", "conv-1")], undefined);
  assert.equal(bindingList(reg).length, 1);

  reg = detachTab(reg, "agy", "conv-2", 11);
  assert.equal(bindingList(reg).length, 0);

  reg = attachTab(reg, "agy", "conv-3", 20);
  reg = removeScope(reg, "agy", "conv-3");
  assert.equal(bindingList(reg).length, 0);
});

test("protocol: loopback WebSocket URL validation", () => {
  assert.equal(normalizeLoopbackWsUrl("ws://127.0.0.1:8769"), "ws://127.0.0.1:8769");
  assert.equal(normalizeLoopbackWsUrl("ws://localhost:9001/"), "ws://localhost:9001");
  assert.equal(normalizeLoopbackWsUrl("ws://[::1]:8769"), "ws://[::1]:8769");
  assert.throws(() => normalizeLoopbackWsUrl("wss://127.0.0.1:8769"));
  assert.throws(() => normalizeLoopbackWsUrl("http://127.0.0.1:8769"));
  assert.throws(() => normalizeLoopbackWsUrl("ws://192.168.1.5:8769"));
  assert.throws(() => normalizeLoopbackWsUrl("ws://user:pass@127.0.0.1:8769"));
});

test("background: URL policy, credential redaction, and bounded wait", () => {
  assert.equal(urlControlReason("https://example.com/app"), null);
  assert.equal(urlControlReason("http://127.0.0.1:3000/"), null);
  assert.equal(urlControlReason("about:blank"), null);
  assert.ok(urlControlReason("chrome://extensions"));
  assert.ok(urlControlReason("file:///etc/passwd"));
  assert.ok(urlControlReason("chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/index.html"));
  assert.ok(urlControlReason("https://chromewebstore.google.com/detail/foo"));

  const clean = sanitizeUrl("https://user:pw@example.com/cb?q=hello&access_token=abc&sig=deadbeef&id=42#token=xyz");
  assert.ok(!clean.includes("user:pw"));
  assert.ok(clean.includes("q=hello"));
  assert.ok(clean.includes("id=42"));
  assert.ok(clean.includes("access_token=REDACTED"));
  assert.ok(clean.includes("sig=REDACTED"));
  assert.ok(clean.includes("token=REDACTED"));

  assert.equal(boundedWaitMs(500), 500);
  assert.equal(boundedWaitMs(-10), 0);
  assert.equal(boundedWaitMs(999999), 15000);
  assert.throws(() => boundedWaitMs(Number.NaN));
  assert.throws(() => boundedWaitMs("100"));
});

test("manifest v3 & icon dimensions & CSP hygiene", () => {
  const manifestPath = path.join(REPO_ROOT, "extension", "manifest.json");
  const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
  assert.equal(manifest.manifest_version, 3);
  assert.ok(manifest.permissions.includes("tabs"));
  assert.ok(manifest.permissions.includes("sidePanel"));
  assert.ok(manifest.action);
  assert.equal(manifest.action.default_popup, undefined);

  for (const [sizeStr, relPath] of Object.entries(manifest.icons)) {
    const full = path.join(REPO_ROOT, "extension", relPath);
    assert.ok(fs.existsSync(full), `missing icon ${relPath}`);
    const buf = fs.readFileSync(full);
    // PNG magic + IHDR width/height at offsets 16..24
    assert.equal(buf.subarray(0, 8).toString("hex"), "89504e470d0a1a0a");
    const width = buf.readUInt32BE(16);
    const height = buf.readUInt32BE(20);
    assert.equal(width, Number(sizeStr));
    assert.equal(height, Number(sizeStr));
  }

  const html = fs.readFileSync(path.join(REPO_ROOT, "extension", "src", "sidepanel.html"), "utf8");
  assert.ok(!/<script(?![^>]*\bsrc=)/i.test(html), "sidepanel.html must not contain inline scripts");
  assert.ok(!/\son[a-z]+\s*=/i.test(html), "sidepanel.html must not contain inline event handlers");
});

test("page-actions: snapshot escapes backslashes and quotes", () => {
  const src = fs.readFileSync(path.join(REPO_ROOT, "extension", "src", "page-actions.js"), "utf8");
  assert.ok(
    src.includes('.replace(/\\\\/g, "\\\\\\\\").replace(/"/g, \'\\\\"\')'),
    "buildSnapshot must escape backslashes before quotes",
  );
});
