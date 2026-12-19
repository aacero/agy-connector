// Self-contained functions injected into the ISOLATED world via chrome.scripting.executeScript.
// Each exported function must be self-contained (cannot reference module scope).
// Adapted from Hermes Connector (https://github.com/CorsenAI/hermes-connector, by Corsen AI), MIT License.

export function buildSnapshot(maxChars) {
  const S = (window.__agyConnectorBridge = window.__agyConnectorBridge || {});
  S.counter = S.counter || 0;
  S.byId = S.byId || {};
  S.byEl = S.byEl || new WeakMap();

  const VIS = (el) => {
    try {
      if (el.checkVisibility) {
        return el.checkVisibility({
          opacityProperty: true,
          visibilityProperty: true,
          contentVisibilityAuto: true,
          checkOpacity: true,
          checkVisibilityCSS: true,
        });
      }
    } catch (_) {}
    const s = getComputedStyle(el);
    return !(s.display === "none" || s.visibility === "hidden" || s.opacity === "0");
  };

  const onScreen = (el) => {
    const r = el.getBoundingClientRect();
    return r.width > 0 && r.height > 0 &&
      r.top < innerHeight && r.bottom > 0 && r.left < innerWidth && r.right > 0;
  };

  const SENSITIVE_AC = /(password|cc-number|cc-csc|cc-exp|one-time-code|otp)/i;
  const SENSITIVE_META = /(password|passcode|credit.?card|card.?number|cvv|cvc|ssn|one.?time|otp|secret.?key|api.?key)/i;
  const isSensitive = (el) => {
    if (!el || el.nodeType !== 1) return false;
    const t = (el.getAttribute("type") || "").toLowerCase();
    if (t === "password" || t === "hidden") return true;
    const ac = el.getAttribute("autocomplete") || "";
    if (SENSITIVE_AC.test(ac)) return true;
    const meta = [
      el.getAttribute("name") || "",
      el.getAttribute("id") || "",
      el.getAttribute("aria-label") || "",
      el.getAttribute("placeholder") || "",
    ].join(" ");
    return SENSITIVE_META.test(meta);
  };

  const roleOf = (el) => {
    const explicit = el.getAttribute("role");
    if (explicit) return explicit;
    const map = {
      A: "link", BUTTON: "button", SELECT: "combobox", TEXTAREA: "textbox",
      H1: "heading", H2: "heading", H3: "heading", H4: "heading", H5: "heading", H6: "heading",
      NAV: "navigation", IMG: "image",
    };
    if (el.tagName === "INPUT") {
      const t = (el.getAttribute("type") || "text").toLowerCase();
      if (t === "checkbox" || t === "radio") return t;
      if (t === "submit" || t === "button") return "button";
      return "textbox";
    }
    return map[el.tagName] || "generic";
  };

  const visText = (el) => {
    let out = "";
    let seen = 0;
    let n;
    const tw = document.createTreeWalker(el, NodeFilter.SHOW_ELEMENT | NodeFilter.SHOW_TEXT, {
      acceptNode(x) {
        if (++seen > 80) return NodeFilter.FILTER_REJECT;
        if (x.nodeType === 1) {
          if (["SCRIPT", "STYLE", "NOSCRIPT", "TEMPLATE"].includes(x.tagName)) return NodeFilter.FILTER_REJECT;
          if (x.getAttribute && x.getAttribute("aria-hidden") === "true") return NodeFilter.FILTER_REJECT;
          if (!VIS(x)) return NodeFilter.FILTER_REJECT;
          return NodeFilter.FILTER_SKIP;
        }
        return NodeFilter.FILTER_ACCEPT;
      },
    });
    while ((n = tw.nextNode())) {
      out += n.nodeValue + " ";
      if (out.length >= 140) break;
    }
    return out;
  };

  const nameOf = (el, deep) => {
    if (isSensitive(el)) return "[redacted]";
    const lbl = el.getAttribute("aria-label") || el.getAttribute("placeholder") ||
      el.getAttribute("title") || el.getAttribute("alt");
    if (lbl) return lbl.trim().slice(0, 100);
    if (el.tagName === "INPUT" && (el.getAttribute("type") || "") === "submit") return el.value;
    const txt = Array.from(el.childNodes)
      .filter((n) => n.nodeType === 3).map((n) => n.textContent).join(" ").trim();
    return (txt || (deep ? visText(el) : "")).replace(/\s+/g, " ").trim().slice(0, 100);
  };

  const interactive = (el) => {
    if (["A", "BUTTON", "INPUT", "SELECT", "TEXTAREA", "SUMMARY"].includes(el.tagName)) return true;
    if (el.getAttribute("onclick") != null || el.getAttribute("tabindex") != null) return true;
    const r = el.getAttribute("role");
    return r === "button" || r === "link" || el.getAttribute("contenteditable") === "true";
  };

  const refFor = (el) => {
    const existing = S.byEl.get(el);
    if (existing && S.byId[existing] && S.byId[existing].deref() === el) return existing;
    const ref = "ref_" + ++S.counter;
    S.byId[ref] = new WeakRef(el);
    S.byEl.set(el, ref);
    return ref;
  };

  const SU = (u) => {
    try {
      const url = new URL(u, location.href);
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
      return url.href.slice(0, 400);
    } catch (_) {
      return String(u).slice(0, 200);
    }
  };

  const lines = [];
  const limit = Math.min(Math.max(1, maxChars || 20000), 100000);
  const MAX_DEPTH = 200;
  let count = 0;
  let visited = 0;
  const stack = document.body ? [{ el: document.body, depth: 0 }] : [];
  while (stack.length) {
    const { el, depth } = stack.pop();
    if (count >= 8000 || ++visited > 25000) break;
    if (["SCRIPT", "STYLE", "META", "LINK", "NOSCRIPT", "TITLE", "TEMPLATE"].includes(el.tagName)) continue;
    if (el.getAttribute && el.getAttribute("aria-hidden") === "true") continue;
    let cs = null;
    try { cs = getComputedStyle(el); } catch (_) {}
    if (cs && (cs.display === "none" || cs.opacity === "0" || cs.contentVisibility === "hidden")) continue;
    let emitted = false;
    if (VIS(el) && onScreen(el)) {
      const role = roleOf(el);
      const inter = interactive(el);
      const name = nameOf(el, inter || role !== "generic");
      const keep = inter || role !== "generic" || name.length >= 2;
      if (keep) {
        count++;
        const sensitive = isSensitive(el);
        let line = "  ".repeat(Math.min(depth, 12)) + role;
        if (name) line += ' "' + name.replace(/\\/g, "\\\\").replace(/"/g, '\\"') + '"';
        if (sensitive) {
          line += " (sensitive)";
        } else {
          const ref = refFor(el);
          line += " [" + ref + "]";
        }
        const href = !sensitive && el.getAttribute && el.getAttribute("href");
        if (href) line += ' href="' + SU(href) + '"';
        lines.push(line);
        emitted = true;
      }
    }
    if (depth < MAX_DEPTH) {
      const kids = el.children || [];
      for (let i = kids.length - 1; i >= 0; i--) {
        stack.push({ el: kids[i], depth: emitted ? depth + 1 : depth });
      }
    }
  }

  for (const k of Object.keys(S.byId)) if (!S.byId[k].deref()) delete S.byId[k];

  let out = lines.join("\n");
  let truncated = false;
  if (out.length > limit) {
    const cut = out.lastIndexOf("\n", limit);
    out = cut > 0 ? out.slice(0, cut) : out.slice(0, limit);
    truncated = true;
  }
  return {
    url: SU(location.href),
    title: document.title,
    content: out,
    truncated,
    viewport: { w: innerWidth, h: innerHeight },
  };
}

export function clickRef(ref) {
  const isSensitive = (el) => {
    if (!el || el.nodeType !== 1) return false;
    const t = (el.getAttribute("type") || "").toLowerCase();
    if (t === "password" || t === "hidden") return true;
    const ac = el.getAttribute("autocomplete") || "";
    if (/(password|cc-number|cc-csc|cc-exp|one-time-code|otp)/i.test(ac)) return true;
    const meta = [
      el.getAttribute("name") || "",
      el.getAttribute("id") || "",
      el.getAttribute("aria-label") || "",
      el.getAttribute("placeholder") || "",
    ].join(" ");
    return /(password|passcode|credit.?card|card.?number|cvv|cvc|ssn|one.?time|otp|secret.?key|api.?key)/i.test(meta) ||
      Boolean(el.closest && el.closest('input[type="password"]'));
  };
  const RR = (r) => {
    const S = window.__agyConnectorBridge || {};
    const w = S.byId && S.byId[r];
    return (w && w.deref()) || null;
  };
  const el = RR(ref);
  if (!el) return { ok: false, error: "ref not found: " + ref };
  if (!el.isConnected) return { ok: false, error: "element no longer in the page: " + ref };
  if (isSensitive(el)) return { ok: false, error: "blocked: cannot interact with sensitive password/payment/OTP field" };
  if (el.disabled) return { ok: false, error: "element is disabled: " + ref };
  el.scrollIntoView({ block: "center", inline: "center" });
  if (el.focus) el.focus();
  el.click();
  return { ok: true };
}

export function typeRef(ref, text, submit) {
  const isSensitive = (el) => {
    if (!el || el.nodeType !== 1) return false;
    const t = (el.getAttribute("type") || "").toLowerCase();
    if (t === "password" || t === "hidden") return true;
    const ac = el.getAttribute("autocomplete") || "";
    if (/(password|cc-number|cc-csc|cc-exp|one-time-code|otp)/i.test(ac)) return true;
    const meta = [
      el.getAttribute("name") || "",
      el.getAttribute("id") || "",
      el.getAttribute("aria-label") || "",
      el.getAttribute("placeholder") || "",
    ].join(" ");
    return /(password|passcode|credit.?card|card.?number|cvv|cvc|ssn|one.?time|otp|secret.?key|api.?key)/i.test(meta) ||
      Boolean(el.closest && el.closest('input[type="password"]'));
  };
  const RR = (r) => {
    const S = window.__agyConnectorBridge || {};
    const w = S.byId && S.byId[r];
    return (w && w.deref()) || null;
  };
  const el = RR(ref);
  if (!el) return { ok: false, error: "ref not found: " + ref };
  if (!el.isConnected) return { ok: false, error: "element no longer in the page: " + ref };
  if (isSensitive(el)) return { ok: false, error: "blocked: cannot type into sensitive password/payment/OTP field" };
  const tag = el.tagName;
  const NON_TEXT = ["button", "submit", "checkbox", "radio", "file", "image", "reset", "range", "color", "hidden"];
  const type = (el.getAttribute && (el.getAttribute("type") || "text").toLowerCase()) || "text";
  if (el.isContentEditable) {
    if (el.getAttribute("contenteditable") === "false") return { ok: false, error: "not editable: " + ref };
    el.scrollIntoView({ block: "center" });
    el.focus();
    try {
      document.execCommand("selectAll", false, null);
      document.execCommand("insertText", false, text);
    } catch (_) {
      el.textContent = text;
    }
    el.dispatchEvent(new InputEvent("input", { bubbles: true, data: text, inputType: "insertText" }));
  } else if (tag === "TEXTAREA" || (tag === "INPUT" && !NON_TEXT.includes(type))) {
    if (el.disabled) return { ok: false, error: "field is disabled: " + ref };
    if (el.readOnly) return { ok: false, error: "field is read-only: " + ref };
    el.scrollIntoView({ block: "center" });
    if (el.focus) el.focus();
    const proto = tag === "TEXTAREA" ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
    const setter = Object.getOwnPropertyDescriptor(proto, "value");
    if (setter && setter.set) setter.set.call(el, text);
    else el.value = text;
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
  } else {
    return { ok: false, error: "not a text field (use click for checkboxes/buttons): " + ref };
  }
  if (submit) {
    const form = el.form;
    if (form) form.requestSubmit ? form.requestSubmit() : form.submit();
    else el.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true }));
  }
  return { ok: true };
}

export function scrollPage(ref, dy, to) {
  const RR = (r) => {
    const S = window.__agyConnectorBridge || {};
    const w = S.byId && S.byId[r];
    return (w && w.deref()) || null;
  };
  if (to === "bottom") { window.scrollTo({ top: document.body.scrollHeight, behavior: "smooth" }); return { ok: true, to }; }
  if (to === "top") { window.scrollTo({ top: 0, behavior: "smooth" }); return { ok: true, to }; }
  if (ref) {
    const el = RR(ref);
    if (el) { el.scrollIntoView({ block: "center", behavior: "smooth" }); return { ok: true }; }
    return { ok: false, error: "ref not found: " + ref };
  }
  window.scrollBy({ top: dy || window.innerHeight * 0.8, behavior: "smooth" });
  return { ok: true };
}

export function hoverRef(ref) {
  const isSensitive = (el) => {
    if (!el || el.nodeType !== 1) return false;
    const t = (el.getAttribute("type") || "").toLowerCase();
    if (t === "password" || t === "hidden") return true;
    const ac = el.getAttribute("autocomplete") || "";
    if (/(password|cc-number|cc-csc|cc-exp|one-time-code|otp)/i.test(ac)) return true;
    const meta = [
      el.getAttribute("name") || "",
      el.getAttribute("id") || "",
      el.getAttribute("aria-label") || "",
      el.getAttribute("placeholder") || "",
    ].join(" ");
    return /(password|passcode|credit.?card|card.?number|cvv|cvc|ssn|one.?time|otp|secret.?key|api.?key)/i.test(meta) ||
      Boolean(el.closest && el.closest('input[type="password"]'));
  };
  const RR = (r) => {
    const S = window.__agyConnectorBridge || {};
    const w = S.byId && S.byId[r];
    return (w && w.deref()) || null;
  };
  const el = RR(ref);
  if (!el) return { ok: false, error: "ref not found: " + ref };
  if (!el.isConnected) return { ok: false, error: "element no longer in the page: " + ref };
  if (isSensitive(el)) return { ok: false, error: "blocked: cannot hover sensitive password/payment/OTP field" };
  el.scrollIntoView({ block: "center" });
  const r = el.getBoundingClientRect();
  const x = r.left + r.width / 2;
  const y = r.top + r.height / 2;
  for (const type of ["pointerover", "mouseover", "pointerenter", "mouseenter", "mousemove"]) {
    el.dispatchEvent(new MouseEvent(type, { bubbles: true, cancelable: true, clientX: x, clientY: y }));
  }
  return { ok: true, synthetic: true };
}

export function pressKey(key, ref) {
  const isSensitive = (el) => {
    if (!el || el.nodeType !== 1) return false;
    const t = (el.getAttribute("type") || "").toLowerCase();
    if (t === "password" || t === "hidden") return true;
    const ac = el.getAttribute("autocomplete") || "";
    if (/(password|cc-number|cc-csc|cc-exp|one-time-code|otp)/i.test(ac)) return true;
    const meta = [
      el.getAttribute("name") || "",
      el.getAttribute("id") || "",
      el.getAttribute("aria-label") || "",
      el.getAttribute("placeholder") || "",
    ].join(" ");
    return /(password|passcode|credit.?card|card.?number|cvv|cvc|ssn|one.?time|otp|secret.?key|api.?key)/i.test(meta) ||
      Boolean(el.closest && el.closest('input[type="password"]'));
  };
  const RR = (r) => {
    const S = window.__agyConnectorBridge || {};
    const w = S.byId && S.byId[r];
    return (w && w.deref()) || null;
  };
  let target = null;
  if (ref) {
    target = RR(ref);
    if (!target) return { ok: false, error: "ref not found: " + ref };
    if (!target.isConnected) return { ok: false, error: "element no longer in the page: " + ref };
  } else {
    target = document.activeElement || document.body;
  }
  if (isSensitive(target)) {
    return { ok: false, error: "blocked: cannot send keys to sensitive password/payment/OTP field" };
  }
  const parts = String(key).split("+");
  const k = parts.pop();
  const mods = parts.map((p) => p.toLowerCase());
  const code = k.length === 1 ? "Key" + k.toUpperCase() : k;
  const opt = {
    key: k,
    code,
    bubbles: true,
    cancelable: true,
    ctrlKey: mods.includes("control") || mods.includes("ctrl"),
    shiftKey: mods.includes("shift"),
    altKey: mods.includes("alt"),
    metaKey: mods.includes("meta") || mods.includes("cmd"),
  };
  if (target.focus) target.focus();
  target.dispatchEvent(new KeyboardEvent("keydown", opt));
  target.dispatchEvent(new KeyboardEvent("keyup", opt));
  const H = window.innerHeight;
  const scroll = {
    PageDown: H * 0.9, PageUp: -H * 0.9, ArrowDown: 80, ArrowUp: -80,
    Home: -1e9, End: 1e9, " ": H * 0.9, Space: H * 0.9,
  };
  if (k in scroll) window.scrollBy({ top: scroll[k], behavior: "smooth" });
  return { ok: true, key, synthetic: true };
}

export function selectOption(ref, value, label) {
  const isSensitive = (el) => {
    if (!el || el.nodeType !== 1) return false;
    const ac = el.getAttribute("autocomplete") || "";
    if (/(password|cc-number|cc-csc|cc-exp|one-time-code|otp)/i.test(ac)) return true;
    const meta = [
      el.getAttribute("name") || "",
      el.getAttribute("id") || "",
      el.getAttribute("aria-label") || "",
      el.getAttribute("placeholder") || "",
    ].join(" ");
    return /(password|passcode|credit.?card|card.?number|cvv|cvc|ssn|one.?time|otp|secret.?key|api.?key)/i.test(meta);
  };
  const RR = (r) => {
    const S = window.__agyConnectorBridge || {};
    const w = S.byId && S.byId[r];
    return (w && w.deref()) || null;
  };
  const el = RR(ref);
  if (!el) return { ok: false, error: "ref not found: " + ref };
  if (!el.isConnected) return { ok: false, error: "element no longer in the page: " + ref };
  if (isSensitive(el)) return { ok: false, error: "blocked: cannot modify sensitive payment/auth field" };
  if (el.tagName !== "SELECT") return { ok: false, error: "not a <select>: " + ref };
  if (el.disabled) return { ok: false, error: "select is disabled: " + ref };
  let match = null;
  for (const o of el.options) {
    if (value != null && o.value === value) { match = o; break; }
    if (label != null && o.textContent.trim() === String(label).trim()) { match = o; break; }
  }
  if (!match) {
    const needle = String(value != null ? value : label || "").toLowerCase();
    for (const o of el.options) {
      if (o.textContent.trim().toLowerCase().includes(needle)) { match = o; break; }
    }
  }
  if (!match) return { ok: false, error: "option not found" };
  el.value = match.value;
  el.dispatchEvent(new Event("input", { bubbles: true }));
  el.dispatchEvent(new Event("change", { bubbles: true }));
  return { ok: true, selected: match.textContent.trim(), value: match.value };
}

export function dragRefs(from, to) {
  const isSensitive = (el) => {
    if (!el || el.nodeType !== 1) return false;
    const t = (el.getAttribute("type") || "").toLowerCase();
    if (t === "password" || t === "hidden") return true;
    const ac = el.getAttribute("autocomplete") || "";
    if (/(password|cc-number|cc-csc|cc-exp|one-time-code|otp)/i.test(ac)) return true;
    const meta = [
      el.getAttribute("name") || "",
      el.getAttribute("id") || "",
      el.getAttribute("aria-label") || "",
      el.getAttribute("placeholder") || "",
    ].join(" ");
    return /(password|passcode|credit.?card|card.?number|cvv|cvc|ssn|one.?time|otp|secret.?key|api.?key)/i.test(meta);
  };
  const RR = (r) => {
    const S = window.__agyConnectorBridge || {};
    const w = S.byId && S.byId[r];
    return (w && w.deref()) || null;
  };
  const a = RR(from);
  const b = RR(to);
  if (!a || !b) return { ok: false, error: "ref not found (from/to)" };
  if (!a.isConnected || !b.isConnected) return { ok: false, error: "element no longer in the page" };
  if (isSensitive(a) || isSensitive(b)) return { ok: false, error: "blocked: cannot drag sensitive password/payment/OTP field" };
  const dt = new DataTransfer();
  const rb = b.getBoundingClientRect();
  const ra = a.getBoundingClientRect();
  const fire = (el, type, x, y) => el.dispatchEvent(
    new DragEvent(type, { bubbles: true, cancelable: true, dataTransfer: dt, clientX: x, clientY: y }),
  );
  fire(a, "dragstart", ra.left + ra.width / 2, ra.top + ra.height / 2);
  fire(b, "dragenter", rb.left + rb.width / 2, rb.top + rb.height / 2);
  fire(b, "dragover", rb.left + rb.width / 2, rb.top + rb.height / 2);
  fire(b, "drop", rb.left + rb.width / 2, rb.top + rb.height / 2);
  fire(a, "dragend", rb.left + rb.width / 2, rb.top + rb.height / 2);
  return { ok: true, synthetic: true };
}

export function findText(text) {
  const q = String(text || "").trim().toLowerCase();
  if (q.length < 2) return { ok: false, error: "search text too short" };
  const VIS = (el) => {
    try {
      if (el.checkVisibility) {
        return el.checkVisibility({
          opacityProperty: true,
          visibilityProperty: true,
          contentVisibilityAuto: true,
          checkOpacity: true,
          checkVisibilityCSS: true,
        });
      }
    } catch (_) {}
    const s = getComputedStyle(el);
    return !(s.display === "none" || s.visibility === "hidden" || s.opacity === "0");
  };
  const skip = { SCRIPT: 1, STYLE: 1, NOSCRIPT: 1, TEMPLATE: 1, HEAD: 1 };
  let budget = 40000;
  const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT, {
    acceptNode(n) {
      if (--budget < 0) return NodeFilter.FILTER_REJECT;
      const p = n.parentElement;
      if (!p || skip[p.tagName] || !n.nodeValue) return NodeFilter.FILTER_REJECT;
      if (p.closest && p.closest('[aria-hidden="true"]')) return NodeFilter.FILTER_REJECT;
      if (!VIS(p)) return NodeFilter.FILTER_REJECT;
      return NodeFilter.FILTER_ACCEPT;
    },
  });
  let n;
  let hits = 0;
  let first = null;
  while ((n = walker.nextNode()) && hits < 500) {
    if (n.nodeValue.toLowerCase().includes(q)) {
      hits++;
      if (!first) first = n.parentElement;
    }
  }
  if (first) first.scrollIntoView({ block: "center", behavior: "smooth" });
  return { ok: true, matches: hits, scrolledToFirst: !!first, bounded: budget < 0 || hits >= 500 };
}

export function readText(maxChars) {
  const cap = Math.min(Math.max(1, maxChars || 20000), 100000);
  const VIS = (el) => {
    try {
      if (el.checkVisibility) {
        return el.checkVisibility({
          opacityProperty: true,
          visibilityProperty: true,
          contentVisibilityAuto: true,
          checkOpacity: true,
          checkVisibilityCSS: true,
        });
      }
    } catch (_) {}
    const s = getComputedStyle(el);
    return !(s.display === "none" || s.visibility === "hidden" || s.opacity === "0");
  };
  const SU = (u) => {
    try {
      const url = new URL(u, location.href);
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
      return url.href.slice(0, 400);
    } catch (_) {
      return String(u).slice(0, 200);
    }
  };
  const skip = { SCRIPT: 1, STYLE: 1, NOSCRIPT: 1, TEMPLATE: 1, HEAD: 1, TITLE: 1, META: 1, LINK: 1 };
  const root = document.body || document.documentElement;
  let budget = 40000;
  const w = document.createTreeWalker(root, NodeFilter.SHOW_TEXT, {
    acceptNode(n) {
      if (--budget < 0) return NodeFilter.FILTER_REJECT;
      const p = n.parentElement;
      if (!p || skip[p.tagName] || !n.nodeValue || !n.nodeValue.trim()) return NodeFilter.FILTER_REJECT;
      if (p.closest && p.closest('[aria-hidden="true"]')) return NodeFilter.FILTER_REJECT;
      if (!VIS(p)) return NodeFilter.FILTER_REJECT;
      return NodeFilter.FILTER_ACCEPT;
    },
  });
  const parts = [];
  let len = 0;
  let node;
  while ((node = w.nextNode())) {
    const s = node.nodeValue.trim();
    parts.push(s);
    len += s.length + 1;
    if (len >= cap) break;
  }
  const text = parts.join(" ").replace(/\n{3,}/g, "\n\n");
  return { url: SU(location.href), text: text.slice(0, cap), truncated: len >= cap || budget < 0 };
}

export function refRect(ref) {
  const isSensitive = (el) => {
    if (!el || el.nodeType !== 1) return false;
    const t = (el.getAttribute("type") || "").toLowerCase();
    if (t === "password" || t === "hidden") return true;
    const ac = el.getAttribute("autocomplete") || "";
    if (/(password|cc-number|cc-csc|cc-exp|one-time-code|otp)/i.test(ac)) return true;
    const meta = [
      el.getAttribute("name") || "",
      el.getAttribute("id") || "",
      el.getAttribute("aria-label") || "",
      el.getAttribute("placeholder") || "",
    ].join(" ");
    return /(password|passcode|credit.?card|card.?number|cvv|cvc|ssn|one.?time|otp|secret.?key|api.?key)/i.test(meta) ||
      Boolean(el.closest && el.closest('input[type="password"]'));
  };
  const RR = (r) => {
    const S = window.__agyConnectorBridge || {};
    const w = S.byId && S.byId[r];
    return (w && w.deref()) || null;
  };
  const el = RR(ref);
  if (!el) return { ok: false, error: "ref not found: " + ref };
  if (!el.isConnected) return { ok: false, error: "element no longer in the page: " + ref };
  if (isSensitive(el)) return { ok: false, error: "blocked: cannot interact with sensitive password/payment/OTP field" };
  const VIS = (x) => {
    try {
      if (x.checkVisibility) {
        return x.checkVisibility({
          opacityProperty: true,
          visibilityProperty: true,
          contentVisibilityAuto: true,
          checkOpacity: true,
          checkVisibilityCSS: true,
        });
      }
    } catch (_) {}
    const s = getComputedStyle(x);
    return !(s.display === "none" || s.visibility === "hidden" || s.opacity === "0");
  };
  if (!VIS(el)) return { ok: false, error: "element is not visible: " + ref };
  el.scrollIntoView({ block: "center", inline: "center" });
  const r = el.getBoundingClientRect();
  if (r.width === 0 && r.height === 0) return { ok: false, error: "element has no box: " + ref };
  return { ok: true, x: Math.round(r.left + r.width / 2), y: Math.round(r.top + r.height / 2) };
}

export function focusRef(ref, mustEdit) {
  const isSensitive = (el) => {
    if (!el || el.nodeType !== 1) return false;
    const t = (el.getAttribute("type") || "").toLowerCase();
    if (t === "password" || t === "hidden") return true;
    const ac = el.getAttribute("autocomplete") || "";
    if (/(password|cc-number|cc-csc|cc-exp|one-time-code|otp)/i.test(ac)) return true;
    const meta = [
      el.getAttribute("name") || "",
      el.getAttribute("id") || "",
      el.getAttribute("aria-label") || "",
      el.getAttribute("placeholder") || "",
    ].join(" ");
    return /(password|passcode|credit.?card|card.?number|cvv|cvc|ssn|one.?time|otp|secret.?key|api.?key)/i.test(meta) ||
      Boolean(el.closest && el.closest('input[type="password"]'));
  };
  const RR = (r) => {
    const S = window.__agyConnectorBridge || {};
    const w = S.byId && S.byId[r];
    return (w && w.deref()) || null;
  };
  let el = null;
  if (ref != null) {
    el = RR(ref);
    if (!el) return { ok: false, error: "ref not found: " + ref };
    if (!el.isConnected) return { ok: false, error: "element no longer in the page: " + ref };
  } else {
    el = document.activeElement;
    if (el && isSensitive(el)) {
      return { ok: false, error: "blocked: focused element is a sensitive password/payment/OTP field" };
    }
    return { ok: true };
  }
  if (isSensitive(el)) return { ok: false, error: "blocked: cannot focus sensitive password/payment/OTP field" };
  if (mustEdit) {
    const NON_TEXT = ["button", "submit", "checkbox", "radio", "file", "image", "reset", "range", "color", "hidden"];
    const tag = el.tagName;
    const editable = (el.isContentEditable && el.getAttribute("contenteditable") !== "false") ||
      (tag === "TEXTAREA" && !el.disabled && !el.readOnly) ||
      (tag === "INPUT" && !el.disabled && !el.readOnly &&
        !NON_TEXT.includes((el.getAttribute("type") || "text").toLowerCase()));
    if (!editable) return { ok: false, error: "not an editable text field: " + ref };
  }
  el.scrollIntoView({ block: "center" });
  if (el.focus) el.focus();
  return { ok: true };
}

export function collectRedactionGeometry() {
  const viewport = window.visualViewport;
  if (!document.documentElement || !viewport || viewport.scale !== 1 ||
      viewport.offsetLeft !== 0 || viewport.offsetTop !== 0) {
    return null;
  }
  const rects = [];
  const isTopLevelPdf = document.contentType === "application/pdf";
  const SENSITIVE_AC = /(password|cc-number|cc-csc|cc-exp|one-time-code|otp)/i;
  const SENSITIVE_META = /(password|passcode|credit.?card|card.?number|cvv|cvc|ssn|one.?time|otp|secret.?key|api.?key)/i;

  function collect(root) {
    for (const element of root.querySelectorAll("*")) {
      const type = element.getAttribute("type") || "";
      if (isTopLevelPdf && element.tagName === "EMBED" && type.toLowerCase() === "application/pdf") {
        continue;
      }
      const shadow = (typeof chrome !== "undefined" && chrome.dom && typeof chrome.dom.openOrClosedShadowRoot === "function" &&
        element.namespaceURI === "http://www.w3.org/1999/xhtml")
        ? chrome.dom.openOrClosedShadowRoot(element)
        : element.shadowRoot;
      if (shadow && !collect(shadow)) return false;

      const autocomplete = element.getAttribute("autocomplete") || "";
      const metadata = ["name", "id", "aria-label", "placeholder"]
        .map((name) => element.getAttribute(name) || "")
        .join(" ");

      if (["IFRAME", "FRAME", "FENCEDFRAME", "OBJECT", "EMBED"].includes(element.tagName) ||
          /^password$/i.test(type) ||
          SENSITIVE_AC.test(autocomplete) ||
          SENSITIVE_META.test(metadata)) {
        const { left, top, right, bottom } = element.getBoundingClientRect();
        if (![left, top, right, bottom].every(Number.isFinite)) return false;
        if (right > left && bottom > top && right > 0 && bottom > 0 &&
            left < viewport.width && top < viewport.height) {
          rects.push({ left, top, right, bottom });
        }
      }
    }
    return true;
  }

  if (!collect(document)) return null;
  return {
    pageX: viewport.pageLeft,
    pageY: viewport.pageTop,
    width: viewport.width,
    height: viewport.height,
    innerWidth: window.innerWidth,
    innerHeight: window.innerHeight,
    dpr: window.devicePixelRatio,
    rects,
  };
}

export function setOverlay(active) {
  const ID = "__agy_connector_overlay__";
  const existing = document.getElementById(ID);
  if (!active) { if (existing) existing.remove(); return; }
  if (existing) return;
  const box = document.createElement("div");
  box.id = ID;
  box.setAttribute("aria-hidden", "true");
  box.style.cssText = "position:fixed;inset:0;pointer-events:none;z-index:2147483646;" +
    "box-shadow:inset 0 0 0 3px rgba(56,189,248,.9), inset 0 0 24px rgba(56,189,248,.35);" +
    "transition:opacity .2s;";
  document.documentElement.appendChild(box);
}
