---
name: chrome-bridge
description: >-
  Control explicitly attached tabs in the user's real signed-in Chrome profile
  through Agy Connector (`bridge_*` MCP tools). Use when the user asks to
  inspect, read, screenshot, navigate, click, type, or automate a page open in
  their normal Chrome browser.
---

# Controlling Attached Chrome Tabs with Agy Connector

Agy Connector connects **this exact `agy` conversation** to the Chrome tabs the
user explicitly attached in the **Agy Connector** Chrome side panel.

## Workflow

1. **Check attachment first**: Call `bridge_status`.
   - If `attached: false`, ask the user to open the **Agy Connector** side panel
     in Chrome (`Ctrl+Shift+A` / `Cmd+Shift+A`), select this conversation, and
     attach a tab.
2. **Observe before acting**:
   - Call `bridge_snapshot` to inspect visible interactive elements and get
     `[ref_N]` handles.
   - Call `bridge_read` for bulk visible page text.
   - Call `bridge_screenshot` when layout, charts, or visual state matters.
3. **Interact deliberately**:
   - Click (`bridge_click`), type (`bridge_type`), select (`bridge_select`),
     hover (`bridge_hover`), scroll (`bridge_scroll`), or send keys
     (`bridge_key`).
   - Re-run `bridge_snapshot` after navigation or major DOM changes because old
     `ref_N` handles become stale when elements detach.
4. **Scoped multi-tab work**:
   - `bridge_tab` (`list`, `new`, `switch`, `close`) operates **only** on tabs
     attached to this conversation. Tabs opened with `bridge_tab(action="new")`
     are automatically attached to this conversation's scope.

## Security Boundaries

- Never manually set `_agy_scope` — the `PreToolUse` hook binds every tool call
  to this conversation with a single-use HMAC token.
- Password/sensitive form fields and secret URL query parameters are redacted
  inside the extension before leaving Chrome.
- `chrome://`, `file://`, extension pages, and Chrome Web Store pages cannot be
  controlled.
