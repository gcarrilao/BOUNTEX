# P1 — Multi-context browser (identity ⇄ live session)

**Status:** P1a DONE (cookie bridge) · P1b DONE (concurrent browser pool) · **Depends on:** P0 · **Unblocks:** P2

P1b shipped the concurrent pool: `server/browserpool.go` — one `*sharedBrowser`
per profile scope (per task/session/run or `identity-<as>`), each its own Chromium
process + isolated profile; cap 8 with LRU eviction that spares busy browsers
(`sharedBrowser.Busy()`). The single-browser serialization is gone: agent runs
resolve `pool.For(browserProfileScope(ri))` (assembly.go), so several role/task
browsers run at once. Endpoints are scope-aware (`?scope=`, default = most-active
`Primary()`), new `GET /api/browser/list` + `POST /api/browser/start {as}` launch a
browser bound to an identity; `ask_operator` and the cookie bridge resolve the run's
pooled browser (`poolBrowserBridge`). Web UI (`function/browser/page.tsx`) gains a
browser selector feeding `?scope=` into status/stream/control/input. Go side
build/vet/test green (incl. `TestBrowserPool`); the web changes need `npm run check`
(no node_modules in the dev sandbox to typecheck here).

P1a shipped the identity⇄browser bridge instead of per-identity profiles: the
profile is fixed per run at assembly (see the architecture finding below), so
profile-switching mid-run does not fit. Instead the browser is a scratchpad you
log a role into, and the **identity is the per-role cookie store**:
- `browser_harvest{as}` — read the live browser session's cookies for the
  identity's host (CDP `Storage.getCookies`) into the identity's sealed parts.
- `browser_seed{as}` — inject an identity's stored cookies into the browser
  (`Storage.setCookies`) to resume a role without re-login.
Implemented in `server/sharedbrowser_cookies.go` (GetCookies/SetCookies on
`*sharedBrowser`) + agent tools in `agent/tools_identity_browser.go`, wired via a
nil-safe `browserBridge` interface (`Worker.SetBrowser` ← `s.browser`). Sequential
(one browser), reusing the whole tested lease/takeover/screencast machinery.
Build/vet green; pure cookie helpers unit-tested. **P1b** (pool of browsers keyed
by identity for true concurrency + UI view selection) is deferred.

## Goal

Run **one live browser context per identity, concurrently**, so account A and B
can hold their own session/cookie-jar at the same time — the visible half of the
north-star UX. Today `server/sharedbrowser.go` is single-profile and **restarts
Chromium on scope change** (`Ensure()` → `stopLocked()` + relaunch), serialized
by a 90s single-holder lease (`sbLease`). That blocker is removed here.

## Design — extend, don't rewrite

ARTEX's CDP layer already speaks the raw `Target.*` domain
(`sharedbrowser.go:444/699/1004/1023`). So:

1. Keep **one** Chromium. Per identity: `Target.createBrowserContext{ proxyServer,
   proxyBypassList }` → a `browserContextId` = isolated cookie jar routed through
   that identity's **tagged upstream** (native equivalent of OpenProxy's
   per-identity loopback listener + `history_search{as}`).
2. Open its tab with `Target.createTarget{ url, browserContextId }`; attach via
   `attachToTarget{flatten}` (already implemented); route per-context `sessionId`.
3. `browser_launch{as:"<name>"}` = get-or-create the context for that identity,
   seed cookies from the sealed identity snapshot (`restore_identity`), **tag all
   its capture rows with the identity** (`as`).
4. Replace the single-holder lease with a **per-context lease** so N role
   sessions run at once; the web-UI screencast selects which context to view.
   Operator takeover (CAPTCHA/OTP) stays as today, now per context.

## Surface

Tools: `browser_launch{as}`, `browser_navigate`, `browser_act`, `browser_read`,
`browser_list`, `browser_close`. Capture tagging: every exchange carries the
identity; `history{as}` filters by it (consumed by P3).

## Architecture finding (2026-12-01) — the profile is fixed per run

The browser is driven by **playwright-mcp** (external), and `prepareSharedBrowserMCP`
(server/sharedbrowser_guard.go) computes `browserProfileScope(ri)` from `RunInfo`
and calls `b.Ensure(scope,…)` **at run assembly, before any tool call**. So the
browser's profile/identity is **fixed for the whole run** — a `browser_launch{as}`
that switches identity mid-run does not fit (the MCP connection would need
re-preparation, which doesn't happen). This forks P1:

- **(B) Per-identity profile, sequential** — the run's browser profile =
  `identity-<as>` (isolated cookies via the existing `profileDirFor`), chosen when
  the run is identity-scoped, + a `browser_harvest` tool/auto-harvest that reads
  the profile's cookies (CDP `Network.getCookies`) into the identity's sealed
  parts. One identity's browser live at a time. Reuses the whole tested
  single-browser + lease machinery. Small, matches the **setup** workflow (log in
  role A → harvest → role B …). Attribution for attacks rides P0b `SendAs`, not the
  browser. **Recommended as P1a.**
- **(A) Browser pool, concurrent** — a pool of `*sharedBrowser` keyed by identity
  profile (N Chromium processes), each playwright-mcp run pointed at one; true
  concurrency. Cost: pool lifecycle + resource cap + **UI live-view must pick which
  identity's browser to show** + per-instance lease. The "right" end-state for
  several live role-browsers at once, but large. **P1b (deferred).**

Decision pending operator: do P1a now (sequential, reuses everything) and defer
the pool, or go straight to the pool.

## Key risks / decisions

- **Capture tagging** is the critical integration point: traffic captured in a
  context must land with its `as` so P3's `authz_matrix` can key on it. Decide
  the tag path (per-context upstream port → identity, or CDP network events).
- `persist` snapshots a context's cookies on close; `restore_identity` injects
  only that identity's snapshot (cross-identity relaunch refused).
- Resource ceiling: cap concurrent contexts; idle-evict on lease expiry.

## Acceptance

1. Two identities launched → two tabs, two cookie jars, both live, no restart.
2. Traffic from each context is tagged with its identity; `history{as}` splits.
3. Operator can view/drive either context; takeover still works.
4. Closing one context does not disturb the other.
