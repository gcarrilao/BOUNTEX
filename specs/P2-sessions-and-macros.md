# P2 — Sessions & login macros (keep-alive)

**Status:** P2a DONE (headless HTTP re-login) · P2b (browser macro record/replay, scheduling, session rules) deferred · **Depends on:** P0, P1 · **Unblocks:** hands-off runs

P2a shipped `identity_refresh{as, from_seq}` (`agent/tools_identity_refresh.go`):
replays a captured login request verbatim (not injecting the identity's stale
session cookie), harvests the response `Set-Cookie` via `identity.PartsFromHeads`
+ `identity.MergeCookies` into the identity's stored cookies, then re-checks
liveness (`Service.Check`). Scope-gated, headless (no browser). Validity probing
was already delivered by `identity_check` (P0). Build/vet/test green.

**P2b deferred:** browser login-macro record/replay (fights the playwright-mcp
single-profile-per-run model, like P1b), scheduled hands-off re-auth (a
watch/cron loop), multi-step login chains with param extraction (CSRF token
carried response→request), and declarative session rules.

## Goal

Keep each role's session alive without the operator babysitting it: detect when
an identity's session died, and re-establish it by replaying a recorded login
macro headless. Mints each identity's `credential_id` → live session loop.

## Parts

**`session/` package**
- Per-identity cookie jar is the identity's sealed `parts` (P0) + its browser
  context jar (P1); advance it passively from in-scope `Set-Cookie` on captured
  traffic (watcher; sends nothing; ignores replayed rows).
- `validity` probe — on tool sends only (never proxied browser traffic): detect
  logged-out (status/redirect/marker); on invalid → run recovery macro.
- Session rules (ordered actions: `add_jar_cookies`, `set_header`, `set_param`,
  `check_validity`, `run_macro`), scoped by tool/url.

**`macro/` package**
- **Browser login macro** — record navigate/type/click/select steps (headful,
  capturing **both** tool-driven and operator-manual actions via the P1 shared
  browser — ARTEX's operator-takeover is the natural recorder), replay
  **headless** so invisible anti-bot tokens mint unattended.
- **HTTP-replay macro** — replay captured login requests with param derivation;
  secrets stored as `identity.part` references, never inlined.
- `provide_input` — supply a mid-login OTP/value to a paused macro (sealed,
  redacted, never sent to the model).

**Identity lifecycle (P0b completion)**
- `identity_refresh{id, macro}` — run the macro, then `auth_check` gives the
  authoritative `authenticated | needs_login` verdict; `pin_principal` guards
  against refreshing into a different account.

## Surface

`macro_record`, `macro_set`, `macro_test`, `macro_get/list/forget`,
`macro_provide_input`; `session_rule_set/get/list/forget`; `identity_refresh`.

## Acceptance

1. Record a login macro headful (with an OTP via `provide_input`) → replay
   headless re-establishes the session (`identity_check` → live).
2. Passive watcher advances a live identity's cookies from its own traffic.
3. A send whose session died triggers the recovery macro and retries, bounded.
4. CAPTCHA that cannot be auto-solved → `needs_login` (re-record once headful).
