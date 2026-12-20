---
name: auth-recon
description: "Invoke this skill when the task goal is to identify and record a program's authentication machinery — its login, SSO/OAuth, re-auth and token-refresh methods, the session material, a liveness oracle and the session TTL — so later recon and pentest can reuse the session instead of re-discovering it. Read the client JS, not just the traffic; verify the reauth recipe; end with record_auth."
---

# Auth recon (map and verify a program's auth / reauth / refresh machinery)

Under an **authorized** engagement, your job is to produce ONE verified `AuthArtifact`
for the target via `record_auth`: every auth entry point, where the session lives,
a liveness oracle you proved discriminates, the session TTL, the JS you read, and a
reauth recipe you proved renews the session (or marked `hitl_required`). You do the
thinking — read the captured traffic AND the client JS and reason about every leg;
the gate only checks your output is complete and verified. **No attacks.** This is
recon of the auth surface so recon and pentest can send authenticated requests and
re-authenticate on their own.

## What "done" means (the record_auth contract — all six, or it is rejected)

- **login_legs** — every auth entry point you can find, not just the obvious one:
  `login`, `sso`, `oauth`, `magic_link`, `mfa`, `device`, `refresh`, `logout`. Each
  with method + url + the captured seq that evidences it.
- **session_material** — where the session lives: the session cookie name(s)
  (prefer `__Host-`/`__Secure-`) and/or `bearer`.
- **liveness_oracle** — an endpoint you probed **both** with a live session and
  anonymously, whose status **differs** (2xx authed, something else anon). A
  200-for-anyone endpoint is a false oracle; keep looking.
- **refresh** — the reauth recipe (declarative steps) that you **verified** renews
  the session, or `hitl_required: true` if it needs a human (CAPTCHA/SMS/OTP).
- **ttl_seconds** — the session lifetime, from a JWT `exp-iat`, a body `expires_in`,
  or the session cookie `Max-Age`.
- **js_reviewed** — the client JS files you actually read for the machinery.

## Phase 1 — mint the identity from the captured session

The operator has already logged in; a logged-in exchange is in the capture. Mint a
first-class identity from it so you can act **as** the session:

1. Find a captured logged-in request (it carries the session cookie / bearer) and
   note its `seq`. `authz_candidates` surfaces captured endpoints with sample seqs;
   the task brief / goal may name one.
2. `identity_set{ name:"owner", from_seq:<seq>, host:"<scheme://host>" }` to seal its
   cookie/bearer into an identity. Set `auth_check` to a candidate liveness URL.
3. `identity_check{ name:"owner" }` — confirm it reports live. If not, the capture is
   stale; record what you found and mark the recipe `hitl_required`.

## Phase 2 — map every auth leg (traffic + JS, not just paths)

Enumerate the auth surface from two sources, and reconcile them:

- **Traffic**: the captured login POST and its `Set-Cookie`, any `csrf`/`xsrf`
  endpoint, `*/refresh`/`*/jwt/refresh`/`token`, `session`/`me`/`profile`,
  `sso`/`oauth`, `logout`. Replay the obvious ones **as the identity** (through the
  proxy) only to read behaviour — no mutation.
- **The client JS** (mandatory): download the first-party bundles and read them.
  ```
  curl -s <bundle.js> | grep -nEi 'refresh|jwt|token|csrf|xsrf|session|login|sso|oauth|localStorage|sessionStorage|setInterval|expires_in|exp\b'
  ```
  The JS is where the **refresh mechanism** lives: which endpoint renews the token,
  on what schedule, what rotates, where it is stored. List the files you read in
  `js_reviewed`.

Record each leg (kind/method/url/evidence) for `login_legs`.

## Phase 3 — session material + TTL

From the login/refresh responses and the JS: the session cookie name(s) (note
`__Host-`/`__Secure-` prefixes, `Max-Age`, `HttpOnly`, `SameSite`) and/or a bearer.
Estimate the TTL: decode a JWT (`exp` − `iat`), read a body `expires_in`, or use the
cookie `Max-Age`. Put the number in `ttl_seconds` and say where it came from.

## Phase 4 — a liveness oracle that discriminates

Pick an authed endpoint (a `session`/`me`/`profile`/account endpoint, or a BFF call
that returns account data). Probe it **twice**: once as the identity, once with no
session. If the statuses differ (2xx authed vs 401/403 anon) it is a real oracle —
record `url`, `authed_status`, `anon_status`. If anon also gets 2xx, it is a false
oracle (public): try another. `authz_matrix{ from_seq:<oracle seq>, as:["owner"],
control:"anon" }` does the authed-vs-anon probe in one call.

## Phase 5 — build AND verify the reauth recipe

Write the recipe as declarative steps (e.g. GET csrf → extract token → POST refresh
with the token), with a `token_sink` (`cookie:<names>` or `bearer`). Then **prove it**:

- `identity_refresh{ name:"owner", from_seq:<login seq> }` replays the captured login,
  harvests the fresh cookies into the identity, and re-checks liveness. If liveness
  goes green again, set `verified: true`.
- If the only way to re-establish the session is a human step (CAPTCHA / SMS / OTP),
  set `hitl_required: true` and describe the browser_login macro needed.

Never set `verified: true` on an unproven recipe — the gate exists so a self-asserted
"it refreshes" cannot pass.

## Phase 6 — record it

Call `record_auth` with the full artifact (host, login_legs, session_material,
liveness_oracle, refresh, ttl_seconds, ttl_source, js_reviewed, identity_name). If it
reports missing parts, fill them and call again. The stored artifact + the minted
identity are what recon and pentest reuse — a complete, honest map beats a partial one.
