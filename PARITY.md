# The port contract

This page is the canonical contract for the Rust and Go auth implementations.
The Rust core, the iron adapter, the Axum adapter and the Go package all follow
it. The remaining gaps are named in the feature matrix and notes below. The
manuals describe each host; this page is what must stay the same.

The HTML markup is not a compatibility promise. The operations, routes, status
codes, JSON field names, CSRF rules and security headers are.

## Implementations

| Layer | What it is | Session owner | Persistence |
|---|---|---|---|
| `iron-auth-core` | Framework-neutral service and neutral HTTP dispatch | Host `Session` trait | Host `AuthStore` trait |
| `iron::auth` | iron adapter over the core | iron `SessionStore` | iron `Database` and `AuthStore` |
| `iron-auth-axum` | Axum adapter over the core | `tower-sessions` | Host `AuthStore` |
| Go `auth` | Standalone `net/http` handler and service | Included in-memory `SessionStore` | Host `Store`; `MemoryStore` included |

## Feature matrix

| Capability | Rust core | iron adapter | Axum adapter | Go |
|---|---|---|---|---|
| Registration, sign-in, sign-out | Yes | Yes | Yes | Yes |
| Server-side sessions and rotation | Yes | Yes | Yes | Yes |
| CSRF on state-changing routes | Yes | Yes | Yes | Yes |
| Reset, confirmation, unlock | Yes | Yes | Yes | Yes |
| Magic links | Yes | Yes | Yes | Yes |
| Remember-me | Yes | Yes | Yes | Yes |
| Account page and editing | Yes | Yes | Yes | Yes |
| TOTP and recovery codes | Yes | Yes | Yes | Yes |
| A TOTP code is one-use for sign-in, disable and recovery-code regeneration | Yes | Yes | Yes | Yes |
| Multiple auth scopes (`auth.v2` envelope, per-scope cookies, CSRF and sign-out) | Yes | Yes | Yes | Yes |
| Scoped remember tokens, API tokens, TOTP challenges and OAuth state | Yes | Yes | Yes | Yes |
| Optional Google one-click | Core seam | `oauth` feature | `oauth` feature | `Config.Google` |
| Hashed API token service | Yes | Yes | Yes | Yes |
| API token management routes and HTML page | Yes | Yes | Yes | Yes |
| Per-account login throttle | Yes | Yes | Yes | Yes |
| Per-IP login throttle | Yes | Yes | Yes | Yes |
| Mail delivery | `Mailer` trait | `iron-mail` | Host `Mailer` | Built-in SMTP and bounded queue |
| Schema migrations | Exported schema data | `install_auth` migrations | Host-owned | Application-owned |
| Shared session store across processes | Host-supplied | Host-supplied | Host-supplied | Not shipped; `SessionStore` is in memory |

"Host-supplied" means the seam exists, not that this project ships an adapter
for it. The Go shared session store is a known gap.

## Multiple scopes

The Rust adapters and the Go package support named auth scopes. The default
scope is `user`; a named scope such as `admin` mounts at `/<scope>/auth` and
uses its own account store, mailer, cookies and CSRF token.

- Go creates one `Auth` per scope with `DefaultConfigForScope` and
  `NewRegistry`. Duplicate scope names, route prefixes or cookies fail at
  startup. The registry mounts every scope at its `PathPrefix`.
- Signed-in scopes live in one session value under `auth.v2`: one JSON string
  with entries `{user_id, session_version, csrf, started_at}` per scope. The
  envelope is capped at 16 KiB. Malformed JSON, wrong types, duplicate keys,
  unsupported versions or one bad entry fail closed for every scope; a present
  malformed `auth.v2` never falls back to the legacy flat keys.
- A legacy flat session (`auth.user_id`, `auth.session_version`,
  `auth.signed_in_at`, legacy CSRF) reads as the `user` scope and migrates to
  `auth.v2` on the next auth write. Non-auth session keys remain outside the
  envelope.
- Sign-in rotates the session id and replaces only the acting scope's entry.
  Sign-out removes only the acting scope's entry, pending TOTP challenge and
  remember tokens. A stale `session_version`, timeout or cleared session in one
  scope leaves the other scopes signed in.
- CSRF tokens, remember cookies and tokens, API tokens, TOTP challenge keys and
  OAuth state are bound to the acting scope. A token or cookie from one scope
  does not authenticate another. `SignOut` and `SignIn` in Go never destroy
  another scope's entry.
- The same email can be a separate account in two scopes. Bind each scope to
  its own store. For SQL stores, `Config.TablePrefix` is empty for `user` and
  `<scope>_` for a named scope; prefix every table and index owned by the
  scope. [GUIDES.md](GUIDES.md) has the schema and migration notes.
- Go default cookies are `_iron_session` and `_iron_session_remember` for the
  user scope, and `_iron_auth_<scope>_session` with the derived `_remember`
  cookie for a named scope. This keeps the existing Go user cookie; Rust uses
  `_iron_auth_session`. Use distinct session stores or cookie names per scope.

## TOTP replay guard

A valid authenticator code is one-use for sign-in, TOTP disable and
recovery-code regeneration; enrollment (`ConfirmTOTP`) verifies the code
without consuming its step. Go stores `User.TOTPLastUsedStep`; the required
`Store.ConsumeTOTPStep(ctx, userID, step)` atomically advances it only when the
stored step is lower, so a restart, a second process or two concurrent
requests cannot spend the same step twice. `BeginTOTP` and `DisableTOTP` reset
the step to zero through `UpdateUserFields`. A used step is refused with `422`;
in `SignInTOTP` it also spends one challenge attempt, so the fifth answer is
`429`. After a replay, an unused recovery code still works. The SQL column is
`totp_last_used_step bigint not null default 0`.

The Go tests are `TestTOTPSignInCodeIsOneUse`, `TestReplayedTOTPCostsAnAttempt`,
`TestUsedTOTPCodeCannotDisableOrRegenerate`,
`TestTOTPRecoveryCodeWorksAfterAReplay`, `TestTOTPStepResetsOnReenroll`,
`TestConcurrentTOTPReplaysHaveOneWinner` and
`TestMemoryStoreConsumeTOTPStepRules` in `auth/totp_replay_test.go`.

## Remaining shared gap: Go session store

Go `SessionStore` is still in memory only. `SessionBackend` is an explicit
non-goal for this release; multi-process Go deployments need sticky sessions or
a host-local session adapter. Rust remains host-supplied for the same seam.

## Routes

All paths are relative to `PathPrefix` (default `/auth`). HTML is the default.
A request is JSON when it sends `Accept: application/json` or a JSON body with
`Content-Type: application/json`. Rust also accepts `?format=json`; Go does
not.

| Method | Path | Purpose | Success | JSON |
|---|---|---|---|---|
| `GET` | `/api-tokens` | Token page, or the account's token list | `200`; signed-out HTML redirects `303` to `/login` | `200`; signed-out `401` |
| `POST` | `/api-tokens` | Issue a token for the signed-in account | `201` | `201` |
| `POST` | `/api-tokens/{id}/revoke` | Revoke one token owned by the signed-in account | `200`; HTML redirects `303` back to the list | `200` |
| `GET` | `/login` | Sign-in page | `200` | HTML |
| `POST` | `/login` | Sign in | `303` | `200` |
| `GET`, `POST` | `/register` | Register | `200` / `201` or `303` | Yes |
| `POST` | `/logout` | Destroy the session and remember cookie | `303` | `200` |
| `GET` | `/session` | Current user and CSRF token | `200` | `200` |
| `GET` | `/account` | Account page | `200`; signed-out redirects `303` | `200` |
| `POST` | `/account/email`, `/account/password` | Edit the account | `303` or `200` | Yes |
| `POST` | `/account/totp/*` | Enroll, confirm, disable or replace recovery codes | `200` or `303` | Yes |
| `GET`, `POST` | `/totp` | Second-factor challenge | `200` / `303` | Yes |
| `GET`, `POST` | `/password/forgot`, `/password/reset` | Password recovery | `200` / `303` | Yes |
| `GET`, `POST` | `/confirmation`, `/unlock`, `/magic` | Confirmation, unlock and magic links | `200` / `303` | Yes |
| `GET` | `/oauth/google/start`, `/oauth/google/callback` | Optional Google flow | `303` | No |

Token route failures:

- Missing or wrong CSRF: `403`.
- Signed-out JSON request: `401` with the usual error envelope.
- Signed-out HTML request: `303` to `/login`.
- Unknown token id, or a token owned by another account: `404`. A caller cannot
  use the response to discover another account's token ids.
- An expiry outside 1 to 3650 days: `422` with a field error. An empty or
  missing value defaults to 30 days.

Unknown methods on a known path return `405`; unknown paths return `404`.

## Token request and response data

Issue fields:

| Field | Type | Rule |
|---|---|---|
| `name` | String | Trimmed. Empty becomes `API token`; longer than 100 characters is cut to 100. |
| `expires_in_days` | Integer | 1 to 3650; an empty or missing value defaults to 30. An out-of-range value is `422`. JSON may send it as a number. |

List response:

```json
{
  "tokens": [
    {
      "id": 7,
      "name": "cli",
      "expires_at": "2027-01-10T12:00:00Z",
      "last_used_at": null,
      "created_at": "2026-12-11T12:00:00Z",
      "updated_at": "2026-12-11T12:00:00Z"
    }
  ]
}
```

Issue response:

```json
{
  "token": {
    "id": 7,
    "name": "cli",
    "expires_at": "2027-01-10T12:00:00Z",
    "last_used_at": null,
    "created_at": "2026-12-11T12:00:00Z",
    "updated_at": "2026-12-11T12:00:00Z"
  },
  "raw": "iron_api_…"
}
```

Revoke response:

```json
{"revoked": true}
```

Timestamps are UTC. The field names, ordering and `null` values match, but the
spelling differs: Go returns RFC 3339 (`2026-12-11T12:00:00Z`); Rust returns
its canonical database form (`2026-12-11 12:00:00`). The examples above use the
Go spelling. `last_used_at` is `null` until the first successful bearer request.
The list includes `updated_at` but never contains `digest` or `raw`. The raw
value is returned once, by the issue response or the issue HTML page, and cannot
be recovered. The digest is never a client field.

## CSRF and errors

Every `POST` needs the session CSRF token:

- HTML form: `authenticity_token` field.
- JSON: `X-CSRF-Token` header, or the same field.
- Comparison is constant-time.

JSON errors use one envelope:

```json
{"error": {"message": "Human-readable summary.", "fields": {"email": "is invalid"}}}
```

HTML errors render a page. Validation failures use `422`; bad credentials use a
generic `401`; throttling uses `429`; CSRF uses `403`. Recovery, confirmation,
unlock and magic-link requests answer the same way whether or not the address
exists.

## Login throttle

Both ports apply two windows to a password sign-in:

| Key | Budget | Default | Cleared by |
|---|---|---|---|
| `login:<normalized email>` | `ThrottleAttempts` | 10 in 5 minutes | A successful password sign-in |
| `login-ip:<client IP>` | 4 × `ThrottleAttempts` | 40 in 5 minutes | The window only |

The account key stops guesses against one address. The wider IP key stops one
client from spraying many addresses without making a shared office address as
strict as a single account. A successful sign-in does **not** clear the IP key:
an attacker with one valid account must not reset the spray budget. When the
host does not know the client address, the IP key is skipped and the account key
still applies.

The throttle map is bounded and fails closed under a random-key flood. It is
per-process; an edge rate limit is still required across processes.

Both ports keep throttle state per `Auth` service, which means per scope mount.
Each scope has its own account and IP counters: the same email in two scopes has
separate account budgets, and a client's IP budget is separate per mount. A
successful sign-in clears only that scope's account key and never the IP key.
A deployment that needs one shared IP budget across several mounts must add a
shared edge limiter in front of them. Go tests:
`TestScopedThrottleAccountBudgetsAreSeparate` and
`TestScopedThrottleIPBudgetIsPerMount` in `auth/scopes_test.go`; Rust test:
`t12_scoped_throttle_budgets_are_per_mount` in
`crates/iron-auth-core/tests/scopes.rs`.

Both ports use the socket peer by default. The Go handler reads
`X-Forwarded-For`/`X-Real-IP` only when `TrustProxyHeaders` is true; the Rust
adapters only read them when `trust_proxy_headers` is true. Enable either only
behind a proxy that overwrites those headers, otherwise a direct client can
rotate the header and escape the IP budget.

## Headers, cookies and limits

- Request bodies are capped at 64 KiB.
- Auth responses are `Cache-Control: no-store`.
- `X-Frame-Options: DENY` and `X-Content-Type-Options: nosniff` on every auth
  response.
- The session cookie is `HttpOnly` and `SameSite=Lax`. The remember cookie is
  separate, `HttpOnly`, and expires after `RememberFor`.
- Rust adapters set `Referrer-Policy: same-origin`. Go sets
  `Referrer-Policy: no-referrer`. Go also sets a restrictive CSP on its HTML
  responses; the Rust adapters rely on the host for CSP.
- `SecureCookies` marks the remember cookie in Rust. In Go it marks both the
  session and remember cookies; the Rust session store's flags are configured
  on the store itself.

The header difference is intentional at the host boundary, not a wire-contract
difference. Applications that need identical headers should set them in the
outer server.

## Known intentional differences

| Area | Rust | Go | Why |
|---|---|---|---|
| Distribution | Core plus framework adapters | Standalone module | Rust hosts already own storage and sessions; Go must drop into `net/http`. |
| Persistence | `AuthStore` implemented by iron or the host | `Store` interface; memory store included | Each host's normal persistence layer. |
| Migrations | iron owns them; Axum host owns them | Application owns them | A library must not silently migrate an application database. |
| Session flags | Store owns the session cookie; `secure_cookies` controls the remember cookie | `SecureCookies` controls both | Rust shares the session store with controllers. |
| Session timeout | Zero disables it | Zero is replaced by the default | Go deliberately avoids an unbounded session. |
| Default user session cookie | `_iron_auth_session` | `_iron_session` | Go keeps its v0.1 cookie so upgrades do not sign users out; named scopes use `_iron_auth_<scope>_session` in both ports. |
| TOTP recovery storage | One token row per recovery code | Digests on the user row; atomic only when the store implements the optional consumer | Each schema shape keeps the same one-use rule with a named seam. |
| Mail | `Mailer` trait; iron-mail supplies SMTP | `Mailer`, SMTP and bounded queue included | The Rust side already has mail and job crates. |
| Google switch | `oauth` Cargo feature | `Config.Google` nil or set | Build-time feature versus runtime configuration. |
| Token JSON view | Safe view without `digest` | Safe view without `Digest` | Same field names, no secret. |
| Timestamp spelling | `YYYY-MM-DD HH:MM:SS` UTC | RFC 3339 UTC | Each port keeps its database/JSON convention; field names and null semantics match. |
| Registration JSON | `user` | `user` plus `confirmation_required` | Go keeps the field for older clients; ignore unknown keys. |
| Error JSON | `error` plus top-level `csrf_token` | `error` only | Rust clients can refresh CSRF from an error; Go clients use `/session`. |
| HTML markup | Core page templates | Go string pages | Markup is not a compatibility promise. |

## How to verify

Run both suites after a contract change:

```bash
# Rust
cd path/to/iron
cargo test -p iron-auth-core
cargo test -p iron --lib auth
cargo test -p iron-auth-axum --lib

# Go
cd path/to/ironauth
go test ./...
go test -race ./...

# Shared conformance file (from each port)
go test ./conformance
cargo test -p iron-auth-core --test conformance
```

A contract change is not complete until both ports have a test that fails
before the change and passes after it. A new case that only one port runs is a
parity gap, not a feature.

See [DECISIONS.md](DECISIONS.md) for the passkeys decision,
[PERFORMANCE.md](PERFORMANCE.md) for the measured numbers and commands, and the
manuals for host-specific setup:
[Rust AUTH.md](https://github.com/Bindles/iron/blob/main/AUTH.md) and
[Go README](README.md).
