# How the Go port was made

This is the creation record for the Go `auth` package. It explains where the code came
from, how the Rust implementation was mapped to Go, what was kept on purpose
and what was left behind.

The port is not a line-by-line translation. Rust and Go solve different parts
of the problem in different ways: Rust has traits, async and a typed ORM; Go has
interfaces, `context` and `net/http`. The goal was to keep the **auth
behaviour** and let each language hold it in its own shape. The resulting
contract is [PARITY.md](PARITY.md); this file records how the Go side was made.

## Where it came from

The source of truth is the Rust auth module in
[`crates/iron/src/auth/`](https://github.com/Bindles/iron/tree/main/crates/iron/src/auth/):

| Rust module | What it owns | Go file |
|---|---|---|
| `config.rs` | policy, defaults, Google client | `types.go` (`Config`, `GoogleConfig`) |
| `error.rs` | user-facing failures | `types.go` (`Error`) |
| `user.rs` | account row and public view | `types.go` (`User`, `PublicUser`) |
| `token.rs` | purpose-scoped token values | `types.go`, `auth.go` |
| `api_token.rs`, `guard.rs` | hashed API bearer tokens and the request guard | `api_token.go` |
| `mailer.rs` | delivery seam and memory mailer | `types.go` (`Mailer`, `MemoryMailer`) |
| `service.rs` | register, sign in, reset, confirm, lockout, magic links | `auth.go` |
| `http.rs` | routes, CSRF, JSON/HTML replies, cookies | `http.go`, `http_tokens.go` |
| `page.rs` | self-contained HTML pages | `http.go`, `http_tokens.go` (token page) |
| `totp.rs` | authenticator codes, challenges and recovery codes | `totp.go` |
| `account.rs` | email, password and Google-link changes | `account.go` |
| `oauth.rs` | Google authorization code + PKCE | `oauth.go` |
| `session_envelope.rs`, `registry.rs` | `auth.v2` scope envelope and per-scope registry | `scopes.go` |
| `mailer.rs` | delivery seam and memory mailer | `types.go`, `mail.go` (SMTP and queue) |
| `migration.rs` | the `auth_tokens` table | not ported; see [GUIDES.md](GUIDES.md) |
| `tests.rs` | Rust auth tests | `auth_test.go`, `features_test.go`, `api_token_test.go`, `http_tokens_test.go`, `throttle_test.go`, `scopes_test.go`, `totp_replay_test.go` (Go suite) |

The Go port is a standalone module, `github.com/Bindles/ironauth`, so an
application can fetch the package without a Rust toolchain or the rest of the
iron framework. It was extracted from the iron repository and keeps the same
behaviour; this document is the design record, not a day-by-day diary.

## The mapping

| Rust | Go |
|---|---|
| `AuthConfig` struct | `Config` struct (including `Scope`, `TablePrefix`) |
| `Auth::new(db, sessions, config)` | `auth.New(config)` |
| `AuthRegistry` / `resolve_scope_fields` | `NewRegistry`, `DefaultConfigForScope`, `resolveScopeFields` |
| `ScopeEnvelope` / `auth.v2` | `ScopeEnvelope`, `ParseScopeEnvelope`, `EnvelopeKey` |
| `Arc<dyn Mailer>` | `Mailer` interface |
| `Adapter`/ORM user table | `Store` interface |
| `SessionStore` | `SessionStore` |
| `Session` + `authenticity_token` | `Session` + `CSRF()` |
| `async fn` + `.await` | synchronous methods + `context.Context` |
| `Result<T, AuthError>` | `(T, error)` with `*auth.Error` |
| `serde` JSON errors | `map[string]any` / `jsonReply` |
| ERB-like pages | Go string templates in `http.go` |
| `println!`/tracing | caller's logger; no package logging |

The service methods keep the same names in spirit: `Register`, `SignIn`,
`CurrentUser`, `Resume`, `SignOut`, `RequestPasswordReset`, `ResetPassword`,
`Confirm`, `ResendConfirmation`, `RequestUnlock`, `Unlock`,
`RequestMagicLink`, `MagicSignIn`, `GoogleStart`, `GoogleCallback`.

## What was kept

These invariants are the reason the port exists. They are enforced in Go and
covered by tests:

- **Argon2id**, 19 MiB, 2 iterations, 32-byte key, random 16-byte salt, encoded
  as a PHC string.
- **Dummy hash verification** for an unknown email, so the unknown-email and
  wrong-password paths cost roughly the same.
- **Opaque server-side sessions**. The id and CSRF token rotate on sign-in and
  reset; the old store entry is retired.
- **Generic credential errors**, generic reset/confirmation/unlock/magic
  answers, and no account-existence signal from mail delivery.
- **Hashed one-time tokens**: SHA-256 digests at rest, a purpose on every
  token, single use, expiry checked on consume.
- **Hashed API tokens**: a 256-bit random bearer value stored only as its
  SHA-256 digest, with an expiry, a last-used time, explicit revocation, a
  `RequestGuard`, and revocation on a password change or reset. A token does
  not bypass a lockout. Signed-in users issue, list and revoke tokens from the
  `api-tokens` HTML page or the same JSON routes.
- **Scoped auth**: `Config.Scope` and `NewRegistry` run the default `user`
  mount (`/auth`) and named scopes (`/<scope>/auth`) side by side. Each scope
  has its own store, mailer, cookies and CSRF token; signed-in scopes share the
  `auth.v2` JSON envelope in one session. The legacy flat keys read as `user`
  and migrate on the next auth write. Malformed, duplicate-key, oversized or
  partial envelopes fail closed for every scope. Sign-out, rotation, stale
  cleanup, remember tokens, API tokens, TOTP challenges, OAuth state and mail
  links are scope-bound. One-use TOTP steps are enforced through the atomic
  `Store.ConsumeTOTPStep` and `User.TOTPLastUsedStep`; replay is refused on
  sign-in, disable and recovery-code regeneration.
- **CSRF** on every state-changing route, in the form or `X-CSRF-Token`,
  compared in constant time.
- **Lockout**: `MaxAttempts` failures lock the account, increment
  `session_version`, and revoke remember tokens.
- **Trackable**: sign-in count, current/last time and IP.
- **Remember-me**: a hashed, expiring, reusable token in a separate cookie;
  signing in without remember retires the presented cookie.
- **Google rules**: the provider subject wins over the address; an anonymous
  callback never adopts an existing password account; explicit linking needs a
  signed-in account with a matching address; a changed address rehomes only to
  an unused address and revokes links sent to the old one; a locked account
  never receives a session; `email_verified` is required.
- **Headers**: `no-store`, `no-referrer`, `X-Frame-Options: DENY`, a
  restrictive CSP, `HttpOnly`, `SameSite=Lax`.

## What changed on purpose

- **No ORM.** The Rust service uses iron's database handle. The Go port takes a
  `Store` interface and ships a memory store. A SQL adapter is application
  code; [GUIDES.md](GUIDES.md) has the schema and the concurrency contract.
- **No framework.** The HTTP surface is a `*http.ServeMux`. The pages are
  strings, not a template engine. The package imports only `net/http`, the
  standard library and `golang.org/x/crypto/argon2`.
- **No build tags.** Google is enabled by setting `Config.Google`; a nil value
  removes the two OAuth routes. Rust uses an `oauth` Cargo feature.
- **No async runtime.** Methods take `context.Context` and block. The caller's
  server owns concurrency.
- **No package-level logging.** Delivery errors are returned; the caller
  decides what to log. Auth mail bodies never go through a logger.
- **One remember token per account.** Issuing a new one deletes the previous
  one. This matches the Rust port and Devise's single remembered device
  behaviour, and it is stated in the README.
- **`Timeout` cannot be disabled with zero.** `New` fills zero durations with
  defaults. Rust uses `Duration::ZERO` to disable the session timeout; the Go
  port always has a timeout. Set a very large value if an application needs
  effectively no timeout, and understand the trade-off.
- **`Sessions.MaxAge` stays the caller's value.** The first Go draft overwrote
  it with `Timeout`. That silently changed an application's cookie policy, so
  the final code respects the store the caller passes. `SecureCookies` still
  upgrades the store's `Secure` flag.
- **`AfterSignOutPath` derives from `PathPrefix`.** The first draft hard-coded
  `/auth/login`, so a custom prefix sent users to the wrong page after sign-out.
- **Strict session parsing.** `CurrentUser` uses `strconv.ParseInt`, not
  `fmt.Sscanf`, so `12junk` is not a user id.

## The test port

The Rust auth suite covers the service, HTTP layer, account editing, TOTP,
OAuth and the migrations. The Go suite is organised around the same risks:

- HTTP flows with `httptest` and a real cookie jar: register, sign in, session,
  logout, CSRF rejection.
- JSON bodies, the Google button, and the absence of Google routes by default.
- Reset single use and expiry, confirmation, lockout, unlock and throttling.
- Stale credential snapshots and session revocation.
- Remember-me resume and the stale-cookie case.
- Every Google linking rule: new account, existing password account, mismatched
  address, another account's subject, an address change, a first-login race.
- Memory-store uniqueness and field-only updates, including the API-token
  digest rules.
- API-token issue, list, use, revocation, expiry, lockout, the management
  routes and their CSRF checks, and Bearer-header parsing.
- Session regeneration, throttle-map capacity, validation and the session
  policy.
- Scoped envelopes, legacy migration, registry collisions, cross-scope
  isolation for sessions, CSRF, remember tokens, API tokens, TOTP challenges,
  OAuth state and mail links, per-scope throttle budgets and per-mount IP
  budgets, the one-use TOTP replay guard including concurrent replay,
  re-enrollment and store compare-and-set rules, and the shared `auth.scopes`
  conformance vector. `PERFORMANCE.md` records the scoped envelope benchmarks.

The tests use a fake Google exchanger and `MemoryMailer`; nothing in the unit
suite needs a network or a database. The package's `go test -race ./...` run is
part of the release check.

## What the port does not do

It does not port the ORM, migrations, templates, the Rust `Auth` middleware for
iron controllers, or the `oauth` Cargo feature boundary. It does not add
WebAuthn (see [DECISIONS.md](DECISIONS.md)), an admin UI, a shared multi-process
`SessionBackend`, or a multi-provider table. Those are application products or
policy, not auth core; shared session storage stays an explicit gap in
[PARITY.md](PARITY.md).

## How to extend it

- **Another database:** implement `Store`. Follow the four concurrency rules in
  [GUIDES.md](GUIDES.md).
- **Another mail provider:** implement `Mailer`, or wrap a function with
  `MailerFunc` from the guides. `SMTPMailer` and `QueueMailer` are included.
- **A different second factor:** WebAuthn is still out of scope; see
  [DECISIONS.md](DECISIONS.md). TOTP is in `totp.go`, with recovery codes and
  one challenge helper shared by every sign-in path.
- **Another OAuth provider:** implement `GoogleExchanger` for tests, or add a
  provider-specific exchanger and a second callback route. The current service
  is deliberately Google-shaped; a provider table is a larger change.
- **A shared session store:** `Config.Sessions` is a concrete `*SessionStore`.
  Changing it to an interface is the source change to make first. Scoped auth
  works with the in-memory store today with one store and cookie name per scope.
- **Another page design:** the HTML builders are in `http.go` and
  `http_tokens.go`; keep the CSRF field and the `no-store` headers.
