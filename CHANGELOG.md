# Changelog

All notable changes to `ironauth` are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## Unreleased

- API tokens for non-browser clients: `IssueAPIToken`, `RevokeAPIToken`,
  `AuthenticateAPIToken` and `RequestGuard`. Only the SHA-256 digest is stored;
  tokens expire, record their last use, and are revoked by a password change or
  reset. An API token does not bypass a lockout.
- Token management routes and account page: `GET {PathPrefix}/api-tokens`
  lists the signed-in account's tokens, `POST {PathPrefix}/api-tokens` issues
  one, and `POST {PathPrefix}/api-tokens/{id}/revoke` revokes one. HTML and JSON
  use the same paths; every mutation checks CSRF. The raw value is shown once.
- Login throttling now has a per-IP window as well as the per-account window.
  The IP budget is four times the account budget, and a success clears only the
  account key. A spray across many addresses no longer gets only one account's
  budget. Go uses the socket peer by default; set `TrustProxyHeaders` only
  behind a proxy that overwrites `X-Forwarded-For`/`X-Real-IP`.
- Go auth responses now include `X-Content-Type-Options: nosniff`.
- Rust `AuthStore` now requires `list_api_tokens`; the built-in memory and iron
  stores implement it. A custom store must return its account's token rows
  explicitly instead of silently showing none.
- `Store` gains `CreateAPIToken`, `APIToken`, `ListAPITokens`, `TouchAPIToken`,
  `DeleteAPIToken` and `SetPassword`. A custom store must keep the digest
  unique, list only the owner's tokens, remove only the owner's token, and
  apply the password change and the remember/API token revocation as one
  operation.
- [`PARITY.md`](PARITY.md) is the canonical route, JSON, throttle and header
  contract for the Rust and Go ports. [`DECISIONS.md`](DECISIONS.md) records the
  passkeys/WebAuthn decision as out of scope for 1.x.
- A shared JSON conformance suite runs the token lifecycle, bad credentials and
  the per-IP spray budget in both the Rust core and this port. The fixture is checked into both
  repositories; a drift test compares the copies. See `conformance/`.
- [`PERFORMANCE.md`](PERFORMANCE.md) publishes reproducible Argon2id, session
  and API-token numbers with the exact commands and the security regression
  test names.
- The test suite covers the hashed token, guard, expiry, confirmation,
  revocation, token management routes, CSRF, both throttle windows and the
  shared conformance cases.

## v0.2.2 — 2026-12-10

Polish patch. No API additions.

- Rejecting a remember cookie on a TOTP-enabled account now revokes every
  remember token for that account, not only the cookie that was presented.
- `MemoryStore.ConsumeTOTPRecoveryCode` removes a recovery-code digest under
  the store lock, so concurrent requests cannot spend one code twice. Custom
  stores can implement the optional `TOTPRecoveryConsumer` interface.
- An SMTP delivery now has a deadline for the whole session, not only the
  dial. A relay that accepts the connection and then stalls cannot hold the
  caller forever.
- The manual, tutorial and production guide no longer say that a remembered
  browser can skip TOTP. They describe the v0.2.1 rule correctly.
- 39 tests.

## v0.2.1 — 2026-12-10

Security patch for two-factor remember cookies.

- A remember cookie no longer resumes a session when TOTP is on. Confirming
  TOTP revokes the account's existing remember tokens, so a browser remembered
  before enrollment must sign in and pass the challenge.
- Authenticator and recovery-code inputs accept letters on mobile.
- 39 tests.

## v0.2.0 — 2026-12-10

Account, second-factor and mail features. The module path is unchanged.

- Account page at `{PathPrefix}/account`: change the email after checking the
  current password, change or set a password, disconnect Google, and manage
  two-factor authentication.
- TOTP with a 30-second period, six digits, a one-step clock window and ten
  one-time recovery codes. Password, magic-link and Google sign-in all stop at
  `{PathPrefix}/totp`; `SignInAfterReset` does too.
- `SMTPMailer` with STARTTLS or implicit TLS, and `QueueMailer` with a bounded
  queue, one worker and retries.
- Google-created accounts have no local password. They can set one from the
  account page without an old password.
- New `PublicUser` fields: `password_set`, `totp_enabled`,
  `totp_recovery_codes`.
- New user fields for a custom store: `totp_secret`, `totp_enabled_at`,
  `totp_recovery_hashes`.
- 38 tests, including the TOTP algorithm vector, every TOTP sign-in path, the
  SMTP client and the queued mailer.

## v0.1.1 — 2026-12-10

Documentation and site patch. No Go API changes.

- The install examples and version labels now use v0.1.1.
- The landing page's quickstart code block keeps its line breaks.
- The release scope is described as "this release" instead of a separate v1.0.
- The repository homepage points at the live site.

## v0.1.0 — 2026-12-10

First standalone release.

- Module path is `github.com/Bindles/ironauth`; the package is
  `github.com/Bindles/ironauth/auth`.
- Registration, Argon2id password hashing, server-side sessions, CSRF,
  password recovery, confirmation, lockout, throttling, remember-me, sign-in
  tracking and magic links.
- Optional Google one-click auth with PKCE, stable subject identity and
  explicit linking rules.
- `Store`, `Mailer` and `SessionStore` seams, with an in-memory store and
  mailer for tests.
- JSON and HTML replies from the same routes.
- 30 tests, including the race detector, plus `go vet` and `gofmt` in CI.
- Manual, tutorial, production guides, creation record, Rust-port page, Google
  setup brief and a static documentation site.

The auth behaviour is the same as the Go port that shipped inside the iron
repository at `go/auth`. This release moves it to its own module and tag.
