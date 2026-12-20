# ironauth

**A Devise-shaped authentication layer for Go's `net/http`.**

Registration, Argon2id passwords, server-side sessions, CSRF, password
recovery, confirmation, lockout, throttling, remember-me, tracking, magic
links, account email and password editing, authenticator-app two-factor
authentication, scoped multi-mount auth with an `auth.v2` session envelope,
hashed API tokens with a browser page to issue, list and revoke them, and SMTP
or queued mail. Optional Google one-click auth is off by default. The package depends on `net/http`, the standard library and
`golang.org/x/crypto/argon2`; it does not import a web framework, an ORM or a
template engine.

The Rust original lives in [`iron::auth`](https://github.com/Bindles/iron/tree/main/crates/iron/src/auth/).
The two implementations share a route and security contract, not a database or
source code. Read the [Rust vs Go comparison](https://iron.freebuff.site/docs/auth-ports)
before choosing or moving between them. The canonical contract, including the
token routes and throttle budgets, is [PARITY.md](PARITY.md). Measured auth
numbers and the commands that reproduce them are in
[PERFORMANCE.md](PERFORMANCE.md).

- **Version:** v0.2.2
- **Go:** 1.23 or newer
- **Tests:** `go test ./...` and `go test -race ./...` (see [Tests](#tests))
- **License:** MIT

## Install it

In another Go project:

```bash
go get github.com/Bindles/ironauth/auth@v0.2.2
```

The repository is public. The module path is
`github.com/Bindles/ironauth`; the package is
`github.com/Bindles/ironauth/auth`. The tag is `v0.2.2`.

To work from a checkout:

```bash
git clone https://github.com/Bindles/ironauth.git
cd ironauth
go test ./...
```

## Quick start

```go
package main

import (
	"log"
	"net/http"

	"github.com/Bindles/ironauth/auth"
)

func main() {
	cfg := auth.DefaultConfig()
	cfg.AppName = "notes"
	cfg.BaseURL = "http://localhost:3000" // the public origin in production
	cfg.Mailer = auth.NewMemoryMailer()   // replace with a real delivery adapter

	a, err := auth.New(cfg)
	if err != nil {
		log.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.Handle("/auth", a.Handler())  // the handler owns PathPrefix
	mux.Handle("/auth/", a.Handler())
	mux.Handle("/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sess := a.Sessions().Load(r)
		user, err := a.CurrentUser(r.Context(), sess)
		if err != nil {
			http.Error(w, "authentication is unavailable", http.StatusServiceUnavailable)
			return
		}
		a.Sessions().Commit(sess, w)
		if user == nil {
			http.Redirect(w, r, "/auth/login", http.StatusSeeOther)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Write([]byte("Hello, " + user.Email + "\n"))
	}))

	log.Fatal(http.ListenAndServe(":3000", mux))
}
```

Open <http://localhost:3000/auth/login>. Create an account; the handler signs
it in unless `Confirmable` is on. The rest of the application shares the same
session store.

The handler writes an `HttpOnly`, `SameSite=Lax` session cookie. The default
store keeps sessions in memory, which is correct for one process and tests; a
restart signs everyone out.

## Share the session

```go
sess := a.Sessions().Load(r)
user, err := a.CurrentUser(r.Context(), sess)
// ... render, authorize ...
a.Sessions().Commit(sess, w)
```

`Session` is explicit so one request can carry application state and auth state
through one cookie. `Load` creates an empty session when the cookie is absent
or expired; `Commit` saves the values and writes the cookie when the session is
new. Values are strings. The auth keys are private to the package; use your own
prefix for application keys.

Load and commit the session before writing the response body: `http.SetCookie`
cannot add a header after `WriteHeader` has run. A loaded session that already
has a cookie usually needs no new `Set-Cookie`, but committing before the first
write keeps the rule simple.

## What the handler does

`Handler()` returns a `*http.ServeMux` with every route under `Config.PathPrefix`
(default `/auth`). It serves self-contained HTML and the same routes as JSON
when the client sends `Accept: application/json`, or sends a JSON body with
`Content-Type: application/json`.

The handler:

- loads the session and the current user on every request;
- resumes a remembered browser from its hashed remember token, unless TOTP
  is on; then the browser must sign in and pass the challenge;
- verifies CSRF on every state-changing route;
- commits the session and remember cookie after the action;
- sets `Cache-Control: no-store`, `Referrer-Policy: no-referrer`,
  `X-Frame-Options: DENY` and a restrictive CSP.

Request bodies are capped at 64 KiB. The HTML pages use no JavaScript and no
external assets.

## Service API

The HTTP layer is a thin adapter over these methods. `ctx` is a
`context.Context`; `sess` is `*Session` from `a.Sessions().Load(r)`.

```go
a.Register(ctx, email, password, confirmation) (PublicUser, error)
a.SignIn(ctx, email, password, remember, ip, sess) (*SignIn, error)
a.CurrentUser(ctx, sess) (*PublicUser, error)
a.Resume(ctx, rememberToken, sess) (*PublicUser, error)
a.SignOut(ctx, user, sess) error
a.RequestPasswordReset(ctx, email) error
a.ResetPassword(ctx, token, password, confirmation, sess) (PublicUser, error)
a.Confirm(ctx, token) (PublicUser, error)
a.ResendConfirmation(ctx, email) error
a.RequestUnlock(ctx, email) error
a.Unlock(ctx, token) (PublicUser, error)
a.RequestMagicLink(ctx, email) error
a.MagicSignIn(ctx, token, sess) (*SignIn, error)
a.ChangeEmail(ctx, userID, email, password) (PublicUser, error)
a.ChangePassword(ctx, userID, current, password, confirmation) error
a.DisconnectGoogle(ctx, userID) error
a.BeginTOTP(ctx, userID) (secret, uri string, err error)
a.ConfirmTOTP(ctx, userID, code) ([]string, error)
a.SignInTOTP(ctx, code, ip, sess) (*SignIn, error)
a.DisableTOTP(ctx, userID, code) error
a.RegenerateTOTPRecoveryCodes(ctx, userID, code) ([]string, error)
a.IssueAPIToken(ctx, userID, name, ttl) (*IssuedAPIToken, error)
a.ListAPITokens(ctx, userID) ([]APIToken, error)
a.RevokeAPIToken(ctx, userID, tokenID) (bool, error)
a.AuthenticateAPIToken(ctx, raw) (*PublicUser, error)
a.RequestGuard(r) (*PublicUser, error)
a.GoogleStart(sess) (string, error)          // only when Google is configured
a.GoogleCallback(ctx, code, state, ip, sess) (*SignIn, error)
```

`SignIn` returns the user and, when `remember` is true, a raw remember token
exactly once. Only its SHA-256 digest is stored. A sign-in on an account with
TOTP enabled returns `TOTPRequired: true` and starts no session; pass the
six-digit code or a recovery code to `SignInTOTP` in the same session.
`SignOut` removes only the acting scope's session entry and revokes remember
tokens in that scope; other scopes in the same session stay signed in.
`RevokeRemember` disposes of one token without ending the session.

`BeginTOTP` stores a pending secret and returns its `otpauth://` URI.
`ConfirmTOTP` turns the factor on and returns the only plaintext copy of the
recovery codes. An authenticator code is one-use for sign-in, `DisableTOTP` and
`RegenerateTOTPRecoveryCodes`; enrollment does not consume the code.
`ChangePassword` requires the current password unless the
account has none yet, which is the case for an account first created through
Google. A password change signs every other session out in that scope.

`IssueAPIToken` is the credential for a non-browser client. The raw value is
returned once in `IssuedAPIToken.Raw`; the store keeps only its SHA-256 digest.
`RequestGuard` reads `Authorization: Bearer <token>` from an `*http.Request`
and returns the account, or nil when the header is absent, malformed or the
token is unknown. `AuthenticateAPIToken` does the same for a raw value. An
expired token is deleted, a locked account does not authenticate (and neither
does an unconfirmed account when `Confirmable` is on), and the row records its
last use. A password change or reset revokes every API token for the account.

Signed-in users manage tokens at `{PathPrefix}/api-tokens`: the HTML page lists
tokens (active and expired), issues a new one, and revokes one by id. The raw
value is shown once, on the issue response. The same paths return JSON. These methods and
routes are on `main`; install `@main` until the next tagged release.

Errors are `*auth.Error` values with an HTTP `Status`, a user-facing `Message`
and optional field errors:

```go
var authErr *auth.Error
if errors.As(err, &authErr) {
	// authErr.Status, authErr.Message, authErr.Fields
}
```

## Routes

Routes live under `Config.PathPrefix` (default `/auth`). Send
`Accept: application/json`, or a JSON body with `Content-Type:
application/json`, for JSON.

| Methods | Path | Purpose |
|---|---|---|
| `GET` | `/auth` | Redirect to sign-in or home |
| `GET`, `POST` | `/auth/login` | Sign-in page and action |
| `GET`, `POST` | `/auth/register` | Registration page and action |
| `POST` | `/auth/logout` | Revoke the session and remember token |
| `GET`, `POST` | `/auth/password/forgot` | Request a reset link |
| `GET`, `POST` | `/auth/password/reset` | Reset page and action |
| `GET`, `POST` | `/auth/confirmation` | Confirm with `?token=`, resend without |
| `GET`, `POST` | `/auth/unlock` | Unlock with `?token=`, request without |
| `GET`, `POST` | `/auth/magic` | Magic-link page, request and sign-in |
| `GET` | `/auth/session` | Current user and CSRF token (HTML redirects to the account page) |
| `GET` | `/auth/api-tokens` | List API tokens and show the issue form |
| `POST` | `/auth/api-tokens` | Issue a token; the raw value is shown once |
| `POST` | `/auth/api-tokens/{id}/revoke` | Revoke one token owned by the signed-in account |
| `GET` | `/auth/account` | Account page: email, password, TOTP, Google |
| `POST` | `/auth/account/email` | Change the email after checking the password |
| `POST` | `/auth/account/password` | Change the password and sign out |
| `POST` | `/auth/account/google/disconnect` | Unlink Google |
| `POST` | `/auth/account/totp/start` | Create a TOTP secret |
| `POST` | `/auth/account/totp/confirm` | Verify a code and turn TOTP on |
| `POST` | `/auth/account/totp/disable` | Turn TOTP off with a code |
| `POST` | `/auth/account/totp/recovery` | Replace the recovery codes |
| `GET`, `POST` | `/auth/totp` | Second-factor page and action |
| `GET` | `/auth/oauth/google/start` | Optional Google consent redirect |
| `GET` | `/auth/oauth/google/callback` | Optional Google callback |

The two OAuth routes are registered **only** when `Config.Google` is non-nil.
Unknown paths under the prefix get the handler's 404 page.

With `NewRegistry`, the default `user` scope mounts at `/auth`, and a named
scope such as `admin` mounts at `/admin/auth`. Every route above exists under
the scope's prefix; forms, redirects, account links and mail links use that
prefix. See [Multiple scopes](#multiple-scopes).

JSON session response:

```json
{"user":{"id":1,"email":"ada@example.com","confirmed":true,"locked":false},"csrf_token":"…"}
```

Errors use `{"error":{"message":"…","fields":{"email":"…"}}}`. Mutations require
`authenticity_token` in the form or `X-CSRF-Token` in the header. A JSON client
should call `GET /auth/session` first to get the cookie and the token.

## Configuration

`DefaultConfig()` is the simple, safe profile. `New` validates it and fills
empty fields.

| Field | Default | Meaning |
|---|---|---|
| `AppName` | `"iron"` | Name in pages and mail |
| `BaseURL` | `http://localhost:3000` | Absolute origin for mail links; set the public origin in production |
| `PathPrefix` | `/auth` (`/<scope>/auth` for a named scope) | Mount point; must start with `/` and must not end with `/` |
| `Scope` | `user` | Auth identity for this service; lowercase letters, digits or `_`, 1–32 bytes; `auth` and `__conformance` are reserved |
| `TablePrefix` | `""` for `user`, `<scope>_` for a named scope | Prefix for this scope's SQL tables and indexes |
| `Confirmable` | `false` | Require email confirmation before sign-in |
| `AllowUnconfirmedAccessFor` | `0` | Grace period for an unconfirmed account |
| `ResetWithin` | 15 minutes | Reset-link lifetime |
| `ConfirmationWithin` | 3 days | Confirmation-link lifetime |
| `UnlockIn` | 1 hour | Unlock-link lifetime and lockout duration |
| `MagicWithin` | 15 minutes | Magic-link lifetime |
| `RememberFor` | 30 days | Remember-cookie lifetime |
| `Timeout` | 30 minutes | Absolute server-side session lifetime |
| `MaxAttempts` | 5 | Bad passwords before lockout |
| `MinPasswordLength` | 15 | Minimum, in Unicode code points (raised from 12; set it explicitly to keep 12) |
| `MaxPasswordLength` | 128 | Maximum, in Unicode code points |
| `SecureCookies` | `false` | `Secure` on the session and remember cookies |
| `ProtectFromForgery` | `true` | Verify the session authenticity token |
| `SignInAfterReset` | `false` | Start a session after a reset |
| `AfterSignInPath` | `/` | HTML redirect after sign-in |
| `AfterSignOutPath` | derived | HTML redirect after sign-out; defaults to `<PathPrefix>/login` |
| `ThrottleAttempts` | 10 | Failed password attempts per account in the window; the client-IP budget is 4 times this |
| `ThrottleWindow` | 5 minutes | Cool-down window for the account and client-IP budgets |
| `TOTP` | 30s period, 6 digits, ±1 step, 10 recovery codes, 5-minute challenge | Authenticator-app second factor |
| `Google` | `nil` | Optional Google OAuth client |
| `Store` | `NewMemoryStore()` | Persistence seam |
| `Mailer` | no-op | Delivery seam |
| `Sessions` | `NewSessionStore("_iron_session", Timeout)` (`_iron_auth_<scope>_session` for a named scope) | Shared session store |
| `Now` | `time.Now` | Injectable clock for tests |

Several fields need a sentence:

- **`BaseURL`** must be the public origin in production. The default points at
  localhost, so reset, confirmation, unlock and magic links would otherwise
  send users to their own machine.
- **`Sessions.MaxAge`** belongs to the store you pass in. `New` does not
  overwrite it. A zero value makes the browser cookie a session cookie and
  disables expiry of the server-side entry. Auth state still times out after
  `Timeout` in `CurrentUser`, but application values stored in a zero-age
  session live until the process exits. Use a positive age for a bounded
  store.
- **`SecureCookies`** marks both the shared session cookie and the separate
  remember cookie `Secure` when true. It never clears an existing `Secure`.
- **`TOTP.Issuer`** defaults to `AppName`. `TOTP.Skew` is the number of
  30-second steps accepted on each side; `0` uses the default of `1` and a
  negative value is rejected. A `TOTP.Period` outside 1s–10m is rejected.
- **`AfterSignOutPath`** is derived from `PathPrefix` when it is empty. Set it
  explicitly to send users somewhere else.

## Store and Mailer seams

```go
type Store interface {
	CreateUser(context.Context, *User) error
	UpdateUser(context.Context, *User) error
	UpdateUserFields(context.Context, int64, map[string]any) error
	SetPassword(context.Context, int64, map[string]any) error
	UserByID(context.Context, int64) (*User, error)
	UserByEmail(context.Context, string) (*User, error)
	UserByOAuthSubject(context.Context, string, string) (*User, error)
	ConsumeTOTPStep(context.Context, int64, int64) (bool, error)
	CreateToken(context.Context, *Token) error
	Token(context.Context, string, string) (*Token, error)
	ConsumeToken(context.Context, string, string) (*Token, error)
	DeleteToken(context.Context, string) error
	DeleteTokens(context.Context, int64, string) error
	CreateAPIToken(context.Context, *APIToken) error
	APIToken(context.Context, string) (*APIToken, error)
	ListAPITokens(context.Context, int64) ([]APIToken, error)
	TouchAPIToken(context.Context, int64, time.Time) error
	DeleteAPIToken(context.Context, int64, int64) (bool, error)
}
```

The contract matters as much as the method names:

- `UpdateUserFields` must update only the named columns and apply the same
  unique-email and unique-subject checks as `UpdateUser`. Auth uses it so a
  concurrent reset or sign-in counter is not overwritten by a whole-row save.
  Field names are the snake_case user columns: `email`, `password_hash`,
  `failed_attempts`, `locked_at`, `session_version`, `confirmed_at`,
  `sign_in_count`, `current_sign_in_at`, `current_sign_in_ip`,
  `last_sign_in_at`, `last_sign_in_ip`, `oauth_provider`, `oauth_subject`,
  `totp_secret`, `totp_enabled_at`, `totp_recovery_hashes`,
  `totp_last_used_step`. Only `BeginTOTP` and `DisableTOTP` reset
  `totp_last_used_step` to zero; `ConsumeTOTPStep` is the only advance.
- `ConsumeTOTPStep(userID, step)` is required and must atomically set
  `totp_last_used_step` only when the stored value is lower than `step` (for
  example `UPDATE ... WHERE id = $2 AND totp_last_used_step < $1` and check the
  affected row count). Return false without an error when the step was already
  used or the user is missing. A whole-row `UpdateUser` must not lower the
  step. `MemoryStore` does this under its mutex; without this method a TOTP code
  could be replayed.
- `ConsumeToken` must atomically look up and delete, so a reset link cannot be
  replayed by two concurrent requests. Return `ErrNotFound` for an unknown
  digest or a digest issued for another purpose.
- `CreateAPIToken` must assign an id and keep the SHA-256 digest unique;
  return `ErrConflict` for a duplicate or empty digest. `ListAPITokens` returns
  only the given account's rows, oldest first; the route layer removes the
  digest before it serializes them. `DeleteAPIToken` must remove a row only
  when it belongs to the given account.
- `SetPassword` must apply the password fields and revoke the account's
  remember and API tokens as one operation. `ChangePassword` and
  `ResetPassword` call it, so a store that can transact cannot leave a live
  bearer token behind.
- `ConsumeTOTPRecoveryCode` is an optional extension. When a store implements
  it, it must atomically remove one SHA-256 digest from the account's recovery
  codes and report whether it was present. `MemoryStore` does. A store used by
  more than one process should implement it; without it, the service falls back
  to a read-then-write, and two concurrent requests can spend one code.
- `UserByOAuthSubject` finds a linked provider identity by its stable subject,
  not the address the provider currently reports.
- `CreateUser` and `UpdateUser` must reject a duplicate normalized email and a
  duplicate provider subject with `ErrConflict`.
- Store times in UTC. Normalize email with `auth.NormalizeEmail` before a
  lookup or a write; the service already does this for its own calls.

`MemoryStore` is included for tests and prototypes and enforces the same rules.
`GUIDES.md` has a PostgreSQL schema and the concurrency checklist.

`Mailer` has one method, `Deliver(context.Context, Email) error`.
`MemoryMailer` records messages for tests. `SMTPMailer` sends through a relay
with STARTTLS (or implicit TLS on port 465). `QueueMailer` puts messages on a
bounded in-memory queue with one worker and retries:

```go
smtpMailer := &auth.SMTPMailer{Config: auth.SMTPConfig{
	Host: "smtp.example.com", Port: 587,
	Username: os.Getenv("SMTP_USER"), Password: os.Getenv("SMTP_PASSWORD"),
	From: "Notes <notes@example.com>",
}}
queue := auth.NewQueueMailer(smtpMailer, 256)
defer queue.Close()
cfg.Mailer = queue
```

`SMTPConfig.Timeout` bounds the dial and the whole SMTP session; it defaults
to 15 seconds. A delivery failure is not an account-existence signal: the
service deliberately discards the error and answers the same way.
`QueueMailer` keeps the last failure in `LastError`, and an application should
log it. `Close` drains the queue and waits for the worker; call it during
shutdown. Do not use the in-memory queue as a durable job store.

## Sessions and CSRF

- Sessions are opaque, server-side and keyed by a random 128-bit id.
- The id and CSRF token rotate on sign-in, reset and explicit regeneration.
  With scopes, the session id rotates and only the acting scope gets a new CSRF
  token; other scopes keep their entry and CSRF token. The old store entry is
  retired on commit, so a fixed pre-login cookie never becomes authenticated.
- A password reset increments `session_version` only in that scope's account
  store; older sessions for that scope then fail `CurrentUser`, while other
  scopes stay signed in.
- The session store is in memory. Every process has its own sessions, so a
  multi-process deployment needs sticky sessions or a shared session
  implementation, which this package does not ship.
- Two concurrent requests that load the same session both save their own copy;
  the last commit wins. Keep per-request session writes independent, or use an
  application-level lock when two writes must be ordered.

## Multiple scopes

A scope is a separate auth identity with its own store, mailer, cookies, CSRF
tokens and route prefix. The default scope is `user` (prefix `/auth`). A named
scope such as `admin` defaults to `/admin/auth` and the
`_iron_auth_admin_session` cookie. The same email can be a separate account in
each scope.

```go
userCfg := auth.DefaultConfigForScope("user")
userCfg.Store = auth.NewMemoryStore()
userCfg.Mailer = auth.NewMemoryMailer()
adminCfg := auth.DefaultConfigForScope("admin")
adminCfg.Store = auth.NewMemoryStore()
adminCfg.Mailer = auth.NewMemoryMailer()

registry, err := auth.NewRegistry(userCfg, adminCfg)
if err != nil {
	log.Fatal(err) // duplicate scope, prefix or cookie
}
mux.Handle("/", registry.Handler()) // mounts /auth and /admin/auth
```

`DefaultConfigForScope("admin")` sets `Scope="admin"`, `PathPrefix="/admin/auth"`
and `TablePrefix="admin_"`. `New` and `NewRegistry` run the same resolver, so
setting `cfg.Scope = "admin"` on `DefaultConfig()` also derives the named
prefix and cookie; an explicit non-default `PathPrefix` is kept.
`NewRegistry` rejects duplicate scope names, route prefixes and session or
remember cookie names at startup. `registry.Auth(scope)`, `registry.Require`,
`registry.Scopes()` and `registry.Handler()` expose the mounted services.

Signed-in scopes share one server-side session value under the key `auth.v2`.
The value is one JSON string capped at 16 KiB:

```json
{"v":2,"scopes":{"user":{"user_id":"1","session_version":0,"csrf":"…","started_at":1765800000},"admin":{"user_id":"1","session_version":0,"csrf":"…","started_at":1765800300}}}
```

Each entry has its own `session_version`, CSRF token and start time. The codec
is exported as `EnvelopeKey`, `EnvelopeVersion`, `MaxEnvelopeBytes`,
`ScopeEnvelope`, `ScopeSession` and `ParseScopeEnvelope`. Malformed JSON, wrong
types, duplicate object keys, an unsupported version, an oversized value or one
bad entry fail closed for every scope; a present malformed `auth.v2` never
falls back to the legacy keys. When `auth.v2` is absent, the legacy flat keys
(`auth.user_id`, `auth.session_version`, `auth.signed_in_at`, legacy CSRF) are
read as the `user` scope only and migrated to `auth.v2` on the next auth write.
Non-auth session keys stay outside the envelope.

Sign-in, current-user checks, password/magic/Google/TOTP/reset sign-in, sign-out,
stale cleanup, remember tokens, API tokens, TOTP challenge state, OAuth state,
reset/confirmation/unlock/magic mail links and forms all act on the scope of
the handler that served the request. A CSRF token, session entry, remember
token or API token from the `user` scope cannot authenticate the `admin` scope;
a wrong-scope API token returns 401. Signing out of one scope removes only that
scope's entry, pending TOTP challenge and remember tokens; other scopes stay
signed in. A last sign-out leaves a valid empty envelope
`{"v":2,"scopes":{}}`, never legacy keys.

Cookies are `_iron_session` and `_iron_session_remember` for `user` (unchanged
from earlier Go releases) and `_iron_auth_<scope>_session` with its derived
`_remember` cookie for a named scope. This default user cookie differs from
Rust's `_iron_auth_session`; see [PARITY.md](PARITY.md). Use a separate
`Store` for each scope. SQL stores use `Config.TablePrefix` (`""` for `user`,
`<scope>_` for a named scope) on every table and index owned by the scope;
[GUIDES.md](GUIDES.md) has the schema and migration notes. Scoped auth is on
`main`; install `@main` until the next tagged release.

## Optional one-click Google auth

Google auth costs nothing beyond a Google account. OAuth consent and web client
creation are free; the API calls used here are Google's OpenID userinfo and
token endpoints, not a paid API.

1. Create a Google Cloud project and configure the OAuth consent screen
   (External, Testing is fine for development; add yourself as a test user).
2. Create an OAuth client of type **Web application**.
3. Add `http://localhost:3000/auth/oauth/google/callback` and your production
   `https://your-app.example/auth/oauth/google/callback` as authorized redirect
   URIs.
4. Set the credentials in the environment and enable the provider:

```go
cfg.Google = &auth.GoogleConfig{
	ClientID:     os.Getenv("GOOGLE_CLIENT_ID"),
	ClientSecret: os.Getenv("GOOGLE_CLIENT_SECRET"),
	// RedirectURL can be omitted; it defaults to BaseURL + PathPrefix +
	// "/oauth/google/callback".
}
```

The login page then shows **Continue with Google**. The flow uses OAuth 2.0
authorization code + PKCE S256, keeps state and the verifier in the server-side
session, verifies `email_verified`, and stores the Google subject as the stable
identity. It does not adopt an existing password account from a matching
address: an anonymous callback whose verified email already belongs to a local
account is refused (409) and the user is told to sign in with the password, or
reset it if unknown, and connect Google from that account. A signed-in user may
connect Google only when the Google address matches the current account. A new
address creates a confirmed account. If Google changes the address of a linked
account, the local email moves to the new address when it is unused and reset,
confirmation, unlock and magic links for the old address are revoked; a
collision with another account is refused. Google's verified email satisfies
confirmation; a locked account never receives a session. If Google returns
`email_verified: false`, sign-in is refused.

To connect Google explicitly, a signed-in user opens
`{PathPrefix}/oauth/google/start`; the account page shows **Connect Google**
when the provider is configured and the account is not linked, and shows when
it is connected. A refused anonymous callback's error page links to password
reset, because a victim of email pre-registration may not know the password.

See `GOOGLE_SETUP.md` for a copy-paste brief for a free coding agent to walk a
human through the console and verify the callback.

## Account page and TOTP

`GET {PathPrefix}/account` is the signed-in account page. It can change the
email, change or set a password, disconnect Google, and manage
authenticator-app two-factor authentication. An account created through Google
has no password; it can set one without an old password, and it must do so
before it can disconnect Google or change its email.

TOTP enrollment gives the user a base32 secret and an `otpauth://` URI. After
the app shows a valid code, the account page shows recovery codes exactly once.
Each recovery code works once. A valid authenticator code is also one-use for
sign-in, `DisableTOTP` and `RegenerateTOTPRecoveryCodes`; enrollment verifies a
code without consuming its step. `Store.ConsumeTOTPStep` advances
`totp_last_used_step` atomically, so a replay is refused (`422`) even across
processes; a replay on the sign-in page also counts as a failed challenge
attempt (`429` after five). Sign-in with a password, a magic link or Google
all stop at `{PathPrefix}/totp` while the factor is on; no authenticated
session exists until `SignInTOTP` succeeds. `SignInAfterReset` also stops at
the second factor instead of starting a session.

A remember cookie is one factor. It never replaces TOTP. When TOTP is on,
`Resume` refuses the cookie and revokes the account's remember tokens, so the
browser must sign in again and pass the challenge. Confirming TOTP also
revokes tokens issued before enrollment. Shorten `RememberFor` if remembered
sessions are too long for your threat model.

The secret is stored in the user row so a custom `Store` can persist it. Treat
the store as sensitive: a database copy contains the TOTP seeds.

## Security model

- Argon2id (19 MiB, 2 iterations), random salt, 12-character minimum.
- Opaque server-side sessions; id and CSRF token rotate on sign-in and reset.
  Regeneration retires the old store entry.
- CSRF on every state-changing route, in the form body or `X-CSRF-Token`.
  Comparison is constant-time.
- One-time tokens are random, expiring, single-use and stored as SHA-256
  digests. Remember tokens are hashed, reusable until expiry, and revoked by
  sign-out, password reset, lockout, TOTP enrollment and a TOTP-refused resume.
  Issuing a new remember token revokes the account's previous one, so only the
  most recent device stays remembered.
- Generic credential errors, dummy-hash verification for unknown emails, and
  generic reset/confirmation/unlock/magic responses. Google's stable subject is
  the identity; an anonymous Google callback never adopts a password account
  from a matching email. Explicit linking requires a signed-in account and a
  matching address; an unknown subject still creates a new account.
- Per-account and per-IP login throttling, plus account lockout. The account
  budget is `ThrottleAttempts`; the client-IP budget is four times wider, so a
  shared office address is not punished like one account. A successful sign-in
  clears only the account key. Lockout increments the session version and
  revokes remember tokens, so existing sessions stop working. The throttle map
  is bounded and fails closed.
- HTML responses set `Cache-Control: no-store`, `Referrer-Policy: no-referrer`,
  `X-Frame-Options: DENY` and a restrictive CSP.
- IP tracking uses the socket peer by default. `TrustProxyHeaders` makes it read
  `X-Forwarded-For`/`X-Real-IP`; enable it only behind a proxy that overwrites
  those headers. A direct client can spoof them.
- TOTP secrets are stored as text in the user row; recovery codes are stored
  as SHA-256 digests and are removed when used. `MemoryStore` removes a digest
  under its lock, so one code cannot be spent twice. Authenticator codes are
  one-use: the store must implement the atomic `ConsumeTOTPStep`; `MemoryStore`
  does. A second factor is required after password, magic-link and Google
  sign-in, and after a password reset that would otherwise start a session.
- Give each scope its own `Store`; do not share one account table between two
  scopes. `NewRegistry` rejects duplicate scope names, prefixes and cookie
  names. Keep the `auth.v2` envelope fail-closed rule: malformed or oversized
  envelopes sign out every scope and never fall back to legacy keys.
- The password hash, OAuth subject, TOTP secret, recovery digests and session
  version are not in the JSON user view.
- API tokens are bearer credentials stored as SHA-256 digests. They expire,
  record their last use, do not bypass a lockout, and are revoked by a password
  change or reset. The token page and JSON routes list only the owner's tokens
  and never return a digest. Show the raw value once, at issue time.

## Tests

```bash
go test ./...
go test -race ./...
go vet ./...
```

The tests cover registration, duplicate emails, sign-in tracking, credential
enumeration, CSRF rejection, lockout and unlock, reset replay and expiry,
session revocation, confirmation, remember-me, magic links, per-account and
per-IP throttling, timeouts, the memory store, the HTTP surface, session
regeneration, the Google link rules, account email and password changes, TOTP
on every sign-in path, recovery codes including concurrent use, the TOTP
algorithm vector, the SMTP client including a stalled session, the queued
mailer, API token issue, list, revoke, use, expiry, lockout, confirmation and
guard parsing, the token routes and their CSRF checks, a failed password store
that must not leave a live token, scoped envelopes and registries, cross-scope
isolation for sessions, CSRF, remember tokens, API tokens, TOTP challenges,
OAuth state and mail links, per-scope throttle budgets and per-mount IP budgets,
the one-use TOTP replay guard including concurrent replay and re-enrollment,
and the shared scoped conformance vector. They use `httptest` and a cookie jar,
not mocks of the HTTP layer. `PERFORMANCE.md` records the scoped envelope
benchmarks and their commit.

## Documentation

- [`TUTORIAL.md`](TUTORIAL.md) — add auth to a Go application in 15 minutes.
- [`GUIDES.md`](GUIDES.md) — production store, mailer, proxy, API and testing
  guides.
- [`PARITY.md`](PARITY.md) — the canonical route, JSON, throttle and header
  contract shared with the Rust ports.
- [`DECISIONS.md`](DECISIONS.md) — the passkeys/WebAuthn decision record.
- [`PORTING.md`](PORTING.md) — how the Go port was made and what it keeps from
  the Rust implementation.
- [`BLOG.md`](BLOG.md) — a blog post on why the port exists and what it costs.
- [`RUST.md`](RUST.md) — the Rust implementation this port came from.
- [Rust vs Go](https://iron.freebuff.site/docs/auth-ports) — the full comparison.

## Scope for this release

This release covers the common Devise surface for one application:
registration, password sign-in, shared server-side sessions, CSRF, password
recovery, confirmation, lockout, throttling, remember-me, tracking, magic
links, optional Google, account email and password editing, TOTP with recovery
codes and one-use replay protection, scoped multi-mount auth with the `auth.v2`
session envelope, hashed API tokens with issue/list/revoke routes, and SMTP or
queued mail.

These are deliberately out of scope, not unfinished: WebAuthn/passkeys (see
[DECISIONS.md](DECISIONS.md)), an administrator UI, a provider table beyond
Google, durable SQL adapters, a shared multi-process session backend, and
durable background jobs. The `Store`, `Mailer`, `GoogleExchanger`
and `SessionStore` seams are where an application adds them. The HTML pages are
deliberately plain; they are a working surface, not a design system.

## Project

- Source: <https://github.com/Bindles/ironauth>
- Issues: <https://github.com/Bindles/ironauth/issues>
- Changelog: [`CHANGELOG.md`](CHANGELOG.md)
- Security: [`SECURITY.md`](SECURITY.md)
- Website: <https://ironauth.freebuff.site/>

## License

MIT. See [`LICENSE`](LICENSE).
