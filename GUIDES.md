# Guides

Short, practical guides for putting the Go auth port into a real application.
The [README](README.md) is the reference; this file is the operator's view.

## Production checklist

Before the first real user:

- [ ] `BaseURL` is the public `https://` origin. Reset, confirmation, unlock and
      magic links use it.
- [ ] `SecureCookies` is true, or `Sessions.Secure` is set on the store.
- [ ] The store is durable. `MemoryStore` loses everything on restart.
- [ ] The mailer delivers. The default no-op mailer drops every message.
- [ ] The database has the unique indexes below.
- [ ] A trusted proxy overwrites `X-Forwarded-For`, and `TrustProxyHeaders` is
      true only on that deployment. Otherwise the socket address is used.
- [ ] One process, or sticky sessions. The included session store is in memory.
- [ ] The login, reset and magic-link routes have edge rate limits as well as
      the package's per-account and per-IP login throttle.
- [ ] Logs do not contain passwords, tokens, session ids or mail bodies.
- [ ] `go test -race ./...` passes in CI.
- [ ] The mailer is monitored, and `QueueMailer.Close` runs during shutdown if
      the queue is used.
- [ ] The store persists `totp_secret`, `totp_enabled_at` and
      `totp_recovery_hashes`; treat a dump as sensitive.

## A SQL store

`Store` is a small interface, but six methods carry the concurrency rules:
`CreateUser`, `UpdateUser`, `UpdateUserFields`, `ConsumeToken`, `SetPassword`
and `ConsumeTOTPStep`. The service uses `UpdateUserFields` so a sign-in counter
cannot overwrite a password reset that landed while the request was in flight.

### PostgreSQL schema

```sql
create table auth_users (
    id                  bigserial primary key,
    email               text not null unique,
    password_hash       text not null default '',
    confirmed_at        timestamptz,
    failed_attempts     integer not null default 0,
    locked_at           timestamptz,
    sign_in_count       integer not null default 0,
    current_sign_in_at  timestamptz,
    last_sign_in_at     timestamptz,
    current_sign_in_ip  text,
    last_sign_in_ip     text,
    session_version     integer not null default 0,
    oauth_provider      text,
    oauth_subject       text,
    totp_secret         text not null default '',
    totp_enabled_at     timestamptz,
    totp_recovery_hashes text not null default '',
    totp_last_used_step bigint not null default 0,
    created_at          timestamptz not null,
    updated_at          timestamptz not null
);

-- A subject is unique per provider, and null/empty subjects do not collide.
create unique index auth_users_oauth_subject
    on auth_users (oauth_provider, oauth_subject)
    where oauth_subject is not null and oauth_subject <> '';

create table auth_tokens (
    id          bigserial primary key,
    user_id     bigint not null references auth_users (id) on delete cascade,
    purpose     text not null,
    digest      text not null unique,
    expires_at  timestamptz not null
);

create index auth_tokens_user_purpose on auth_tokens (user_id, purpose);

create table auth_api_tokens (
    id           bigserial primary key,
    user_id      bigint not null references auth_users (id) on delete cascade,
    name         text not null default 'API token',
    digest       text not null unique,
    expires_at   timestamptz not null,
    last_used_at timestamptz,
    created_at   timestamptz not null,
    updated_at   timestamptz not null
);

create index auth_api_tokens_user on auth_api_tokens (user_id);
```

Store every timestamp in UTC. `time.Time` values from the package are UTC
except for values a caller supplies.

### Scoped auth and SQL stores

One auth scope owns one table set. The default `user` scope keeps the
unprefixed names above and an empty `Config.TablePrefix`. A named scope uses
its `Config.TablePrefix` (default `<scope>_`) on **every** table and index:

| Scope | Users | One-time tokens | API tokens |
|---|---|---|---|
| `user` | `auth_users` | `auth_tokens` | `auth_api_tokens` |
| `admin` | `admin_auth_users` | `admin_auth_tokens` | `admin_auth_api_tokens` |

Foreign keys point at that scope's user table. Do not add a shared `scope`
column: a missing filter must not become a cross-scope login. The same email
is a separate row in each scope's user table. In Go, create one `Store` per
scope, pass its `TablePrefix`, and mount the services with `NewRegistry`.
`MemoryStore` isolates scopes only when each scope gets its own instance.

Add a named scope with an idempotent migration that creates only that
scope's tables and indexes:

```sql
begin;
create table if not exists admin_auth_users (
    id bigserial primary key,
    email text not null unique
    -- the same columns as auth_users (including totp_last_used_step)
);
create table if not exists admin_auth_tokens (
    id bigserial primary key,
    user_id bigint not null references admin_auth_users (id) on delete cascade,
    purpose text not null,
    digest text not null unique,
    expires_at timestamptz not null
);
create table if not exists admin_auth_api_tokens (
    id bigserial primary key,
    user_id bigint not null references admin_auth_users (id) on delete cascade,
    name text not null default 'API token',
    digest text not null unique,
    expires_at timestamptz not null,
    last_used_at timestamptz,
    created_at timestamptz not null,
    updated_at timestamptz not null
);
create index if not exists admin_auth_tokens_user_purpose
    on admin_auth_tokens (user_id, purpose);
create index if not exists admin_auth_api_tokens_user
    on admin_auth_api_tokens (user_id);
commit;
```

Add the scope's unique indexes with the same prefix. On SQLite, enable
`PRAGMA foreign_keys = ON` on every connection, use
`integer primary key autoincrement` for `id`, replace `bigserial`/`bigint` with
`integer` and `timestamptz` with `text` (RFC 3339 UTC), keep the same prefixed
table and index names, and include `totp_last_used_step integer not null
default 0` on `admin_auth_users`. In Postgres, keep `bigserial`, `bigint` and
`timestamptz` and add the same unique indexes. Run each scope's migration and
rollback in one transaction.

Rollback drops only the scope's tables and indexes, child tables first; the
`user` tables are untouched:

```sql
drop table if exists admin_auth_api_tokens;
drop table if exists admin_auth_tokens;
drop table if exists admin_auth_users;
```

Dropping a table also drops its indexes; drop prefixed indexes explicitly first
if your migration tool manages them separately. The session envelope (`auth.v2`)
lives in the session store, not in these tables, so a new scope does not migrate
sessions. A flat legacy session (`auth.user_id`, `auth.session_version`,
`auth.signed_in_at`, `auth.csrf`) reads as the `user` scope and migrates to
`auth.v2` on the next auth write with no forced logout. A single-scope app
keeps `/auth`, `_iron_session` and the unprefixed tables, routes and cookies.

### API token storage

An API token is a bearer credential. Store the SHA-256 `digest`, never the raw
value: the raw value is shown once, when it is issued. Keep `digest` unique and
index `user_id`.

- `CreateAPIToken` assigns `id` and must return `auth.ErrConflict` for an empty
  or duplicate digest.
- `ListAPITokens(userID)` returns only that account's rows. The route layer
  removes the digest before it serializes them; do not return it in a list.
- `DeleteAPIToken(userID, id)` removes the row only when both match, and reports
  whether it removed anything.
- `TouchAPIToken` records `last_used_at`. A failed write is best effort and does
  not reject an otherwise valid token.
- `SetPassword(userID, fields)` applies the password update and revokes the
  account's remember and API tokens. Run the update and both deletes in one
  transaction; a failed revoke must not leave a live bearer token.

### ConsumeToken must be atomic

A reset link may only work once. In PostgreSQL, `DELETE ... RETURNING` is one
statement:

```go
func (s *SQLStore) ConsumeToken(ctx context.Context, digest, purpose string) (*auth.Token, error) {
	var token auth.Token
	err := s.db.QueryRowContext(ctx, `
		delete from auth_tokens
		where digest = $1 and purpose = $2
		returning id, user_id, purpose, digest, expires_at`,
		digest, purpose,
	).Scan(&token.ID, &token.UserID, &token.Purpose, &token.Digest, &token.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, auth.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &token, nil
}
```

On MySQL without `DELETE ... RETURNING`, use a transaction: `SELECT ... FOR
UPDATE`, then `DELETE`, then commit. A lookup followed by a separate delete is
a replay race.

### ConsumeTOTPStep must be atomic

An authenticator code is one-use. Make the compare-and-set one statement and
check the affected row count:

```go
func (s *SQLStore) ConsumeTOTPStep(ctx context.Context, userID, step int64) (bool, error) {
	result, err := s.db.ExecContext(ctx, `
		update `+s.table("users")+`
		set totp_last_used_step = $1, updated_at = now()
		where id = $2 and totp_last_used_step < $1`, step, userID)
	if err != nil {
		return false, err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return false, err
	}
	return n == 1, nil
}
```

Zero affected rows means the step was already spent or the user is missing;
return `false, nil`. A whole-row `UpdateUser` must not lower
`totp_last_used_step` (exclude the column or use
`greatest(totp_last_used_step, $n)`). Only `BeginTOTP` and `DisableTOTP` reset
it to `int64(0)` through `UpdateUserFields`; `ConfirmTOTP` does not consume a
step.

### UpdateUserFields must be a whitelist

Never build a column name from a request. The package only sends the documented
snake_case names; reject anything else:

```go
var userFieldColumns = map[string]string{
	"email":               "email",
	"password_hash":       "password_hash",
	"confirmed_at":        "confirmed_at",
	"failed_attempts":     "failed_attempts",
	"locked_at":           "locked_at",
	"sign_in_count":       "sign_in_count",
	"current_sign_in_at":  "current_sign_in_at",
	"last_sign_in_at":     "last_sign_in_at",
	"current_sign_in_ip":  "current_sign_in_ip",
	"last_sign_in_ip":     "last_sign_in_ip",
	"session_version":     "session_version",
	"oauth_provider":      "oauth_provider",
	"oauth_subject":       "oauth_subject",
	"totp_secret":         "totp_secret",
	"totp_enabled_at":     "totp_enabled_at",
	"totp_recovery_hashes": "totp_recovery_hashes",
	"totp_last_used_step": "totp_last_used_step",
}

func (s *SQLStore) UpdateUserFields(ctx context.Context, id int64, fields map[string]any) error {
	if len(fields) == 0 {
		return nil
	}
	set := make([]string, 0, len(fields)+1)
	args := make([]any, 0, len(fields)+1)
	position := 1
	for key, value := range fields {
		column, ok := userFieldColumns[key]
		if !ok {
			return fmt.Errorf("auth: unknown user field %q", key)
		}
		set = append(set, fmt.Sprintf("%s = $%d", column, position))
		args = append(args, value)
		position++
	}
	set = append(set, "updated_at = now()")
	args = append(args, id)
	_, err := s.db.ExecContext(ctx,
		"update auth_users set "+strings.Join(set, ", ")+" where id = $"+strconv.Itoa(position),
		args...)
	if isUniqueViolation(err) {
		return auth.ErrConflict
	}
	return err
}
```

The same `ErrConflict` mapping is required in `CreateUser` and `UpdateUser`.
A duplicate normalized email or a duplicate provider subject must not become a
500. `UpdateUser` saves the whole row but must still enforce both unique rules.

### Normalize before a lookup or write

`Auth` normalizes the addresses it receives. A store should also normalize
before an insert or lookup, so another caller cannot create
`Ada@Example.com` next to `ada@example.com`:

```go
email = auth.NormalizeEmail(email)
```

Add a unique index on the normalized column. `MemoryStore` uses the map key as
the normalized address.

### Do not expose the private columns

`PublicUser` is the JSON-safe view and deliberately omits `PasswordHash`,
`OAuthSubject`, `TOTPSecret`, `TOTPRecoveryHashes` and `SessionVersion`. Do not
serialize `User` to a client. The private `User` fields have `json:"-"`, but an
explicit view is clearer. Treat a database dump as sensitive: it contains TOTP
seeds.

## Mail delivery

`Mailer` is one method:

```go
type MailerFunc func(context.Context, auth.Email) error

func (f MailerFunc) Deliver(ctx context.Context, mail auth.Email) error {
	return f(ctx, mail)
}
```

That adapter is enough for any provider SDK, a queue client or a test:

```go
cfg.Mailer = auth.MailerFunc(func(ctx context.Context, mail auth.Email) error {
	return provider.Send(ctx, provider.Message{
		To:      mail.To,
		Subject: mail.Subject,
		Text:    mail.Body,
	})
})
```

The body is plain text and contains the action link. Send it as `text/plain`.
The link is a credential: do not log the body in production, and do not put it
in an analytics event or an error report. The auth service deliberately
discards a delivery error, so a mail outage cannot become an account-existence
signal; the mailer should log or record its own failures.

For local development, `auth.NewMemoryMailer()` records messages and
`MemoryMailer.Last(auth.PurposeReset)` returns the most recent reset message.

`SMTPMailer` is a real transport. It uses STARTTLS when the server offers it
and implicit TLS when `ImplicitTLS` is true:

```go
mailer := &auth.SMTPMailer{Config: auth.SMTPConfig{
	Host: "smtp.example.com", Port: 587,
	Username: os.Getenv("SMTP_USER"), Password: os.Getenv("SMTP_PASSWORD"),
	From: "Notes <notes@example.com>", Timeout: 15 * time.Second,
}}
cfg.Mailer = mailer
```

For a slow relay, put `NewQueueMailer(mailer, 256)` in front of it. `Deliver`
then returns after the memory enqueue, and one worker retries each message.
Call `Close` during shutdown:

```go
queue := auth.NewQueueMailer(mailer, 256)
cfg.Mailer = queue
defer queue.Close()
```

The queue is not durable. A process exit loses queued messages; use a real job
queue when that matters. A full queue rejects the message with an error and the
service discards it, so monitor `LastError()` and the queue depth in production.

## Reverse proxies and client IP

`clientIP` uses the socket peer by default. When `Config.TrustProxyHeaders` is
true, it uses, in order:

1. the first address in `X-Forwarded-For`;
2. `X-Real-IP`;
3. the socket peer.

Only enable `TrustProxyHeaders` behind a proxy that **overwrites** both headers.
A client that can send its own `X-Forwarded-For` can otherwise choose the IP
recorded in `current_sign_in_ip` and rotate the login-throttle key. If the
application is directly exposed, leave it false.

## Sessions across processes

The included `SessionStore` is an in-memory map protected by a mutex. Each
process has its own sessions. For more than one process:

- use sticky sessions at the load balancer, or
- keep one process for auth and forward to it, or
- implement a shared session store.

The package does not ship a shared session implementation. `Config.Sessions` is
a concrete `*SessionStore`, not an interface, so a shared store is a source
change, not a drop-in adapter. Plan for it before scaling out. Scoped auth uses
the same in-memory store; each scope normally has its own session cookie and
store, and `NewRegistry` rejects duplicate cookie names.

Two requests that load the same session both write their own copy; the last
commit wins. Keep session writes per request, or lock at the application level
when two writes must be ordered.

## JSON clients and CSRF

A JSON client needs two steps:

1. `GET <prefix>/session` with a cookie jar. The response contains
   `csrf_token` and sets the session cookie.
2. Send `X-CSRF-Token: <token>` on every `POST`.

```bash
curl -s -c cookies.txt -H 'Accept: application/json' \
  http://localhost:3000/auth/session

curl -s -b cookies.txt -c cookies.txt \
  -H 'Accept: application/json' -H 'Content-Type: application/json' \
  -H 'X-CSRF-Token: <token>' \
  -d '{"email":"ada@example.com","password":"correct horse battery staple"}' \
  http://localhost:3000/auth/login
```

JSON requests are detected from `Accept: application/json` or
`Content-Type: application/json`. A JSON sign-in returns the user and
`"remember": true|false`; the session is in `Set-Cookie`. Errors are
`{"error":{"message":"…","fields":{…}}}`.

The login and register HTML pages are HTML; `GET /auth/session` is the JSON
entry point.

## Testing

Use the real handler, `httptest` and a cookie jar. The package's own tests do
this, so they exercise cookies, CSRF and redirects rather than a mock:

```go
cfg := auth.DefaultConfig()
cfg.BaseURL = "http://example.test"
mailer := auth.NewMemoryMailer()
cfg.Mailer = mailer
a, err := auth.New(cfg)
if err != nil {
	t.Fatal(err)
}
srv := httptest.NewServer(a.Handler())
defer srv.Close()

jar, _ := cookiejar.New(nil)
client := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}}
```

`CheckRedirect` keeps a `303` visible so the test can assert the `Location`
header. To test expiry without sleeping, set `Config.Now` to a fixed clock
before `auth.New`.

A test for a reset link:

```go
mail, ok := mailer.Last(auth.PurposeReset)
if !ok {
	t.Fatal("no reset mail")
}
// mail.Body ends with the absolute link, including ?token=…
```

The raw token is in the mail body by design. That is why the mailer seam is
the boundary to a real provider and why tests use the memory mailer.

## Devise mapping

| Devise | Go port |
|---|---|
| `database_authenticatable` | `Auth.SignIn`, Argon2id |
| `registerable` | `Auth.Register` |
| `recoverable` | `RequestPasswordReset`, `ResetPassword` |
| `rememberable` | remember cookie, `Auth.Resume` |
| `trackable` | `SignInCount`, current/last time and IP |
| `validatable` | unique normalized email, password length |
| `confirmable` | `Confirm`, `ResendConfirmation` |
| `lockable` | failed attempts, lockout, `Unlock` |
| `timeoutable` | `Config.Timeout` and the session store |
| `omniauthable` | optional Google one-click; `GoogleExchanger` is the seam |
| magic links | `RequestMagicLink`, `MagicSignIn` |
| account editing | `ChangeEmail`, `ChangePassword`, `DisconnectGoogle` |
| `two_factor_authentication` | `BeginTOTP`, `ConfirmTOTP`, `SignInTOTP` |

The shared `auth_tokens` table replaces Devise's per-purpose columns
(`reset_password_token`, `confirmation_token`, `unlock_token`): one table hashes
every token, records its purpose and expiry, and deletes it on use. TOTP uses
columns on the user row because it has one active secret. Recovery codes are
hashed and stored as a newline-separated list. A store that implements
`TOTPRecoveryConsumer` removes one digest atomically; `MemoryStore` does.

## Security checklist

- Serve auth over HTTPS. `SecureCookies` only marks cookies; it does not
  provide TLS.
- Use a durable store with the unique indexes, the atomic `ConsumeToken` and
the atomic `ConsumeTOTPStep`. Implement `TOTPRecoveryConsumer` with the same
atomicity if recovery codes are enabled and more than one process serves the
account.
- Give each auth scope its own store and prefixed tables. Never share one
  account table between scopes, and keep `auth.v2` envelope parsing fail-closed.
- Set `BaseURL` to the public origin. A localhost base URL mails broken links.
- Use a real mailer, and keep message bodies out of logs.
- Put a rate limit in front of `/auth/login`, `/auth/password/forgot`,
  `/auth/magic` and `/auth/register`. The per-account and per-IP throttle is
  per-process; it is not a replacement for an edge limit.
- Do not trust `X-Forwarded-For` unless your proxy overwrites it.
- Rotate the session on any privilege change. Sign-in, reset and
  `Regenerate` already do.
- Review the lockout trade-off. Lockout blocks password guessing but also lets
  someone lock a known account for `UnlockIn`; the unlock mail is the recovery
  path.
- Treat reset, confirmation, unlock and magic links as passwords. They are
  single-use, expiring and hashed at rest, but they are still credentials in an
  inbox.
- Require TOTP for privileged accounts, and store the TOTP secret as carefully
  as the password hash. A database copy can generate valid codes.
- A remembered browser cannot skip TOTP. `Resume` refuses a TOTP-enabled
  account and revokes its remember tokens, so the browser must sign in and pass
  the challenge again. Confirming TOTP also revokes earlier remember tokens.
- Keep the package and `golang.org/x/crypto` current.
