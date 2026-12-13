# The Rust port

The Go package is a second translation of an auth module that started in Rust.
The Rust implementation is not in this repository. It lives in
[`Bindles/iron`](https://github.com/Bindles/iron), inside the framework:

- **Source:** [`crates/iron/src/auth/`](https://github.com/Bindles/iron/tree/main/crates/iron/src/auth/)
- **Manual:** [`AUTH.md`](https://github.com/Bindles/iron/blob/main/AUTH.md)
- **Port contract:** [`PARITY.md`](PARITY.md) — one page for routes, JSON, throttle and headers
- **Rust vs Go:** [the comparison](https://ironrails-vision-rhkd1q.freebuff.site/docs/auth-ports)
- **Demo:** [run the Rust auth demo](https://ironrails-vision-rhkd1q.freebuff.site/docs/auth-demo)
- **Google setup:** [`AUTH_GOOGLE_SETUP.md`](https://github.com/Bindles/iron/blob/main/AUTH_GOOGLE_SETUP.md)
- **Tests:** Rust auth suite (`cargo test -p iron-auth-core`) with the `oauth` feature
- **Size:** 13 modules and the test files

## Why it is not a separate repository

The Rust module is part of iron on purpose. It uses iron's typed ORM adapter,
its session store, its axum router and its template layer. Those are not small
utility crates; they are the framework. Moving `auth` out would mean inventing
a second set of traits and rewriting the service around them.

The Go port had the opposite starting point. It needed to work without iron, so
it took interfaces (`Store`, `Mailer`, `SessionStore`) and a `net/http`
handler. That is why Go can be a standalone module and Rust stays a framework
module.

## The modules

| Module | What it owns | Lines |
|---|---|---|
| `service.rs` | register, sign in, reset, confirm, lockout, magic links | 1,014 |
| `http.rs` | routes, CSRF, cookies, JSON and HTML replies | 1,304 |
| `totp.rs` | authenticator secrets, challenges and recovery codes | 633 |
| `page.rs` | self-contained HTML pages | 444 |
| `oauth.rs` | Google authorization code and PKCE | 379 |
| `config.rs` | policy and defaults | 260 |
| `user.rs` | account row and public view | 205 |
| `account.rs` | email, password and Google-link changes | 147 |
| `error.rs` | user-facing failures | 132 |
| `mailer.rs` | delivery seam and memory mailer | 137 |
| `mod.rs` | module surface | 99 |
| `token.rs` | purpose-scoped token values | 67 |
| `migration.rs` | the `auth_tokens` and `auth_totp` tables | 68 |
| `tests.rs` | the Rust suite | 1,643 |

The Go package is smaller because it leaves persistence, mail delivery and the
HTTP server to the application. [`PORTING.md`](PORTING.md) maps each Rust module
to its Go file and records the deliberate differences.

## The same rules

The Go port keeps the Rust behaviour that matters:

- Argon2id password hashes with a dummy verification for unknown addresses.
- Opaque server-side sessions; the id and CSRF token rotate on sign-in and
  password reset.
- Hashed, expiring, single-use reset, confirmation, unlock and magic tokens.
- CSRF on every state-changing route, compared in constant time.
- Lockout that increments the session version and revokes remember tokens.
- Generic credential errors and generic recovery responses.
- Google's stable subject as the identity, not the address it reports.
- One remembered device: a new remember token retires the previous one.
- Hashed API tokens with the same issue, list, revoke, expiry and last-used
  rules, served from the same management routes in HTML and JSON.

The Go package changes the shape, not the rules: synchronous methods with
`context.Context`, interfaces instead of traits, `net/http` instead of axum,
and no Cargo feature for Google (a nil `Config.Google` removes the routes).

## Using the Rust port

Use `iron::auth` inside an iron application. The manual covers the config,
routes and service methods:

- [Read `AUTH.md`](https://github.com/Bindles/iron/blob/main/AUTH.md)
- [Read the authentication section in the iron README](https://github.com/Bindles/iron#authentication)
- [Browse the module](https://github.com/Bindles/iron/tree/main/crates/iron/src/auth/)

The Rust port and the Go port share a design record and a test strategy. They
are maintained as two implementations of the same auth surface, not as one
generated from the other.
