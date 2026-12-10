# Changelog

All notable changes to `ironauth` are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
