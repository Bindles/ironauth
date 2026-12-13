# Auth conformance vectors

`vectors.json` is the shared HTTP contract suite for the Rust core and the Go
port. This repository holds the canonical copy. The Rust repository keeps an
identical vendored copy at `conformance/vectors.json` so a standalone Rust
checkout runs. The Rust harness reads its vendored copy, and
the sync test fails when the two copies differ.

The suite covers:

- registration and the session/CSRF hand-off;
- API-token issue, list, revoke and the one-time raw value;
- invalid credentials and the JSON error envelope;
- the per-account and four-times-wider per-IP login budgets.

The fixture uses request steps with a small assertion language:

- `method`, `path`, `accept` (`html` or `json`), optional `form` or `json`;
- `csrf` and `client_ip`;
- `expect.status`, `expect.html_contains`, `expect.json_subset`,
  `expect.json_prefix`, `expect.body_not_contains`, `expect.capture_csrf`;
- `capture` maps a variable to a JSON pointer, for later `{{variable}}`
  substitution.

It deliberately does not assert timestamp formats, redirect locations, or
fields that differ between the ports (for example Go's
`confirmation_required`).

## Run it

```sh
cd ironauth
GOTOOLCHAIN=local go test ./conformance -v
```

The Rust harness lives in `crates/iron-auth-core/tests/conformance.rs`:

```sh
cd iron
cargo test -p iron-auth-core --test conformance -v
```

Add a case here first. It must fail in both ports until both implement it. Change
both copies in one commit. `TestFixtureMatchesRustCheckout` compares the copies
when a sibling checkout is present; set `AUTH_RUST_CONFORMANCE_VECTORS` to
point at it when the directory name differs.
