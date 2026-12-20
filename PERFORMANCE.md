# Performance and security evidence

This page records reproducible auth numbers and the commands that produced
them. The numbers are a snapshot of the machine below, not a service-level
guarantee. They measure the auth code with the in-memory store; a database,
network and TLS add their own cost.

## Machine and build

- CPU: 11th Gen Intel Core i5-11400 @ 2.60 GHz, 12 logical processors.
- OS: Windows, amd64.
- Go: 1.23.6 for the 2026-12-11 results; Go 1.27.5 for the 2026-12-20 scoped
  section below.
- Rust: 1.100.1 (release profile).
- Password hash: Argon2id, 19 MiB memory, 2 iterations, 1 lane (32-byte key in
  Go; the Rust and Go defaults use the same cost).

## Results

Measured 2026-12-11, before scoped auth. The scoped session section below
re-measures `CurrentUser` with the `auth.v2` envelope on Go 1.27.5.

| Operation | Rust core | Go |
|---|---|---|
| Password sign-in | p50 25.52 ms, p95 26.79 ms; 40/s | 29.32 ms/op mean (10 runs); 34/s |
| Current-user session check | p50 1.70 µs, p95 2.20 µs; 601k/s | 410.7 ns/op; 2.4M/s |
| API token authentication | p50 2.70 µs, p95 4.40 µs; 336k/s | 784.3 ns/op; 1.3M/s |
| Argon2id verify alone | not isolated; sign-in is Argon2-dominated | 27.93 ms/op, 19.9 MB/op, 45 allocs/op |

The Rust sign-in sample includes the store lookup, Argon2id verify, session
rotation and sign-in tracking. The Go sign-in number is the benchmark mean of
10 runs, so it has no p95. The Go session and token checks use the in-memory
store and a warm cache; a durable store will be slower.

## Reproduce it

Go, from `ironauth`:

```bash
GOTOOLCHAIN=local go test ./auth -run '^$' \
  -bench 'Benchmark(Argon2idVerify|PasswordSignIn)$' \
  -benchtime=10x -count=1

GOTOOLCHAIN=local go test ./auth -run '^$' \
  -bench 'Benchmark(CurrentUser|APITokenAuthenticate)$' \
  -benchtime=1s -count=1
```

Rust, from the iron repository:

```bash
cargo test -p iron-auth-core --release --test bench_evidence -- \
  --ignored --nocapture
```

The 2026-12-11 commands above reproduce the historical pre-scope numbers at that
commit; on current code `BenchmarkCurrentUser` includes the `auth.v2` envelope
path. Use the scoped section below for current numbers.

The benchmarks are ordinary test files:
`auth/bench_evidence_test.go` and
`crates/iron-auth-core/tests/bench_evidence.rs`.

## Scoped session envelope (2026-12-20)

Measured at commit `f06bc1bc983b5f5c8a9acdef1a1fbf2fdee81b05` on an 11th Gen
Intel Core i5-11400 @ 2.60 GHz (6 cores, 12 logical processors), Windows 11
Home, amd64, Go 1.27.5. Each time is the median of five `-benchtime=1s
-count=5` runs with the in-memory store.

| Benchmark | Median ns/op | B/op | allocs/op | What it measures |
|---|---:|---:|---:|---|
| `BenchmarkCurrentUser` | 2,741 | 3,184 | 44 | One signed-in default `user` scope; reads and strictly parses `auth.v2` |
| `BenchmarkScopedCurrentUser` | 3,880 | 3,888 | 63 | Named `admin` scope when one shared session holds both `user` and `admin` entries |
| `BenchmarkScopeEnvelopeRead` | 3,652 | 3,376 | 61 | Session read plus strict parse of a two-scope `auth.v2` value |
| `BenchmarkScopeEnvelopeParse` | 3,701 | 3,376 | 61 | Strict parse of a two-scope JSON value (duplicate keys, field checks, 16 KiB bound) |
| `BenchmarkScopeEnvelopeEncode` | 1,707 | 1,297 | 10 | Encode a two-scope `auth.v2` value |

The strict envelope parse dominates the per-request `CurrentUser` cost on this
build. The older 410.7 ns/op figure was measured before scoped auth and is not
comparable. No speedup is claimed. Each scoped auth read parses the envelope
strictly, and every write goes through the same strict encoding.

Reproduce:

```bash
GOTOOLCHAIN=local go test ./auth -run '^$' \
  -bench 'Benchmark(ScopedCurrentUser|ScopeEnvelopeRead|ScopeEnvelopeParse|ScopeEnvelopeEncode|CurrentUser)$' \
  -benchmem -benchtime=1s -count=5
```

## Security regression tests

Revocation, expiry, lockout and throttling are separate tests. They run in the
normal suites and do not need a benchmark profile.

Go:

```bash
go test ./auth -run 'Test(APITokensAreIssuedHashedAndUsable|AnAPITokenDoesNotBypassLockout|AnExpiredAPITokenIsDeleted|RevokingAnAPITokenRequiresTheOwner|LockoutUnlockAndThrottle|LoginIPThrottleStopsASpray)$'
```

Rust:

```bash
cargo test -p iron-auth-core --test iron_parity lockout
cargo test -p iron-auth-core --test iron_parity api_tokens
cargo test -p iron-auth-core --test api_token_routes
```

The shared contract suite runs both ports against one fixture checked into both
repositories. See `conformance/README.md` and `PARITY.md`.

## Notes

- The login throttle is per process. An edge rate limit is still required when
  the application runs more than one process.
- The Argon2id cost is intentional. Lowering it to make the sign-in number
  smaller weakens the password boundary.
- The numbers vary with CPU load, allocator state and build flags. Compare
  before/after on the same machine, not across machines.
