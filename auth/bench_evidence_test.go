package auth

import (
	"context"
	"net/http/httptest"
	"testing"
	"time"
)

const benchPassword = "correct horse battery staple"

func benchService(b *testing.B) (*Auth, int64) {
	b.Helper()
	cfg := DefaultConfig()
	cfg.BaseURL = "http://example.test"
	cfg.Store = NewMemoryStore()
	cfg.Mailer = NewMemoryMailer()
	a, err := New(cfg)
	if err != nil {
		b.Fatal(err)
	}
	user, err := a.Register(context.Background(), "bench@example.com", benchPassword, benchPassword)
	if err != nil {
		b.Fatal(err)
	}
	return a, user.ID
}

func benchSession(a *Auth) *Session {
	return a.Sessions().Load(httptest.NewRequest("GET", "/", nil))
}

var (
	benchEnvelopeSink ScopeEnvelope
	benchEncodedSink  string
)

// benchScopedPair signs one account into both the user and admin scopes on a
// shared session, so the envelope holds two entries on every request.
func benchScopedPair(b *testing.B) (scopedFixture, *Session) {
	b.Helper()
	f := newScopedFixture(b, true)
	ctx := context.Background()
	if _, err := f.user.Register(ctx, "bench@example.com", benchPassword, benchPassword); err != nil {
		b.Fatal(err)
	}
	if _, err := f.admin.Register(ctx, "bench@example.com", benchPassword, benchPassword); err != nil {
		b.Fatal(err)
	}
	_, cookie := signIn(b, f.user, f.shared, "bench@example.com", benchPassword, nil)
	sess, _ := signIn(b, f.admin, f.shared, "bench@example.com", benchPassword, cookie)
	return f, sess
}

// BenchmarkArgon2idVerify measures the password verifier alone. The encoded
// hash is created once, before the timer starts.
func BenchmarkArgon2idVerify(b *testing.B) {
	hash, err := hashPassword(benchPassword)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !verifyPassword(benchPassword, hash) {
			b.Fatal("the benchmark hash did not verify")
		}
	}
}

// BenchmarkPasswordSignIn includes the store lookup, Argon2id verify, session
// regeneration and sign-in tracking write.
func BenchmarkPasswordSignIn(b *testing.B) {
	a, _ := benchService(b)
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		sess := benchSession(a)
		if _, err := a.SignIn(ctx, "bench@example.com", benchPassword, false, "203.0.113.10", sess); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkCurrentUser measures the per-request session check: session lookup,
// user lookup, version, lockout and timeout checks.
func BenchmarkCurrentUser(b *testing.B) {
	a, _ := benchService(b)
	ctx := context.Background()
	sess := benchSession(a)
	if _, err := a.SignIn(ctx, "bench@example.com", benchPassword, false, "203.0.113.10", sess); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := a.CurrentUser(ctx, sess); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkAPITokenAuthenticate measures bearer-token authentication, including
// the last-used write.
// BenchmarkScopedCurrentUser measures the per-request auth check on a named
// scope when one session carries both user and admin entries in auth.v2.
func BenchmarkScopedCurrentUser(b *testing.B) {
	f, sess := benchScopedPair(b)
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := f.admin.CurrentUser(ctx, sess); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkScopeEnvelopeRead measures reading and parsing the auth.v2 value
// from a session that holds two signed-in scopes.
func BenchmarkScopeEnvelopeRead(b *testing.B) {
	_, sess := benchScopedPair(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		benchEnvelopeSink = readScopeEnvelope(sess)
	}
}

const benchEnvelopeRaw = `{"v":2,"scopes":{"user":{"user_id":"1","session_version":1,"csrf":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","started_at":1700000000},"admin":{"user_id":"1","session_version":1,"csrf":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","started_at":1700000000}}}`

// BenchmarkScopeEnvelopeParse measures strict parsing of a two-scope auth.v2
// value (duplicate-key checks, field validation and size bound).
func BenchmarkScopeEnvelopeParse(b *testing.B) {
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		envelope, err := ParseScopeEnvelope(benchEnvelopeRaw)
		if err != nil {
			b.Fatal(err)
		}
		benchEnvelopeSink = envelope
	}
}

// BenchmarkScopeEnvelopeEncode measures encoding a two-scope auth.v2 value.
func BenchmarkScopeEnvelopeEncode(b *testing.B) {
	envelope, err := ParseScopeEnvelope(benchEnvelopeRaw)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		encoded, err := envelope.Encode()
		if err != nil {
			b.Fatal(err)
		}
		benchEncodedSink = encoded
	}
}

func BenchmarkAPITokenAuthenticate(b *testing.B) {
	a, userID := benchService(b)
	issued, err := a.IssueAPIToken(context.Background(), userID, "bench", time.Hour)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := a.AuthenticateAPIToken(context.Background(), issued.Raw); err != nil {
			b.Fatal(err)
		}
	}
}
