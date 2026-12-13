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
