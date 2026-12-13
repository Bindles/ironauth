package auth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func newAPITokenEnv(t *testing.T, mutate func(*Config)) (*Auth, *MemoryStore, *MemoryMailer) {
	t.Helper()
	store := NewMemoryStore()
	mailer := NewMemoryMailer()
	cfg := DefaultConfig()
	cfg.Store = store
	cfg.Mailer = mailer
	if mutate != nil {
		mutate(&cfg)
	}
	a, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return a, store, mailer
}

func registerAPIUser(t *testing.T, a *Auth) PublicUser {
	t.Helper()
	user, err := a.Register(context.Background(), "ada@example.com", password, password)
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	return user
}

func TestAPITokensAreIssuedHashedAndUsable(t *testing.T) {
	a, store, _ := newAPITokenEnv(t, nil)
	user := registerAPIUser(t, a)
	ctx := context.Background()

	issued, err := a.IssueAPIToken(ctx, user.ID, "  cli  ", time.Hour)
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	if !strings.HasPrefix(issued.Raw, "iron_api_") {
		t.Fatalf("raw token has no prefix: %q", issued.Raw)
	}
	if len(issued.Raw) != len("iron_api_")+64 {
		t.Fatalf("raw token length: %d", len(issued.Raw))
	}
	if issued.Token.ID == 0 || issued.Token.UserID != user.ID {
		t.Fatalf("stored token: %+v", issued.Token)
	}
	if issued.Token.Name != "cli" {
		t.Fatalf("name must be trimmed: %q", issued.Token.Name)
	}
	if len(issued.Token.Digest) != 64 || issued.Token.Digest == issued.Raw {
		t.Fatalf("digest must be the 64-character SHA-256 hex of the raw value: %q", issued.Token.Digest)
	}
	if !issued.Token.LastUsedAt.IsZero() {
		t.Fatalf("a new token has no last-used time: %v", issued.Token.LastUsedAt)
	}

	// Only the digest is a key. The raw value is not stored.
	if _, err := store.APIToken(ctx, issued.Raw); !errors.Is(err, ErrNotFound) {
		t.Fatalf("raw value must not be found by digest lookup: %v", err)
	}
	stored, err := store.APIToken(ctx, issued.Token.Digest)
	if err != nil {
		t.Fatalf("stored token: %v", err)
	}
	if stored.Name != "cli" || stored.UserID != user.ID {
		t.Fatalf("stored token: %+v", stored)
	}

	found, err := a.AuthenticateAPIToken(ctx, issued.Raw)
	if err != nil {
		t.Fatalf("authenticate: %v", err)
	}
	if found == nil || found.Email != "ada@example.com" {
		t.Fatalf("authenticate returned %+v", found)
	}
	stored, err = store.APIToken(ctx, issued.Token.Digest)
	if err != nil {
		t.Fatalf("stored token after use: %v", err)
	}
	if stored.LastUsedAt.IsZero() {
		t.Fatal("a successful request must record the last-used time")
	}

	// An empty, unknown or revoked value authenticates no one.
	for _, raw := range []string{"", "   ", "iron_api_unknown"} {
		found, err := a.AuthenticateAPIToken(ctx, raw)
		if err != nil || found != nil {
			t.Fatalf("authenticate(%q) = %+v, %v", raw, found, err)
		}
	}
}

func TestIssueAPITokenChecksExpiryNameAndAccount(t *testing.T) {
	a, _, _ := newAPITokenEnv(t, nil)
	user := registerAPIUser(t, a)
	ctx := context.Background()

	_, err := a.IssueAPIToken(ctx, user.ID, "cli", 0)
	var authErr *Error
	if !errors.As(err, &authErr) || authErr.Status != http.StatusUnprocessableEntity {
		t.Fatalf("zero ttl must be refused: %v", err)
	}

	_, err = a.IssueAPIToken(ctx, 9999, "cli", time.Hour)
	if !errors.As(err, &authErr) || authErr.Status != http.StatusNotFound {
		t.Fatalf("unknown account must be refused: %v", err)
	}

	defaultName, err := a.IssueAPIToken(ctx, user.ID, "   ", time.Hour)
	if err != nil {
		t.Fatalf("issue with an empty name: %v", err)
	}
	if defaultName.Token.Name != "API token" {
		t.Fatalf("default name: %q", defaultName.Token.Name)
	}

	longName, err := a.IssueAPIToken(ctx, user.ID, strings.Repeat("é", 150), time.Hour)
	if err != nil {
		t.Fatalf("issue with a long name: %v", err)
	}
	if runes := []rune(longName.Token.Name); len(runes) != 100 {
		t.Fatalf("name must be cut to 100 characters, got %d", len(runes))
	}
}

func TestRevokingAnAPITokenRequiresTheOwner(t *testing.T) {
	a, store, _ := newAPITokenEnv(t, nil)
	ada := registerAPIUser(t, a)
	ctx := context.Background()
	bob, err := a.Register(ctx, "bob@example.com", password, password)
	if err != nil {
		t.Fatalf("register bob: %v", err)
	}
	issued, err := a.IssueAPIToken(ctx, ada.ID, "cli", time.Hour)
	if err != nil {
		t.Fatalf("issue: %v", err)
	}

	revoked, err := a.RevokeAPIToken(ctx, bob.ID, issued.Token.ID)
	if err != nil || revoked {
		t.Fatalf("another account must not revoke the token: %v, %v", revoked, err)
	}
	if _, err := store.APIToken(ctx, issued.Token.Digest); err != nil {
		t.Fatalf("the token was removed by the wrong owner: %v", err)
	}

	revoked, err = a.RevokeAPIToken(ctx, ada.ID, issued.Token.ID)
	if err != nil || !revoked {
		t.Fatalf("the owner must revoke the token: %v, %v", revoked, err)
	}
	found, err := a.AuthenticateAPIToken(ctx, issued.Raw)
	if err != nil || found != nil {
		t.Fatalf("a revoked token must not authenticate: %+v, %v", found, err)
	}
	revoked, err = a.RevokeAPIToken(ctx, ada.ID, issued.Token.ID)
	if err != nil || revoked {
		t.Fatalf("revoking twice must report false: %v, %v", revoked, err)
	}
}

func TestAnAPITokenDoesNotBypassLockout(t *testing.T) {
	a, store, _ := newAPITokenEnv(t, func(c *Config) { c.MaxAttempts = 1 })
	user := registerAPIUser(t, a)
	ctx := context.Background()
	issued, err := a.IssueAPIToken(ctx, user.ID, "cli", time.Hour)
	if err != nil {
		t.Fatalf("issue: %v", err)
	}

	if _, err := a.SignIn(ctx, "ada@example.com", "wrong-password", false, "", serviceSession(a)); err == nil {
		t.Fatal("the wrong password must lock the account")
	}
	found, err := a.AuthenticateAPIToken(ctx, issued.Raw)
	if err != nil || found != nil {
		t.Fatalf("a locked account must not authenticate: %+v, %v", found, err)
	}
	if _, err := store.APIToken(ctx, issued.Token.Digest); err != nil {
		t.Fatalf("lockout must not revoke the API token: %v", err)
	}
}

func TestAnExpiredAPITokenIsDeleted(t *testing.T) {
	now := time.Date(2030, time.January, 1, 12, 0, 0, 0, time.UTC)
	a, store, _ := newAPITokenEnv(t, func(c *Config) {
		c.Now = func() time.Time { return now }
	})
	user := registerAPIUser(t, a)
	ctx := context.Background()
	issued, err := a.IssueAPIToken(ctx, user.ID, "cli", time.Hour)
	if err != nil {
		t.Fatalf("issue: %v", err)
	}

	now = now.Add(2 * time.Hour)
	found, err := a.AuthenticateAPIToken(ctx, issued.Raw)
	if err != nil || found != nil {
		t.Fatalf("an expired token must not authenticate: %+v, %v", found, err)
	}
	if _, err := store.APIToken(ctx, issued.Token.Digest); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an expired token must be deleted, got %v", err)
	}
}

func TestRequestGuardReadsBearerTokens(t *testing.T) {
	a, _, _ := newAPITokenEnv(t, nil)
	user := registerAPIUser(t, a)
	ctx := context.Background()
	issued, err := a.IssueAPIToken(ctx, user.ID, "cli", time.Hour)
	if err != nil {
		t.Fatalf("issue: %v", err)
	}

	for _, header := range []string{
		"Bearer " + issued.Raw,
		"bearer " + issued.Raw,
		"Bearer   " + issued.Raw,
	} {
		request := httptest.NewRequest(http.MethodGet, "/api/notes", nil)
		request.Header.Set("Authorization", header)
		found, err := a.RequestGuard(request)
		if err != nil || found == nil || found.ID != user.ID {
			t.Fatalf("guard(%q) = %+v, %v", header, found, err)
		}
	}

	for _, header := range []string{"", "Basic " + issued.Raw, "Bearer", "Bearer    "} {
		request := httptest.NewRequest(http.MethodGet, "/api/notes", nil)
		if header != "" {
			request.Header.Set("Authorization", header)
		}
		found, err := a.RequestGuard(request)
		if err != nil || found != nil {
			t.Fatalf("guard(%q) = %+v, %v", header, found, err)
		}
	}
	if found, err := a.RequestGuard(nil); err != nil || found != nil {
		t.Fatalf("guard(nil) = %+v, %v", found, err)
	}
}

func TestPasswordChangesRevokeAPITokens(t *testing.T) {
	a, _, mailer := newAPITokenEnv(t, nil)
	user := registerAPIUser(t, a)
	ctx := context.Background()

	issued, err := a.IssueAPIToken(ctx, user.ID, "cli", time.Hour)
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	if err := a.ChangePassword(ctx, user.ID, password, "new-password-123", "new-password-123"); err != nil {
		t.Fatalf("change password: %v", err)
	}
	if found, err := a.AuthenticateAPIToken(ctx, issued.Raw); err != nil || found != nil {
		t.Fatalf("a password change must revoke API tokens: %+v, %v", found, err)
	}

	issued, err = a.IssueAPIToken(ctx, user.ID, "cli", time.Hour)
	if err != nil {
		t.Fatalf("issue after the password change: %v", err)
	}
	if err := a.RequestPasswordReset(ctx, "ada@example.com"); err != nil {
		t.Fatalf("request reset: %v", err)
	}
	reset := lastToken(t, mailer, PurposeReset)
	if _, err := a.ResetPassword(ctx, reset, "another-password-123", "another-password-123", serviceSession(a)); err != nil {
		t.Fatalf("reset password: %v", err)
	}
	if found, err := a.AuthenticateAPIToken(ctx, issued.Raw); err != nil || found != nil {
		t.Fatalf("a password reset must revoke API tokens: %+v, %v", found, err)
	}
}

func TestMemoryStoreAPITokenRules(t *testing.T) {
	store := NewMemoryStore()
	ctx := context.Background()
	now := time.Now().UTC()
	first := &APIToken{UserID: 1, Name: "one", Digest: "digest-one", ExpiresAt: now.Add(time.Hour)}
	if err := store.CreateAPIToken(ctx, first); err != nil {
		t.Fatalf("create: %v", err)
	}
	if first.ID == 0 || first.CreatedAt.IsZero() || first.UpdatedAt.IsZero() {
		t.Fatalf("create must assign an id and timestamps: %+v", first)
	}

	duplicate := &APIToken{UserID: 2, Name: "two", Digest: "digest-one", ExpiresAt: now.Add(time.Hour)}
	if err := store.CreateAPIToken(ctx, duplicate); !errors.Is(err, ErrConflict) {
		t.Fatalf("a duplicate digest must conflict: %v", err)
	}
	empty := &APIToken{UserID: 1, Name: "empty", ExpiresAt: now.Add(time.Hour)}
	if err := store.CreateAPIToken(ctx, empty); !errors.Is(err, ErrConflict) {
		t.Fatalf("an empty digest must conflict: %v", err)
	}

	found, err := store.APIToken(ctx, "digest-one")
	if err != nil {
		t.Fatalf("find: %v", err)
	}
	found.Name = "mutated"
	again, err := store.APIToken(ctx, "digest-one")
	if err != nil || again.Name != "one" {
		t.Fatalf("a stored token must be a copy: %+v, %v", again, err)
	}
	if _, err := store.APIToken(ctx, "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a missing digest must be ErrNotFound: %v", err)
	}

	if err := store.TouchAPIToken(ctx, 9999, now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("touching a missing id must be ErrNotFound: %v", err)
	}
	usedAt := now.Add(time.Minute)
	if err := store.TouchAPIToken(ctx, first.ID, usedAt); err != nil {
		t.Fatalf("touch: %v", err)
	}
	again, err = store.APIToken(ctx, "digest-one")
	if err != nil || !again.LastUsedAt.Equal(usedAt) {
		t.Fatalf("last-used time: %+v, %v", again, err)
	}

	deleted, err := store.DeleteAPIToken(ctx, 2, first.ID)
	if err != nil || deleted {
		t.Fatalf("another account must not delete the token: %v, %v", deleted, err)
	}
	if _, err := store.APIToken(ctx, "digest-one"); err != nil {
		t.Fatalf("the token must still exist: %v", err)
	}
	deleted, err = store.DeleteAPIToken(ctx, 1, first.ID)
	if err != nil || !deleted {
		t.Fatalf("the owner must delete the token: %v, %v", deleted, err)
	}
	if _, err := store.APIToken(ctx, "digest-one"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("the token must be gone: %v", err)
	}

	// SetPassword updates the password and revokes remember and API tokens
	// for that account only.
	passwordUser := &User{Email: "password@example.com"}
	if err := store.CreateUser(ctx, passwordUser); err != nil {
		t.Fatalf("create password user: %v", err)
	}
	otherUser := &User{Email: "other@example.com"}
	if err := store.CreateUser(ctx, otherUser); err != nil {
		t.Fatalf("create other user: %v", err)
	}
	for _, token := range []*APIToken{
		{UserID: passwordUser.ID, Name: "one", Digest: "password-one", ExpiresAt: now.Add(time.Hour)},
		{UserID: passwordUser.ID, Name: "two", Digest: "password-two", ExpiresAt: now.Add(time.Hour)},
		{UserID: otherUser.ID, Name: "other", Digest: "other-one", ExpiresAt: now.Add(time.Hour)},
	} {
		if err := store.CreateAPIToken(ctx, token); err != nil {
			t.Fatalf("create %s: %v", token.Digest, err)
		}
	}
	remember := &Token{UserID: passwordUser.ID, Purpose: PurposeRemember, Digest: "remember-digest", ExpiresAt: now.Add(time.Hour)}
	if err := store.CreateToken(ctx, remember); err != nil {
		t.Fatalf("create remember token: %v", err)
	}
	if err := store.SetPassword(ctx, passwordUser.ID, map[string]any{
		"password_hash":   "new-hash",
		"session_version": 2,
	}); err != nil {
		t.Fatalf("set password: %v", err)
	}
	updated, err := store.UserByID(ctx, passwordUser.ID)
	if err != nil || updated.PasswordHash != "new-hash" || updated.SessionVersion != 2 {
		t.Fatalf("password fields: %+v, %v", updated, err)
	}
	for _, digest := range []string{"password-one", "password-two"} {
		if _, err := store.APIToken(ctx, digest); !errors.Is(err, ErrNotFound) {
			t.Fatalf("%s must be gone: %v", digest, err)
		}
	}
	if _, err := store.APIToken(ctx, "other-one"); err != nil {
		t.Fatalf("another account's token must stay: %v", err)
	}
	if _, err := store.Token(ctx, "remember-digest", PurposeRemember); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a remember token must be gone: %v", err)
	}
}

func TestAnUnconfirmedAccountCannotUseAnAPIToken(t *testing.T) {
	a, _, mailer := newAPITokenEnv(t, func(c *Config) { c.Confirmable = true })
	ctx := context.Background()
	user, err := a.Register(ctx, "ada@example.com", password, password)
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	if user.Confirmed {
		t.Fatal("Confirmable must leave the account unconfirmed")
	}
	issued, err := a.IssueAPIToken(ctx, user.ID, "cli", time.Hour)
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	if found, err := a.AuthenticateAPIToken(ctx, issued.Raw); err != nil || found != nil {
		t.Fatalf("an unconfirmed account must not authenticate: %+v, %v", found, err)
	}
	confirmation := lastToken(t, mailer, PurposeConfirmation)
	if _, err := a.Confirm(ctx, confirmation); err != nil {
		t.Fatalf("confirm: %v", err)
	}
	found, err := a.AuthenticateAPIToken(ctx, issued.Raw)
	if err != nil || found == nil || found.ID != user.ID {
		t.Fatalf("a confirmed account must authenticate: %+v, %v", found, err)
	}
}

type failingPasswordStore struct{ Store }

func (failingPasswordStore) SetPassword(context.Context, int64, map[string]any) error {
	return errors.New("password store is unavailable")
}

func TestAFailedPasswordRevokeIsNotHidden(t *testing.T) {
	base := NewMemoryStore()
	cfg := DefaultConfig()
	cfg.Store = failingPasswordStore{Store: base}
	cfg.Mailer = NewMemoryMailer()
	a, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	user := registerAPIUser(t, a)
	ctx := context.Background()
	issued, err := a.IssueAPIToken(ctx, user.ID, "cli", time.Hour)
	if err != nil {
		t.Fatalf("issue: %v", err)
	}

	err = a.ChangePassword(ctx, user.ID, password, "new-password-123", "new-password-123")
	var authErr *Error
	if !errors.As(err, &authErr) || authErr.Status != http.StatusInternalServerError {
		t.Fatalf("a failed password write must be reported: %v", err)
	}
	// The store rejected the whole change, so neither the password nor the
	// token moved.
	if found, err := a.AuthenticateAPIToken(ctx, issued.Raw); err != nil || found == nil {
		t.Fatalf("the token must stay valid when the store rejects the change: %+v, %v", found, err)
	}
	if _, err := a.SignIn(ctx, "ada@example.com", password, false, "", serviceSession(a)); err != nil {
		t.Fatalf("the old password must still work after a rejected change: %v", err)
	}
}
