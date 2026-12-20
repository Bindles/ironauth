package auth

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"testing"
	"time"
)

func newTOTPReplayAuth(t *testing.T, now *time.Time) (*Auth, *MemoryStore, PublicUser, string, []string) {
	t.Helper()
	store := NewMemoryStore()
	cfg := DefaultConfig()
	cfg.Store = store
	cfg.Now = func() time.Time { return *now }
	a, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	user, err := a.Register(ctx, "ada@example.com", password, password)
	if err != nil {
		t.Fatal(err)
	}
	secret, _, err := a.BeginTOTP(ctx, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	code, err := GenerateTOTP(secret, *now)
	if err != nil {
		t.Fatal(err)
	}
	codes, err := a.ConfirmTOTP(ctx, user.ID, code)
	if err != nil {
		t.Fatal(err)
	}
	return a, store, user, secret, codes
}

func beginTOTPReplayChallenge(t *testing.T, a *Auth) *Session {
	t.Helper()
	sess := serviceSession(a)
	signIn, err := a.SignIn(context.Background(), "ada@example.com", password, false, "", sess)
	if err != nil || !signIn.TOTPRequired {
		t.Fatalf("sign-in challenge = %+v, %v; want TOTP required", signIn, err)
	}
	return sess
}

func TestTOTPSignInCodeIsOneUse(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	a, _, _, secret, _ := newTOTPReplayAuth(t, &now)
	ctx := context.Background()
	code, err := GenerateTOTP(secret, now)
	if err != nil {
		t.Fatal(err)
	}
	first := beginTOTPReplayChallenge(t, a)
	if _, err := a.SignInTOTP(ctx, code, "", first); err != nil {
		t.Fatalf("first TOTP sign-in: %v", err)
	}
	if got, err := a.CurrentUser(ctx, first); err != nil || got == nil {
		t.Fatalf("first TOTP sign-in did not authenticate: %+v, %v", got, err)
	}

	second := beginTOTPReplayChallenge(t, a)
	_, err = a.SignInTOTP(ctx, code, "", second)
	var authErr *Error
	if !errors.As(err, &authErr) || authErr.Status != http.StatusUnprocessableEntity {
		t.Fatalf("replayed TOTP code error = %v, want 422", err)
	}
	if got, err := a.CurrentUser(ctx, second); err != nil || got != nil {
		t.Fatalf("replayed TOTP code started a session: %+v, %v", got, err)
	}
}

func TestReplayedTOTPCostsAnAttempt(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	a, _, _, secret, _ := newTOTPReplayAuth(t, &now)
	ctx := context.Background()
	code, err := GenerateTOTP(secret, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.SignInTOTP(ctx, code, "", beginTOTPReplayChallenge(t, a)); err != nil {
		t.Fatalf("first TOTP sign-in: %v", err)
	}
	sess := beginTOTPReplayChallenge(t, a)
	for attempt := 1; attempt <= maxTOTPAttempts; attempt++ {
		_, err := a.SignInTOTP(ctx, code, "", sess)
		var authErr *Error
		if !errors.As(err, &authErr) {
			t.Fatalf("replay %d error = %v, want an auth error", attempt, err)
		}
		want := http.StatusUnprocessableEntity
		if attempt == maxTOTPAttempts {
			want = http.StatusTooManyRequests
		}
		if authErr.Status != want {
			t.Fatalf("replay %d status = %d, want %d", attempt, authErr.Status, want)
		}
	}
}

func TestUsedTOTPCodeCannotDisableOrRegenerate(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	a, store, user, secret, _ := newTOTPReplayAuth(t, &now)
	ctx := context.Background()
	code, err := GenerateTOTP(secret, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.SignInTOTP(ctx, code, "", beginTOTPReplayChallenge(t, a)); err != nil {
		t.Fatalf("first TOTP sign-in: %v", err)
	}

	for name, call := range map[string]func() error{
		"disable": func() error { return a.DisableTOTP(ctx, user.ID, code) },
		"regenerate": func() error {
			_, err := a.RegenerateTOTPRecoveryCodes(ctx, user.ID, code)
			return err
		},
	} {
		err := call()
		var authErr *Error
		if !errors.As(err, &authErr) || authErr.Status != http.StatusUnprocessableEntity {
			t.Fatalf("%s with a used code error = %v, want 422", name, err)
		}
	}
	stored, err := store.UserByID(ctx, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.TOTPEnabledAt.IsZero() || stored.TOTPSecret != secret {
		t.Fatalf("used code changed the TOTP factor: %+v", stored)
	}
	if stored.TOTPLastUsedStep == 0 {
		t.Fatal("used sign-in code did not advance totp_last_used_step")
	}
}

func TestTOTPRecoveryCodeWorksAfterAReplay(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	a, _, _, secret, recoveryCodes := newTOTPReplayAuth(t, &now)
	ctx := context.Background()
	code, err := GenerateTOTP(secret, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.SignInTOTP(ctx, code, "", beginTOTPReplayChallenge(t, a)); err != nil {
		t.Fatalf("first TOTP sign-in: %v", err)
	}
	sess := beginTOTPReplayChallenge(t, a)
	if _, err := a.SignInTOTP(ctx, code, "", sess); err == nil {
		t.Fatal("replayed code succeeded")
	}
	if _, err := a.SignInTOTP(ctx, recoveryCodes[0], "", sess); err != nil {
		t.Fatalf("recovery code after a replay: %v", err)
	}
	if got, err := a.CurrentUser(ctx, sess); err != nil || got == nil {
		t.Fatalf("recovery code after a replay did not authenticate: %+v, %v", got, err)
	}
}

func TestTOTPStepResetsOnReenroll(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	a, store, user, secret, recoveryCodes := newTOTPReplayAuth(t, &now)
	ctx := context.Background()
	code, err := GenerateTOTP(secret, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.SignInTOTP(ctx, code, "", beginTOTPReplayChallenge(t, a)); err != nil {
		t.Fatalf("first TOTP sign-in: %v", err)
	}
	if err := a.DisableTOTP(ctx, user.ID, recoveryCodes[0]); err != nil {
		t.Fatalf("disable with recovery code: %v", err)
	}
	stored, err := store.UserByID(ctx, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.TOTPLastUsedStep != 0 {
		t.Fatalf("disable left totp_last_used_step = %d, want 0", stored.TOTPLastUsedStep)
	}
	newSecret, _, err := a.BeginTOTP(ctx, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	newCode, err := GenerateTOTP(newSecret, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.ConfirmTOTP(ctx, user.ID, newCode); err != nil {
		t.Fatalf("confirm new TOTP secret: %v", err)
	}
	sess := beginTOTPReplayChallenge(t, a)
	if _, err := a.SignInTOTP(ctx, newCode, "", sess); err != nil {
		t.Fatalf("sign-in with re-enrolled code at the same step: %v", err)
	}
}

func TestConcurrentTOTPReplaysHaveOneWinner(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	a, _, _, secret, _ := newTOTPReplayAuth(t, &now)
	ctx := context.Background()
	code, err := GenerateTOTP(secret, now)
	if err != nil {
		t.Fatal(err)
	}
	sessA := beginTOTPReplayChallenge(t, a)
	sessB := beginTOTPReplayChallenge(t, a)

	start := make(chan struct{})
	errs := make(chan error, 2)
	var wg sync.WaitGroup
	for _, sess := range []*Session{sessA, sessB} {
		wg.Add(1)
		go func(sess *Session) {
			defer wg.Done()
			<-start
			_, err := a.SignInTOTP(ctx, code, "", sess)
			errs <- err
		}(sess)
	}
	close(start)
	wg.Wait()
	close(errs)
	winners := 0
	for err := range errs {
		if err == nil {
			winners++
			continue
		}
		var authErr *Error
		if !errors.As(err, &authErr) || authErr.Status != http.StatusUnprocessableEntity {
			t.Fatalf("concurrent replay error = %v, want 422", err)
		}
	}
	if winners != 1 {
		t.Fatalf("%d concurrent TOTP replays started a session, want 1", winners)
	}
}

func TestMemoryStoreConsumeTOTPStepRules(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryStore()
	u := &User{Email: "ada@example.com"}
	if err := store.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	if used, err := store.ConsumeTOTPStep(ctx, u.ID, 100); err != nil || !used {
		t.Fatalf("first step = %v, %v; want true", used, err)
	}
	if used, err := store.ConsumeTOTPStep(ctx, u.ID, 100); err != nil || used {
		t.Fatalf("equal step = %v, %v; want false", used, err)
	}
	if used, err := store.ConsumeTOTPStep(ctx, u.ID, 99); err != nil || used {
		t.Fatalf("older step = %v, %v; want false", used, err)
	}
	if used, err := store.ConsumeTOTPStep(ctx, u.ID, 101); err != nil || !used {
		t.Fatalf("newer step = %v, %v; want true", used, err)
	}
	if used, err := store.ConsumeTOTPStep(ctx, 999, 200); err != nil || used {
		t.Fatalf("missing user = %v, %v; want false", used, err)
	}
	stored, err := store.UserByID(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.TOTPLastUsedStep != 101 {
		t.Fatalf("stored step = %d, want 101", stored.TOTPLastUsedStep)
	}

	// A stale whole-row save must not lower the guard. The named field update
	// is the only path that may reset it.
	stored.TOTPLastUsedStep = 0
	if err := store.UpdateUser(ctx, stored); err != nil {
		t.Fatal(err)
	}
	stored, err = store.UserByID(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.TOTPLastUsedStep != 101 {
		t.Fatalf("whole-row update lowered totp_last_used_step to %d", stored.TOTPLastUsedStep)
	}
	if err := store.UpdateUserFields(ctx, u.ID, map[string]any{"totp_last_used_step": int64(0)}); err != nil {
		t.Fatal(err)
	}
	if used, err := store.ConsumeTOTPStep(ctx, u.ID, 101); err != nil || !used {
		t.Fatalf("step after reset = %v, %v; want true", used, err)
	}
}
