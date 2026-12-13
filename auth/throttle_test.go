package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func newThrottleAuth(t *testing.T, attempts int) *Auth {
	t.Helper()
	cfg := DefaultConfig()
	cfg.ThrottleAttempts = attempts
	cfg.ThrottleWindow = time.Minute
	a, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func requireAuthStatus(t *testing.T, err error, status int) {
	t.Helper()
	var authErr *Error
	if !errors.As(err, &authErr) || authErr.Status != status {
		t.Fatalf("got %v, want status %d", err, status)
	}
}

func TestForwardedHeadersAreIgnoredUnlessTrusted(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "192.0.2.10:4321"
	req.Header.Set("X-Forwarded-For", "198.51.100.7")
	req.Header.Set("X-Real-IP", "198.51.100.8")

	if got := clientIP(req, false); got != "192.0.2.10" {
		t.Fatalf("untrusted forwarded header won: %q", got)
	}
	if got := clientIP(req, true); got != "198.51.100.7" {
		t.Fatalf("trusted forwarded header lost: %q", got)
	}
}

func TestLoginIPThrottleStopsASpray(t *testing.T) {
	a := newThrottleAuth(t, 2)
	ctx := context.Background()
	ip := "198.51.100.7"

	// Each address gets its own account budget, so only the 4x IP budget can
	// stop this spray. Eight attempts are allowed; the ninth is refused.
	for i := 0; i < 8; i++ {
		_, err := a.SignIn(ctx, fmt.Sprintf("spray-%d@example.com", i), "wrong-password", false, ip, serviceSession(a))
		requireAuthStatus(t, err, http.StatusUnauthorized)
	}
	_, err := a.SignIn(ctx, "spray-8@example.com", "wrong-password", false, ip, serviceSession(a))
	requireAuthStatus(t, err, http.StatusTooManyRequests)
}

func TestSharedOfficeIPKeepsTheAccountBudget(t *testing.T) {
	a := newThrottleAuth(t, 2)
	ctx := context.Background()
	ip := "203.0.113.9"
	target, err := a.Register(ctx, "target@example.com", password, password)
	if err != nil {
		t.Fatal(err)
	}

	// Other accounts use half of the IP budget. The target still gets its own
	// two attempts, and the second one succeeds.
	for i := 0; i < 4; i++ {
		_, err := a.SignIn(ctx, fmt.Sprintf("other-%d@example.com", i), "wrong-password", false, ip, serviceSession(a))
		requireAuthStatus(t, err, http.StatusUnauthorized)
	}
	_, err = a.SignIn(ctx, target.Email, "wrong-password", false, ip, serviceSession(a))
	requireAuthStatus(t, err, http.StatusUnauthorized)
	if _, err := a.SignIn(ctx, target.Email, password, false, ip, serviceSession(a)); err != nil {
		t.Fatalf("the shared IP used up the account budget: %v", err)
	}
}

func TestSuccessfulLoginClearsTheAccountKey(t *testing.T) {
	a := newThrottleAuth(t, 2)
	ctx := context.Background()
	ip := "192.0.2.11"
	target, err := a.Register(ctx, "target@example.com", password, password)
	if err != nil {
		t.Fatal(err)
	}

	_, err = a.SignIn(ctx, target.Email, "wrong-password", false, ip, serviceSession(a))
	requireAuthStatus(t, err, http.StatusUnauthorized)
	if _, err := a.SignIn(ctx, target.Email, password, false, ip, serviceSession(a)); err != nil {
		t.Fatalf("successful sign-in: %v", err)
	}

	// The account key was cleared: two fresh failures are allowed, then the
	// rebuilt account budget is exhausted.
	for i := 0; i < 2; i++ {
		_, err := a.SignIn(ctx, target.Email, "wrong-password", false, ip, serviceSession(a))
		requireAuthStatus(t, err, http.StatusUnauthorized)
	}
	_, err = a.SignIn(ctx, target.Email, "wrong-password", false, ip, serviceSession(a))
	requireAuthStatus(t, err, http.StatusTooManyRequests)
}

func TestSuccessfulLoginDoesNotClearTheIPKey(t *testing.T) {
	a := newThrottleAuth(t, 2)
	ctx := context.Background()
	ip := "192.0.2.12"
	target, err := a.Register(ctx, "target@example.com", password, password)
	if err != nil {
		t.Fatal(err)
	}

	// Six other accounts plus one target failure fill seven of the eight IP
	// slots. The success uses the last slot. A later attempt from the same
	// address must still be refused, because the IP key was not cleared.
	for i := 0; i < 6; i++ {
		_, err := a.SignIn(ctx, fmt.Sprintf("other-%d@example.com", i), "wrong-password", false, ip, serviceSession(a))
		requireAuthStatus(t, err, http.StatusUnauthorized)
	}
	_, err = a.SignIn(ctx, target.Email, "wrong-password", false, ip, serviceSession(a))
	requireAuthStatus(t, err, http.StatusUnauthorized)
	if _, err := a.SignIn(ctx, target.Email, password, false, ip, serviceSession(a)); err != nil {
		t.Fatalf("successful sign-in: %v", err)
	}
	_, err = a.SignIn(ctx, target.Email, "wrong-password", false, ip, serviceSession(a))
	requireAuthStatus(t, err, http.StatusTooManyRequests)
}
