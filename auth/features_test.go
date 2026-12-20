package auth

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
)

var (
	totpSecretRE = regexp.MustCompile(`<p class=secret><code>([A-Z2-7]+)</code></p>`)
	recoveryRE   = regexp.MustCompile(`[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4}`)
)

func enableTOTP(t *testing.T, e *testEnv) (string, []string) {
	t.Helper()
	account := body(t, e.get(t, "/auth/account"))
	resp := e.post(t, "/auth/account/totp/start", url.Values{"authenticity_token": {csrfFrom(t, account)}}, "")
	setup := body(t, resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("start TOTP: %s: %s", resp.Status, setup)
	}
	match := totpSecretRE.FindStringSubmatch(setup)
	if len(match) != 2 {
		t.Fatalf("no TOTP secret in %q", setup)
	}
	secret := match[1]
	code, err := GenerateTOTP(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	resp = e.post(t, "/auth/account/totp/confirm", url.Values{
		"authenticity_token": {csrfFrom(t, setup)}, "code": {code},
	}, "")
	page := body(t, resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("confirm TOTP: %s: %s", resp.Status, page)
	}
	codes := recoveryRE.FindAllString(page, -1)
	if len(codes) != 10 {
		t.Fatalf("got %d recovery codes: %q", len(codes), page)
	}
	return secret, codes
}

func passTOTP(t *testing.T, e *testEnv, code string) *http.Response {
	t.Helper()
	page := body(t, e.get(t, "/auth/totp"))
	if !strings.Contains(page, "Two-factor authentication") {
		t.Fatalf("no TOTP page: %q", page)
	}
	return e.post(t, "/auth/totp", url.Values{
		"authenticity_token": {csrfFrom(t, page)}, "code": {code},
	}, "")
}

func TestTOTPChallengeCoversPasswordMagicAndGoogle(t *testing.T) {
	now := time.Now()
	e := newEnv(t, func(c *Config) {
		c.Google = &GoogleConfig{ClientID: "id", ClientSecret: "secret"}
		c.Now = func() time.Time { return now }
	})
	defer e.close()
	e.register(t, "ada@example.com")

	// Link Google before TOTP is on, so the linked account can later test the
	// Google sign-in path.
	e.auth.google = fakeGoogle{profile: GoogleProfile{Subject: "google-ada", Email: "ada@example.com", EmailVerified: true}}
	resp := e.get(t, "/auth/oauth/google/start")
	loc, _ := url.Parse(resp.Header.Get("Location"))
	resp.Body.Close()
	resp = e.get(t, "/auth/oauth/google/callback?code=abc&state="+url.QueryEscape(loc.Query().Get("state")))
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("link Google: %s", resp.Status)
	}

	secret, recoveryCodes := enableTOTP(t, e)
	if len(secret) < 16 {
		t.Fatalf("short secret %q", secret)
	}
	e.logout(t)
	// Each authenticator sign-in must use a fresh time step because a TOTP
	// code is one-use.
	now = time.Now()

	code, err := GenerateTOTP(secret, now)
	if err != nil {
		t.Fatal(err)
	}
	resp = e.login(t, "ada@example.com", password, false)
	if resp.StatusCode != http.StatusSeeOther || !strings.HasSuffix(resp.Header.Get("Location"), "/auth/totp") {
		t.Fatalf("password login did not ask for TOTP: %s %s", resp.Status, resp.Header.Get("Location"))
	}
	resp.Body.Close()
	resp = passTOTP(t, e, code)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("password TOTP: %s %s", resp.Status, body(t, resp))
	}
	resp.Body.Close()
	if !strings.Contains(body(t, e.get(t, "/auth/session")), "ada@example.com") {
		t.Fatal("password TOTP did not start a session")
	}
	e.logout(t)

	// A magic link must not bypass TOTP.
	csrf := e.csrf(t)
	resp = e.post(t, "/auth/magic", url.Values{"authenticity_token": {csrf}, "email": {"ada@example.com"}}, "")
	resp.Body.Close()
	magicToken := lastToken(t, e.mailer, PurposeMagic)
	resp = e.get(t, "/auth/magic?token="+magicToken)
	if resp.StatusCode != http.StatusSeeOther || !strings.HasSuffix(resp.Header.Get("Location"), "/auth/totp") {
		t.Fatalf("magic link did not ask for TOTP: %s %s", resp.Status, resp.Header.Get("Location"))
	}
	resp.Body.Close()
	now = now.Add(35 * time.Second)
	code, _ = GenerateTOTP(secret, now)
	resp = passTOTP(t, e, code)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("magic TOTP: %s %s", resp.Status, body(t, resp))
	}
	resp.Body.Close()
	e.logout(t)

	// Google sign-in must not bypass TOTP either.
	e.auth.google = fakeGoogle{profile: GoogleProfile{Subject: "google-ada", Email: "ada@example.com", EmailVerified: true}}
	resp = e.get(t, "/auth/oauth/google/start")
	loc, _ = url.Parse(resp.Header.Get("Location"))
	resp.Body.Close()
	resp = e.get(t, "/auth/oauth/google/callback?code=abc&state="+url.QueryEscape(loc.Query().Get("state")))
	if resp.StatusCode != http.StatusSeeOther || !strings.HasSuffix(resp.Header.Get("Location"), "/auth/totp") {
		t.Fatalf("Google did not ask for TOTP: %s %s", resp.Status, resp.Header.Get("Location"))
	}
	resp.Body.Close()
	now = now.Add(35 * time.Second)
	code, _ = GenerateTOTP(secret, now)
	resp = passTOTP(t, e, code)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("Google TOTP: %s %s", resp.Status, body(t, resp))
	}
	resp.Body.Close()
	e.logout(t)

	// A recovery code works once.
	resp = e.login(t, "ada@example.com", password, false)
	resp.Body.Close()
	resp = passTOTP(t, e, recoveryCodes[0])
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("recovery code: %s %s", resp.Status, body(t, resp))
	}
	resp.Body.Close()
	e.logout(t)
	resp = e.login(t, "ada@example.com", password, false)
	resp.Body.Close()
	resp = passTOTP(t, e, recoveryCodes[0])
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("used recovery code: %s %s", resp.Status, body(t, resp))
	}
	resp.Body.Close()

	// Two concurrent consumers must not both spend the same recovery code.
	consumer, ok := e.auth.store.(TOTPRecoveryConsumer)
	if !ok {
		t.Fatal("the memory store does not consume recovery codes atomically")
	}
	u, err := e.auth.store.UserByEmail(context.Background(), "ada@example.com")
	if err != nil {
		t.Fatal(err)
	}
	digest := hashRecoveryCode(recoveryCodes[1])
	start := make(chan struct{})
	results := make(chan bool, 2)
	errs := make(chan error, 2)
	for i := 0; i < 2; i++ {
		go func() {
			<-start
			used, err := consumer.ConsumeTOTPRecoveryCode(context.Background(), u.ID, digest)
			results <- used
			errs <- err
		}()
	}
	close(start)
	used := 0
	for i := 0; i < 2; i++ {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
		if <-results {
			used++
		}
	}
	if used != 1 {
		t.Fatalf("%d concurrent consumers spent one recovery code, want 1", used)
	}
}

func TestPasswordResetStillRequiresTOTP(t *testing.T) {
	e := newEnv(t, func(c *Config) {
		c.SignInAfterReset = true
	})
	defer e.close()
	e.register(t, "ada@example.com")
	secret, _ := enableTOTP(t, e)
	e.logout(t)

	resp := e.post(t, "/auth/password/forgot", url.Values{
		"authenticity_token": {e.csrf(t)}, "email": {"ada@example.com"},
	}, "")
	resp.Body.Close()
	resetToken := lastToken(t, e.mailer, PurposeReset)
	resetPage := body(t, e.get(t, "/auth/password/reset?token="+resetToken))
	const newPassword = "another correct horse battery"
	resp = e.post(t, "/auth/password/reset", url.Values{
		"authenticity_token": {csrfFrom(t, resetPage)}, "token": {resetToken},
		"password": {newPassword}, "password_confirmation": {newPassword},
	}, "")
	if resp.StatusCode != http.StatusSeeOther || !strings.HasSuffix(resp.Header.Get("Location"), "/auth/totp") {
		t.Fatalf("reset did not ask for TOTP: %s %s", resp.Status, resp.Header.Get("Location"))
	}
	resp.Body.Close()
	code, _ := GenerateTOTP(secret, time.Now())
	resp = passTOTP(t, e, code)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("reset TOTP: %s %s", resp.Status, body(t, resp))
	}
	resp.Body.Close()
	if !strings.Contains(body(t, e.get(t, "/auth/session")), "ada@example.com") {
		t.Fatal("reset TOTP did not start a session")
	}
}

func TestAccountEmailPasswordAndGoogleDisconnect(t *testing.T) {
	e := newEnv(t, func(c *Config) {
		c.Google = &GoogleConfig{ClientID: "id", ClientSecret: "secret"}
	})
	defer e.close()
	e.register(t, "ada@example.com")
	e.auth.google = fakeGoogle{profile: GoogleProfile{Subject: "google-ada", Email: "ada@example.com", EmailVerified: true}}
	resp := e.get(t, "/auth/oauth/google/start")
	loc, _ := url.Parse(resp.Header.Get("Location"))
	resp.Body.Close()
	resp = e.get(t, "/auth/oauth/google/callback?code=abc&state="+url.QueryEscape(loc.Query().Get("state")))
	resp.Body.Close()

	account := body(t, e.get(t, "/auth/account"))
	csrf := csrfFrom(t, account)
	resp = e.post(t, "/auth/account/email", url.Values{
		"authenticity_token": {csrf}, "email": {"grace@example.com"}, "current_password": {"wrong password"},
	}, "")
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("wrong password changed email: %s %s", resp.Status, body(t, resp))
	}
	resp.Body.Close()
	resp = e.post(t, "/auth/account/email", url.Values{
		"authenticity_token": {csrf}, "email": {"grace@example.com"}, "current_password": {password},
	}, "")
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("change email: %s %s", resp.Status, body(t, resp))
	}
	resp.Body.Close()
	u, err := e.auth.store.UserByEmail(context.Background(), "grace@example.com")
	if err != nil || u.Email != "grace@example.com" {
		t.Fatalf("new email not stored: %#v %v", u, err)
	}

	account = body(t, e.get(t, "/auth/account"))
	resp = e.post(t, "/auth/account/google/disconnect", url.Values{"authenticity_token": {csrfFrom(t, account)}}, "")
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("disconnect Google: %s %s", resp.Status, body(t, resp))
	}
	resp.Body.Close()
	u, _ = e.auth.store.UserByEmail(context.Background(), "grace@example.com")
	if u.OAuthSubject != "" || u.OAuthProvider != "" {
		t.Fatal("Google was not disconnected")
	}

	const newPassword = "a different long password"
	account = body(t, e.get(t, "/auth/account"))
	resp = e.post(t, "/auth/account/password", url.Values{
		"authenticity_token": {csrfFrom(t, account)}, "current_password": {password},
		"password": {newPassword}, "password_confirmation": {newPassword},
	}, "")
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("change password: %s %s", resp.Status, body(t, resp))
	}
	resp.Body.Close()
	resp = e.login(t, "grace@example.com", password, false)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("old password still works: %s", resp.Status)
	}
	resp.Body.Close()
	resp = e.login(t, "grace@example.com", newPassword, false)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("new password does not work: %s %s", resp.Status, body(t, resp))
	}
	resp.Body.Close()
}

func TestGoogleOnlyAccountCanSetAPassword(t *testing.T) {
	e := newEnv(t, func(c *Config) {
		c.Google = &GoogleConfig{ClientID: "id", ClientSecret: "secret"}
	})
	defer e.close()
	e.auth.google = fakeGoogle{profile: GoogleProfile{Subject: "google-grace", Email: "grace@example.com", EmailVerified: true}}
	resp := e.get(t, "/auth/oauth/google/start")
	loc, _ := url.Parse(resp.Header.Get("Location"))
	resp.Body.Close()
	resp = e.get(t, "/auth/oauth/google/callback?code=abc&state="+url.QueryEscape(loc.Query().Get("state")))
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("Google sign-up: %s", resp.Status)
	}
	account := body(t, e.get(t, "/auth/account"))
	if !strings.Contains(account, "This account has no password yet") {
		t.Fatal("account page does not say a password is missing")
	}
	const newPassword = "google account password"
	resp = e.post(t, "/auth/account/password", url.Values{
		"authenticity_token": {csrfFrom(t, account)},
		"password":           {newPassword}, "password_confirmation": {newPassword},
	}, "")
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("set password: %s %s", resp.Status, body(t, resp))
	}
	resp.Body.Close()
	resp = e.login(t, "grace@example.com", newPassword, false)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("password sign-in after Google: %s %s", resp.Status, body(t, resp))
	}
	resp.Body.Close()
}

func TestRememberCookieCannotSkipTOTP(t *testing.T) {
	e := newEnv(t, nil)
	defer e.close()
	e.register(t, "ada@example.com")
	resp := e.login(t, "ada@example.com", password, true)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("remember login: %s %s", resp.Status, body(t, resp))
	}
	resp.Body.Close()
	base, _ := url.Parse(e.server.URL)
	var remember string
	for _, cookie := range e.jar.Cookies(base) {
		if strings.HasSuffix(cookie.Name, "_remember") {
			remember = cookie.Value
		}
	}
	if remember == "" {
		t.Fatal("remember cookie missing")
	}

	enableTOTP(t, e)
	assertRememberRejected(t, e, base, remember)

	// Even a token issued after enrollment must not resume straight in: the
	// browser has to pass the second factor.
	u, err := e.auth.store.UserByEmail(context.Background(), "ada@example.com")
	if err != nil {
		t.Fatal(err)
	}
	fresh, err := e.auth.issueToken(context.Background(), u.ID, PurposeRemember, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	assertRememberRejected(t, e, base, fresh)
}

func assertRememberRejected(t *testing.T, e *testEnv, base *url.URL, remember string) {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	jar.SetCookies(base, []*http.Cookie{{Name: e.auth.rememberCookieName(), Value: remember, Path: "/"}})
	req, _ := http.NewRequest(http.MethodGet, e.server.URL+"/auth/session", nil)
	req.Header.Set("Accept", "application/json")
	resp, err := (&http.Client{Jar: jar}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	page := body(t, resp)
	if resp.StatusCode != http.StatusOK || strings.Contains(page, "ada@example.com") || !strings.Contains(page, "\"user\":null") {
		t.Fatalf("remember cookie skipped TOTP: %s %s", resp.Status, page)
	}
}

func TestTOTPAlgorithmVectorAndURL(t *testing.T) {
	secret := "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	code, err := GenerateTOTP(secret, time.Unix(59, 0))
	if err != nil {
		t.Fatal(err)
	}
	if code != "287082" {
		t.Fatalf("code = %s, want 287082", code)
	}
	if !VerifyTOTP(secret, code, time.Unix(59, 0)) {
		t.Fatal("known code did not verify")
	}
	if VerifyTOTP(secret, code, time.Unix(150, 0)) {
		t.Fatal("code verified far outside the window")
	}
	a, err := New(func() Config {
		c := DefaultConfig()
		c.AppName = "notes"
		return c
	}())
	if err != nil {
		t.Fatal(err)
	}
	uri := a.TOTPURL("ada@example.com", secret)
	for _, want := range []string{"otpauth://totp/", "secret=" + secret, "issuer=notes", "digits=6", "period=30"} {
		if !strings.Contains(uri, want) {
			t.Fatalf("TOTP URL %q does not contain %q", uri, want)
		}
	}
}

func TestQueueMailerDrainsAndReportsFailure(t *testing.T) {
	memory := NewMemoryMailer()
	q := NewQueueMailer(memory, 8)
	for i := 0; i < 4; i++ {
		if err := q.Deliver(context.Background(), Email{To: "ada@example.com", Subject: "Hello", Body: fmt.Sprintf("message %d", i)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := q.Close(); err != nil {
		t.Fatal(err)
	}
	if got := len(memory.Messages()); got != 4 {
		t.Fatalf("delivered %d messages, want 4", got)
	}
	if err := q.Deliver(context.Background(), Email{To: "ada@example.com"}); err == nil {
		t.Fatal("closed queue accepted a message")
	}

	failing := NewQueueMailer(failingMailer{}, 4)
	failing.attempts = 1
	if err := failing.Deliver(context.Background(), Email{To: "ada@example.com"}); err != nil {
		t.Fatal(err)
	}
	if err := failing.Close(); err == nil {
		t.Fatal("failed delivery was not reported")
	}
}

type failingMailer struct{}

func (failingMailer) Deliver(context.Context, Email) error { return errors.New("delivery failed") }

func TestSMTPMailerDelivers(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	messages := make(chan string, 1)
	go fakeSMTPServer(listener, messages)
	port := listener.Addr().(*net.TCPAddr).Port

	mailer := &SMTPMailer{Config: SMTPConfig{
		Host: "127.0.0.1", Port: port, From: "Notes <notes@example.com>", Timeout: 5 * time.Second,
	}}
	if err := mailer.Deliver(context.Background(), Email{
		To: "Ada <ada@example.com>", Subject: "Hello", Body: "Your link is ready.",
	}); err != nil {
		t.Fatal(err)
	}
	select {
	case msg := <-messages:
		for _, want := range []string{"To: \"Ada\" <ada@example.com>", "Subject: Hello", "Your link is ready."} {
			if !strings.Contains(msg, want) {
				t.Fatalf("message does not contain %q:\n%s", want, msg)
			}
		}
	case <-time.After(5 * time.Second):
		t.Fatal("SMTP server did not receive a message")
	}

	// A relay that accepts the connection and then stalls must not hold the
	// caller past the session deadline.
	stalled, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer stalled.Close()
	done := make(chan struct{})
	defer close(done)
	go func() {
		conn, err := stalled.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		<-done
	}()
	stallPort := stalled.Addr().(*net.TCPAddr).Port
	stalledMailer := &SMTPMailer{Config: SMTPConfig{
		Host: "127.0.0.1", Port: stallPort, From: "Notes <notes@example.com>", Timeout: 100 * time.Millisecond,
	}}
	start := time.Now()
	err = stalledMailer.Deliver(context.Background(), Email{To: "ada@example.com", Subject: "Hello"})
	if err == nil {
		t.Fatal("stalled SMTP relay was accepted")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("stalled SMTP relay held the caller for %s", elapsed)
	}
}

func fakeSMTPServer(listener net.Listener, messages chan<- string) {
	conn, err := listener.Accept()
	if err != nil {
		return
	}
	defer conn.Close()
	reader := bufio.NewReader(conn)
	writer := bufio.NewWriter(conn)
	reply := func(line string) {
		_, _ = writer.WriteString(line + "\r\n")
		_ = writer.Flush()
	}
	reply("220 localhost ESMTP")
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		switch {
		case strings.HasPrefix(line, "EHLO"), strings.HasPrefix(line, "HELO"):
			_, _ = writer.WriteString("250-localhost\r\n250 SIZE 10485760\r\n")
			_ = writer.Flush()
		case strings.HasPrefix(line, "MAIL FROM"), strings.HasPrefix(line, "RCPT TO"), line == "RSET":
			reply("250 OK")
		case line == "DATA":
			reply("354 End data with <CR><LF>.<CR><LF>")
			var message strings.Builder
			for {
				dataLine, err := reader.ReadString('\n')
				if err != nil {
					return
				}
				if dataLine == ".\r\n" || dataLine == ".\n" {
					break
				}
				if strings.HasPrefix(dataLine, "..") {
					dataLine = dataLine[1:]
				}
				message.WriteString(dataLine)
			}
			messages <- message.String()
			reply("250 Queued")
		case line == "QUIT":
			reply("221 Bye")
			return
		default:
			reply("250 OK")
		}
	}
}

func TestNewValidatesTOTPConfig(t *testing.T) {
	cfg := DefaultConfig()
	cfg.AppName = "notes"
	cfg.TOTP.Digits = 5
	if _, err := New(cfg); err == nil || !strings.Contains(err.Error(), "TOTP.Digits") {
		t.Fatalf("bad digits error = %v", err)
	}
	cfg = DefaultConfig()
	cfg.AppName = "notes"
	cfg.TOTP.RecoveryCodes = -1
	if _, err := New(cfg); err == nil {
		t.Fatal("negative recovery code count was accepted")
	}
	cfg = DefaultConfig()
	cfg.AppName = "notes"
	cfg.TOTP.Period = time.Millisecond
	if _, err := New(cfg); err == nil {
		t.Fatal("too-short TOTP period was accepted")
	}
	cfg = DefaultConfig()
	cfg.AppName = "notes"
	if _, err := New(cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.TOTP.Digits != 6 {
		t.Fatalf("default digits = %d", cfg.TOTP.Digits)
	}
}
