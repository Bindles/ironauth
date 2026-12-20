package auth

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func envelopeWith(scopes string) string {
	return `{"v":2,"scopes":{` + scopes + `}}`
}

func validScopeEntry(userID string, version int, csrf string, startedAt int64) string {
	return fmt.Sprintf(`{"user_id":%q,"session_version":%d,"csrf":%q,"started_at":%d}`, userID, version, csrf, startedAt)
}

// TestScopeEnvelopeParseMatchesTheContract covers U1 and U3-U9.
func TestScopeEnvelopeParseMatchesTheContract(t *testing.T) {
	raw := envelopeWith(`"user":` + validScopeEntry("42", 3, "csrf-user", 1765800000))
	envelope, err := ParseScopeEnvelope(raw)
	if err != nil {
		t.Fatalf("valid envelope: %v", err)
	}
	user, ok := envelope.Scopes["user"]
	if !ok || user.UserID != "42" || user.SessionVersion != 3 || user.CSRF != "csrf-user" || user.StartedAt != 1765800000 {
		t.Fatalf("user entry = %+v, ok=%v", user, ok)
	}
	encoded, err := envelope.Encode()
	if err != nil || encoded != raw {
		t.Fatalf("round trip = %q, %v; want %q", encoded, err, raw)
	}

	invalid := []string{
		"{",
		"",
		"[]",
		`null`,
		`"text"`,
		`{}`,
		`{"scopes":{}}`,
		`{"v":"2","scopes":{}}`,
		`{"v":3,"scopes":{}}`,
		`{"v":2.0,"scopes":{}}`,
		`{"v":null,"scopes":{}}`,
		`{"v":2}`,
		`{"v":2,"scopes":[]}`,
		`{"v":2,"scopes":"x"}`,
		envelopeWith(`"user":` + validScopeEntry("42", 3, "csrf", 1) + `} trailing`),
		envelopeWith(`"User":` + validScopeEntry("1", 1, "csrf", 1)),
		envelopeWith(`"auth":` + validScopeEntry("1", 1, "csrf", 1)),
		envelopeWith(`"__conformance":` + validScopeEntry("1", 1, "csrf", 1)),
		envelopeWith(`"` + strings.Repeat("a", 33) + `":` + validScopeEntry("1", 1, "csrf", 1)),
		envelopeWith(`"user":"x"`),
		envelopeWith(`"user":{"session_version":1,"csrf":"c","started_at":1}`),
		envelopeWith(`"user":` + validScopeEntry("042", 1, "csrf", 1)),
		envelopeWith(`"user":` + validScopeEntry("-1", 1, "csrf", 1)),
		envelopeWith(`"user":` + validScopeEntry("", 1, "csrf", 1)),
		envelopeWith(`"user":` + validScopeEntry("1", 1, "", 1)),
		envelopeWith(`"user":{"user_id":"1","session_version":-1,"csrf":"c","started_at":1}`),
		envelopeWith(`"user":{"user_id":"1","session_version":1.0,"csrf":"c","started_at":1}`),
		envelopeWith(`"user":{"user_id":"1","session_version":1,"csrf":"c","started_at":1.5}`),
		envelopeWith(`"user":{"user_id":1,"session_version":1,"csrf":"c","started_at":1}`),
		// Duplicate object keys are refused, not overwritten.
		`{"v":2,"v":2,"scopes":{}}`,
		envelopeWith(`"user":` + validScopeEntry("1", 1, "csrf", 1) + `,"user":` + validScopeEntry("2", 1, "csrf", 1)),
		envelopeWith(`"user":{"user_id":"1","user_id":"2","session_version":1,"csrf":"c","started_at":1}`),
		// One bad entry fails the whole envelope.
		envelopeWith(`"user":` + validScopeEntry("1", 1, "csrf", 1) + `,"admin":` + validScopeEntry("bad", 1, "csrf", 1)),
	}
	for _, input := range invalid {
		if _, err := ParseScopeEnvelope(input); err == nil {
			t.Errorf("ParseScopeEnvelope(%q) succeeded, want an error", input)
		}
	}
	if _, err := ParseScopeEnvelope(strings.Repeat(" ", MaxEnvelopeBytes+1)); err == nil {
		t.Error("an oversized envelope was accepted")
	}

	// Unknown extra fields are ignored and never trusted.
	extra := `{"v":2,"extra":true,"scopes":{"user":` +
		`{"user_id":"42","session_version":3,"csrf":"csrf-user","started_at":1765800000,"extra":"x"}}}`
	parsed, err := ParseScopeEnvelope(extra)
	if err != nil {
		t.Fatalf("extra fields rejected: %v", err)
	}
	if entry := parsed.Scopes["user"]; entry.UserID != "42" || entry.CSRF != "csrf-user" {
		t.Fatalf("extra field changed parsed entry: %+v", entry)
	}
}

func TestScopeEnvelopeEncodeRejectsInvalidEntries(t *testing.T) {
	cases := []ScopeEnvelope{
		{Scopes: map[string]ScopeSession{"Bad": {UserID: "1", CSRF: "c"}}},
		{Scopes: map[string]ScopeSession{"user": {UserID: "01", CSRF: "c"}}},
		{Scopes: map[string]ScopeSession{"user": {UserID: "1", CSRF: ""}}},
		{Scopes: map[string]ScopeSession{"user": {UserID: "1", CSRF: strings.Repeat("x", MaxEnvelopeBytes)}}},
	}
	for _, envelope := range cases {
		if encoded, err := envelope.Encode(); err == nil {
			t.Errorf("Encode(%+v) = %q, want an error", envelope, encoded)
		}
	}
	empty, err := newScopeEnvelope().Encode()
	if err != nil || empty != `{"v":2,"scopes":{}}` {
		t.Fatalf("empty envelope = %q, %v", empty, err)
	}
}

func FuzzParseScopeEnvelope(f *testing.F) {
	for _, seed := range []string{
		`{"v":2,"scopes":{}}`,
		`{"v":2,"scopes":{"user":` + validScopeEntry("42", 3, "csrf-user", 1765800000) + `}}`,
		`{`, `null`, `{"v":2,"scopes":[]}`, `{"v":2,"v":2,"scopes":{}}`,
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, input string) {
		envelope, err := ParseScopeEnvelope(input)
		if err != nil {
			return
		}
		if _, err := envelope.Encode(); err != nil {
			t.Fatalf("accepted envelope does not encode: %v", err)
		}
	})
}

type scopedFixture struct {
	shared      *SessionStore
	user        *Auth
	admin       *Auth
	userMailer  *MemoryMailer
	adminMailer *MemoryMailer
}

func newScopedFixture(t testing.TB, shared bool) scopedFixture {
	t.Helper()
	store := NewSessionStore("_shared", time.Hour)
	userStore := NewMemoryStore()
	adminStore := NewMemoryStore()
	userMailer := NewMemoryMailer()
	adminMailer := NewMemoryMailer()
	userCfg := DefaultConfigForScope("user")
	userCfg.BaseURL = "http://example.test"
	userCfg.Store = userStore
	userCfg.Mailer = userMailer
	adminCfg := DefaultConfigForScope("admin")
	adminCfg.BaseURL = "http://example.test"
	adminCfg.Store = adminStore
	adminCfg.Mailer = adminMailer
	if shared {
		userCfg.Sessions = store
		adminCfg.Sessions = store
	}
	user, err := New(userCfg)
	if err != nil {
		t.Fatal(err)
	}
	admin, err := New(adminCfg)
	if err != nil {
		t.Fatal(err)
	}
	return scopedFixture{shared: store, user: user, admin: admin, userMailer: userMailer, adminMailer: adminMailer}
}

func loadSession(t testing.TB, store *SessionStore, cookie *http.Cookie) *Session {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	if cookie != nil {
		req.AddCookie(cookie)
	}
	return store.Load(req)
}

func commitSession(t testing.TB, store *SessionStore, sess *Session) *http.Cookie {
	t.Helper()
	rec := httptest.NewRecorder()
	store.Commit(sess, rec)
	for _, cookie := range rec.Result().Cookies() {
		if cookie.Name == store.CookieName {
			return cookie
		}
	}
	t.Fatalf("commit did not set cookie %q", store.CookieName)
	return nil
}

func signIn(t testing.TB, a *Auth, store *SessionStore, email, password string, cookie *http.Cookie) (*Session, *http.Cookie) {
	t.Helper()
	sess := loadSession(t, store, cookie)
	if _, err := a.SignIn(context.Background(), email, password, false, "", sess); err != nil {
		t.Fatalf("sign in %s in scope %s: %v", email, a.cfg.Scope, err)
	}
	return sess, commitSession(t, store, sess)
}

func mailToken(t *testing.T, mail Email) string {
	t.Helper()
	i := strings.LastIndex(mail.Body, "token=")
	if i < 0 {
		t.Fatalf("no token in %q", mail.Body)
	}
	return strings.Fields(mail.Body[i+len("token="):])[0]
}

// TestScopedSessionIsolationAndRotation proves that sign-in, rotation and
// sign-out of one scope keep every other scope in a shared session intact
// (T1, T3, T7).
func TestScopedSessionIsolationAndRotation(t *testing.T) {
	f := newScopedFixture(t, true)
	ctx := context.Background()
	const password = "correct horse battery staple"
	if _, err := f.user.Register(ctx, "ada@example.com", password, password); err != nil {
		t.Fatal(err)
	}
	if _, err := f.admin.Register(ctx, "ada@example.com", password, password); err != nil {
		t.Fatal(err)
	}

	userSess, cookie := signIn(t, f.user, f.shared, "ada@example.com", password, nil)
	userEntry, ok := readScopeEnvelope(userSess).Scopes["user"]
	if !ok || userEntry.CSRF == "" {
		t.Fatalf("user entry after sign-in = %+v, ok=%v", userEntry, ok)
	}
	if raw := userSess.Get(EnvelopeKey); raw == "" {
		t.Fatal("sign-in did not write auth.v2")
	}
	for _, key := range legacySignedInKeys {
		if _, present := userSess.lookup(key); present {
			t.Fatalf("sign-in left legacy key %q in the session", key)
		}
	}

	adminSess, _ := signIn(t, f.admin, f.shared, "ada@example.com", password, cookie)
	envelope := readScopeEnvelope(adminSess)
	if len(envelope.Scopes) != 2 {
		t.Fatalf("envelope scopes = %v, want user and admin", envelope.Scopes)
	}
	userAfter, _ := envelope.Scopes["user"]
	adminEntry, _ := envelope.Scopes["admin"]
	if userAfter.CSRF != userEntry.CSRF {
		t.Fatal("admin sign-in rotated the user scope CSRF token")
	}
	if adminEntry.CSRF == "" || adminEntry.CSRF == userAfter.CSRF {
		t.Fatalf("admin CSRF %q is not a distinct per-scope token", adminEntry.CSRF)
	}
	if got := f.user.csrfToken(adminSess); got != userAfter.CSRF {
		t.Fatalf("user csrf token = %q, want %q", got, userAfter.CSRF)
	}
	if got := f.admin.csrfToken(adminSess); got != adminEntry.CSRF {
		t.Fatalf("admin csrf token = %q, want %q", got, adminEntry.CSRF)
	}

	gotUser, err := f.user.CurrentUser(ctx, adminSess)
	if err != nil || gotUser == nil || gotUser.Email != "ada@example.com" {
		t.Fatalf("user CurrentUser = %+v, %v", gotUser, err)
	}
	gotAdmin, err := f.admin.CurrentUser(ctx, adminSess)
	if err != nil || gotAdmin == nil || gotAdmin.Email != "ada@example.com" {
		t.Fatalf("admin CurrentUser = %+v, %v", gotAdmin, err)
	}

	// Signing out of user keeps admin signed in.
	if err := f.user.SignOut(ctx, gotUser, adminSess); err != nil {
		t.Fatal(err)
	}
	if u, err := f.user.CurrentUser(ctx, adminSess); err != nil || u != nil {
		t.Fatalf("user still signed in after sign-out: %+v, %v", u, err)
	}
	if a, err := f.admin.CurrentUser(ctx, adminSess); err != nil || a == nil {
		t.Fatalf("admin signed out with user: %+v, %v", a, err)
	}
	afterUserOut := readScopeEnvelope(adminSess)
	if _, present := afterUserOut.Scopes["user"]; present {
		t.Fatal("user entry survived user sign-out")
	}
	if kept, present := afterUserOut.Scopes["admin"]; !present || kept.CSRF != adminEntry.CSRF {
		t.Fatalf("admin entry changed by user sign-out: %+v", afterUserOut.Scopes)
	}

	// Signing out of admin leaves an empty auth.v2 envelope and no legacy keys.
	if err := f.admin.SignOut(ctx, gotAdmin, adminSess); err != nil {
		t.Fatal(err)
	}
	empty := readScopeEnvelope(adminSess)
	if len(empty.Scopes) != 0 {
		t.Fatalf("scopes after both sign-outs = %v", empty.Scopes)
	}
	if raw, present := adminSess.lookup(EnvelopeKey); !present || raw != `{"v":2,"scopes":{}}` {
		t.Fatalf("auth.v2 after both sign-outs = %q, present=%v", raw, present)
	}
	for _, key := range legacySignedInKeys {
		if _, present := adminSess.lookup(key); present {
			t.Fatalf("sign-out left legacy key %q in the session", key)
		}
	}
}

// TestScopedLegacyReadAndMigration covers U2 and the legacy migration rules.
func TestScopedLegacyReadAndMigration(t *testing.T) {
	f := newScopedFixture(t, true)
	ctx := context.Background()
	const password = "correct horse battery staple"
	user, err := f.user.Register(ctx, "ada@example.com", password, password)
	if err != nil {
		t.Fatal(err)
	}
	sess := loadSession(t, f.shared, nil)
	sess.Set(sessionUserID, fmt.Sprintf("%d", user.ID))
	sess.Set(sessionVersion, "0")
	sess.Set(sessionSignedIn, fmt.Sprintf("%d", time.Now().Unix()))

	got, err := f.user.CurrentUser(ctx, sess)
	if err != nil || got == nil || got.ID != user.ID {
		t.Fatalf("legacy user session: %+v, %v", got, err)
	}
	if got, err := f.admin.CurrentUser(ctx, sess); err != nil || got != nil {
		t.Fatalf("legacy session leaked into admin scope: %+v, %v", got, err)
	}
	if token := f.admin.csrfToken(sess); token == "" {
		t.Fatal("admin scope did not fall back to the session CSRF token")
	}

	// A write migrates the legacy session to auth.v2 only.
	if _, err := f.admin.Register(ctx, "root@example.com", password, password); err != nil {
		t.Fatal(err)
	}
	if _, err := f.admin.SignIn(ctx, "root@example.com", password, false, "", sess); err != nil {
		t.Fatal(err)
	}
	envelope := readScopeEnvelope(sess)
	userEntry, userPresent := envelope.Scopes["user"]
	adminEntry, adminPresent := envelope.Scopes["admin"]
	if !userPresent || !adminPresent {
		t.Fatalf("migrated envelope = %v, want user and admin", envelope.Scopes)
	}
	if userEntry.UserID != fmt.Sprintf("%d", user.ID) || userEntry.CSRF == "" {
		t.Fatalf("migrated user entry = %+v", userEntry)
	}
	if adminEntry.CSRF == userEntry.CSRF {
		t.Fatal("migrated user entry and admin entry share a CSRF token")
	}
	for _, key := range legacySignedInKeys {
		if _, present := sess.lookup(key); present {
			t.Fatalf("migration left legacy key %q in the session", key)
		}
	}
	if got, err := f.user.CurrentUser(ctx, sess); err != nil || got == nil || got.ID != user.ID {
		t.Fatalf("migrated user entry does not authenticate: %+v, %v", got, err)
	}
}

// TestScopedSessionFailsClosed covers U3-U9 at the session level: a malformed
// envelope or one bad entry signs out every scope and never falls back to
// legacy flat keys.
func TestScopedSessionFailsClosed(t *testing.T) {
	f := newScopedFixture(t, true)
	ctx := context.Background()
	const password = "correct horse battery staple"
	user, err := f.user.Register(ctx, "ada@example.com", password, password)
	if err != nil {
		t.Fatal(err)
	}
	sess := loadSession(t, f.shared, nil)
	sess.Set(EnvelopeKey, "{")
	sess.Set(sessionUserID, fmt.Sprintf("%d", user.ID))
	sess.Set(sessionVersion, "0")
	sess.Set(sessionSignedIn, fmt.Sprintf("%d", time.Now().Unix()))
	for _, service := range []*Auth{f.user, f.admin} {
		if got, err := service.CurrentUser(ctx, sess); err != nil || got != nil {
			t.Fatalf("%s scope accepted a malformed envelope: %+v, %v", service.cfg.Scope, got, err)
		}
	}
	if token := f.user.csrfToken(sess); token != sess.CSRF() {
		t.Fatal("malformed envelope broke the anonymous CSRF fallback")
	}

	// One bad admin entry fails the valid user entry too.
	bad := `{"v":2,"scopes":{"user":` + validScopeEntry(fmt.Sprintf("%d", user.ID), 0, "csrf-user", time.Now().Unix()) + `,"admin":` + validScopeEntry("bad", 1, "csrf-admin", 1) + `}}`
	sess.Set(EnvelopeKey, bad)
	sess.Remove(sessionUserID)
	if got, err := f.user.CurrentUser(ctx, sess); err != nil || got != nil {
		t.Fatalf("valid user entry survived a bad admin entry: %+v, %v", got, err)
	}
}

// TestScopedStaleClearKeepsOtherScopes proves a stale user session or version
// bump clears only the user scope, and the admin scope and its CSRF token
// survive.
func TestScopedStaleClearKeepsOtherScopes(t *testing.T) {
	f := newScopedFixture(t, true)
	ctx := context.Background()
	const password = "correct horse battery staple"
	if _, err := f.user.Register(ctx, "ada@example.com", password, password); err != nil {
		t.Fatal(err)
	}
	if _, err := f.admin.Register(ctx, "ada@example.com", password, password); err != nil {
		t.Fatal(err)
	}
	sess, _ := signIn(t, f.user, f.shared, "ada@example.com", password, nil)
	if _, err := f.admin.SignIn(ctx, "ada@example.com", password, false, "", sess); err != nil {
		t.Fatal(err)
	}
	commitSession(t, f.shared, sess)
	adminBefore, _ := readScopeEnvelope(sess).Scopes["admin"]

	// Bump the user's session version, as a password reset does.
	userBefore, err := f.user.store.UserByEmail(ctx, "ada@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.user.store.UpdateUserFields(ctx, userBefore.ID, map[string]any{"session_version": userBefore.SessionVersion + 1}); err != nil {
		t.Fatal(err)
	}
	if got, err := f.user.CurrentUser(ctx, sess); err != nil || got != nil {
		t.Fatalf("stale user session still authenticated: %+v, %v", got, err)
	}
	if got, err := f.admin.CurrentUser(ctx, sess); err != nil || got == nil {
		t.Fatalf("admin became stale with user: %+v, %v", got, err)
	}
	if _, ok := f.user.scopeEntry(sess); !ok {
		t.Fatal("stale check helper did not see the user entry before the clear")
	}
	f.user.clearStaleScope(sess)
	if _, ok := f.user.scopeEntry(sess); ok {
		t.Fatal("stale user entry survived clearStaleScope")
	}
	adminAfter, ok := readScopeEnvelope(sess).Scopes["admin"]
	if !ok || adminAfter.CSRF != adminBefore.CSRF {
		t.Fatalf("admin entry changed by clearing the stale user scope: %+v", adminAfter)
	}
	for _, key := range legacySignedInKeys {
		if _, present := sess.lookup(key); present {
			t.Fatalf("legacy key %q resurrected", key)
		}
	}
}

func TestScopedTimeoutUsesTheEntryStartTime(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	ctx := context.Background()
	const password = "correct horse battery staple"
	store := NewSessionStore("_clock", time.Hour)
	cfg := DefaultConfigForScope("user")
	cfg.Store = NewMemoryStore()
	cfg.Sessions = store
	cfg.Now = func() time.Time { return now }
	cfg.Timeout = time.Minute
	user, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := user.Register(ctx, "ada@example.com", password, password); err != nil {
		t.Fatal(err)
	}
	sess, _ := signIn(t, user, store, "ada@example.com", password, nil)
	if got, err := user.CurrentUser(ctx, sess); err != nil || got == nil {
		t.Fatalf("fresh scoped session: %+v, %v", got, err)
	}
	now = now.Add(2 * time.Minute)
	if got, err := user.CurrentUser(ctx, sess); err != nil || got != nil {
		t.Fatalf("expired scoped session still authenticated: %+v, %v", got, err)
	}
}

func TestRegistryRejectsCollisions(t *testing.T) {
	if ValidScopeName("") {
		t.Error("ValidScopeName(\"\") = true, want false")
	}
	badNames := []string{"Admin", "admin-x", "admin.x", "auth", "__conformance", strings.Repeat("a", 33)}
	for _, scope := range badNames {
		if ValidScopeName(scope) {
			t.Errorf("ValidScopeName(%q) = true, want false", scope)
		}
		if _, err := NewRegistry(DefaultConfigForScope(scope)); err == nil {
			t.Errorf("NewRegistry accepted scope %q", scope)
		}
	}
	for _, scope := range []string{"user", "admin", "staff_2", "a"} {
		if !ValidScopeName(scope) {
			t.Errorf("ValidScopeName(%q) = false, want true", scope)
		}
	}

	// Duplicate scope name.
	if _, err := NewRegistry(DefaultConfigForScope("admin"), DefaultConfigForScope("admin")); err == nil {
		t.Error("duplicate scope name was accepted")
	}
	// Duplicate path prefix.
	first := DefaultConfigForScope("admin")
	second := DefaultConfigForScope("staff")
	second.PathPrefix = first.PathPrefix
	if _, err := NewRegistry(first, second); err == nil {
		t.Error("duplicate path prefix was accepted")
	}
	// A named scope from DefaultConfig derives /<scope>/auth, like Rust
	// resolve_scope_fields, instead of keeping the user /auth prefix.
	derived := DefaultConfig()
	derived.Scope = "admin"
	if _, err := NewRegistry(DefaultConfigForScope("user"), derived); err != nil {
		t.Errorf("named scope derived from DefaultConfig was rejected: %v", err)
	}
	// Session cookie collides with the other scope's remember cookie.
	a := DefaultConfigForScope("admin")
	a.Sessions = NewSessionStore("alpha", time.Hour)
	b := DefaultConfigForScope("staff")
	b.Sessions = NewSessionStore("alpha_remember", time.Hour)
	if _, err := NewRegistry(a, b); err == nil {
		t.Error("cookie colliding with another scope's remember cookie was accepted")
	}
	if _, err := NewRegistry(DefaultConfigForScope("user"), DefaultConfigForScope("admin"), DefaultConfigForScope("staff")); err != nil {
		t.Errorf("valid registry: %v", err)
	}

	// An invalid custom table prefix fails at startup.
	badPrefix := DefaultConfigForScope("admin")
	badPrefix.TablePrefix = "Bad-Prefix"
	if _, err := New(badPrefix); err == nil {
		t.Error("invalid table prefix was accepted")
	}
}

func TestRegistryDefaultsAndMounts(t *testing.T) {
	userCfg := DefaultConfigForScope("user")
	if userCfg.PathPrefix != "/auth" || userCfg.Scope != "user" || userCfg.TablePrefix != "" {
		t.Fatalf("user defaults = %+v", userCfg)
	}
	adminCfg := DefaultConfigForScope("admin")
	if adminCfg.PathPrefix != "/admin/auth" || adminCfg.Scope != "admin" || adminCfg.TablePrefix != "admin_" {
		t.Fatalf("admin defaults = %+v", adminCfg)
	}
	admin, err := New(adminCfg)
	if err != nil {
		t.Fatal(err)
	}
	if admin.Sessions().CookieName != "_iron_auth_admin_session" {
		t.Fatalf("admin cookie = %q", admin.Sessions().CookieName)
	}
	if admin.rememberCookieName() != "_iron_auth_admin_session_remember" {
		t.Fatalf("admin remember cookie = %q", admin.rememberCookieName())
	}
	user, err := New(userCfg)
	if err != nil {
		t.Fatal(err)
	}
	if user.Sessions().CookieName != "_iron_session" {
		t.Fatalf("user cookie = %q", user.Sessions().CookieName)
	}
	if user.rememberCookieName() != "_iron_session_remember" {
		t.Fatalf("user remember cookie = %q", user.rememberCookieName())
	}

	userCfg2 := DefaultConfigForScope("user")
	adminCfg2 := DefaultConfigForScope("admin")
	registry, err := NewRegistry(adminCfg2, userCfg2)
	if err != nil {
		t.Fatal(err)
	}
	if got := registry.Scopes(); len(got) != 2 || got[0] != "admin" || got[1] != "user" {
		t.Fatalf("scopes = %v, want [admin user]", got)
	}
	if registry.Len() != 2 {
		t.Fatalf("Len = %d", registry.Len())
	}
	if _, err := registry.Require("missing"); err == nil {
		t.Fatal("Require(missing) succeeded")
	}
	if _, ok := registry.Auth("missing"); ok {
		t.Fatal("Auth(missing) found a service")
	}
	handler := registry.Handler()
	for _, path := range []string{"/auth/login", "/admin/auth/login"} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d, want 200", path, rec.Code)
		}
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/missing", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET /missing = %d, want 404", rec.Code)
	}
}

// TestDefaultConfigWithNamedScopeDerivesPrefixAndCookie proves that a named
// scope set on DefaultConfig derives its prefix and cookie like Rust
// resolve_scope_fields, in both New and NewRegistry, and that an explicit
// non-default prefix is kept.
func TestDefaultConfigWithNamedScopeDerivesPrefixAndCookie(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Scope = "admin"
	a, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if got := a.Config().PathPrefix; got != "/admin/auth" {
		t.Fatalf("PathPrefix = %q, want /admin/auth", got)
	}
	if got := a.Config().TablePrefix; got != "admin_" {
		t.Fatalf("TablePrefix = %q, want admin_", got)
	}
	if got := a.Sessions().CookieName; got != "_iron_auth_admin_session" {
		t.Fatalf("CookieName = %q, want _iron_auth_admin_session", got)
	}
	// An explicit non-default prefix is kept.
	custom := DefaultConfig()
	custom.Scope = "admin"
	custom.PathPrefix = "/backoffice"
	b, err := New(custom)
	if err != nil {
		t.Fatal(err)
	}
	if got := b.Config().PathPrefix; got != "/backoffice" {
		t.Fatalf("custom PathPrefix = %q, want /backoffice", got)
	}
	// A registry built from DefaultConfig with a named scope mounts it away
	// from the user scope with its own cookie.
	adminCfg := DefaultConfig()
	adminCfg.Scope = "admin"
	registry, err := NewRegistry(DefaultConfig(), adminCfg)
	if err != nil {
		t.Fatal(err)
	}
	admin, ok := registry.Auth("admin")
	if !ok || admin.Config().PathPrefix != "/admin/auth" {
		t.Fatalf("registry admin scope = %+v, ok=%v", admin, ok)
	}
	if got := admin.Sessions().CookieName; got != "_iron_auth_admin_session" {
		t.Fatalf("registry admin cookie = %q, want _iron_auth_admin_session", got)
	}
}

// TestScopedSessionCookieNamesAreScoped proves the default cookie names and
// that each scope's JSON session reports its own CSRF token.
func TestScopedSessionCookieNamesAreScoped(t *testing.T) {
	f := newScopedFixture(t, false)
	ctx := context.Background()
	const password = "correct horse battery staple"
	if _, err := f.user.Register(ctx, "ada@example.com", password, password); err != nil {
		t.Fatal(err)
	}
	if _, err := f.admin.Register(ctx, "root@example.com", password, password); err != nil {
		t.Fatal(err)
	}
	sess, cookie := signIn(t, f.user, f.user.Sessions(), "ada@example.com", password, nil)
	if cookie.Name != "_iron_session" {
		t.Fatalf("user cookie name = %q, want _iron_session", cookie.Name)
	}
	userEntry, _ := f.user.scopeEntry(sess)
	adminSess, adminCookie := signIn(t, f.admin, f.admin.Sessions(), "root@example.com", password, nil)
	adminEntry, _ := f.admin.scopeEntry(adminSess)
	if cookie.Name == adminCookie.Name {
		t.Fatalf("user and admin scopes share cookie name %q", cookie.Name)
	}
	if userEntry.CSRF == adminEntry.CSRF {
		t.Fatal("user and admin scopes share a CSRF token")
	}
	raw, err := json.Marshal(adminSess.data)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), EnvelopeKey) {
		t.Fatalf("admin session data lacks auth.v2: %s", raw)
	}
}

func TestScopedRememberTokenIsolation(t *testing.T) {
	f := newScopedFixture(t, true)
	ctx := context.Background()
	const password = "correct horse battery staple"
	user, err := f.user.Register(ctx, "ada@example.com", password, password)
	if err != nil {
		t.Fatal(err)
	}
	admin, err := f.admin.Register(ctx, "ada@example.com", password, password)
	if err != nil {
		t.Fatal(err)
	}
	sess := loadSession(t, f.shared, nil)
	userSign, err := f.user.SignIn(ctx, "ada@example.com", password, true, "", sess)
	if err != nil {
		t.Fatal(err)
	}
	adminSign, err := f.admin.SignIn(ctx, "ada@example.com", password, true, "", sess)
	if err != nil {
		t.Fatal(err)
	}
	if userSign.RememberToken == "" || adminSign.RememberToken == "" {
		t.Fatal("remember tokens were not issued")
	}

	// A user-scope remember token cannot resume the admin scope, and the
	// admin remember token cannot resume the user scope.
	fresh := loadSession(t, f.shared, nil)
	if got, err := f.admin.Resume(ctx, userSign.RememberToken, fresh); err != nil || got != nil {
		t.Fatalf("user remember token resumed admin scope: %+v, %v", got, err)
	}
	if got, err := f.user.Resume(ctx, adminSign.RememberToken, fresh); err != nil || got != nil {
		t.Fatalf("admin remember token resumed user scope: %+v, %v", got, err)
	}

	// Signing out of user revokes only the user scope's remember token.
	userEntry, _ := f.user.scopeEntry(sess)
	userID := int64(0)
	if _, err := fmt.Sscanf(userEntry.UserID, "%d", &userID); err != nil {
		t.Fatal(err)
	}
	if err := f.user.SignOut(ctx, &PublicUser{ID: userID, Email: user.Email}, sess); err != nil {
		t.Fatal(err)
	}
	if got, err := f.user.Resume(ctx, userSign.RememberToken, loadSession(t, f.shared, nil)); err != nil || got != nil {
		t.Fatalf("signed-out user remember token still resumed: %+v, %v", got, err)
	}
	if got, err := f.admin.Resume(ctx, adminSign.RememberToken, loadSession(t, f.shared, nil)); err != nil || got == nil || got.ID != admin.ID {
		t.Fatalf("admin remember token stopped working after user sign-out: %+v, %v", got, err)
	}
}

func TestScopedAPITokenIsolation(t *testing.T) {
	f := newScopedFixture(t, true)
	ctx := context.Background()
	const password = "correct horse battery staple"
	user, err := f.user.Register(ctx, "ada@example.com", password, password)
	if err != nil {
		t.Fatal(err)
	}
	admin, err := f.admin.Register(ctx, "ada@example.com", password, password)
	if err != nil {
		t.Fatal(err)
	}
	userToken, err := f.user.IssueAPIToken(ctx, user.ID, "user-cli", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	adminToken, err := f.admin.IssueAPIToken(ctx, admin.ID, "admin-cli", time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	if got, err := f.admin.AuthenticateAPIToken(ctx, userToken.Raw); err != nil || got != nil {
		t.Fatalf("user API token authenticated in admin scope: %+v, %v", got, err)
	}
	if got, err := f.user.AuthenticateAPIToken(ctx, adminToken.Raw); err != nil || got != nil {
		t.Fatalf("admin API token authenticated in user scope: %+v, %v", got, err)
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", "Bearer "+adminToken.Raw)
	if got, err := f.user.RequestGuard(req); err != nil || got != nil {
		t.Fatalf("admin bearer token passed the user guard: %+v, %v", got, err)
	}
	if got, err := f.admin.RequestGuard(req); err != nil || got == nil || got.ID != admin.ID {
		t.Fatalf("admin bearer token failed its own guard: %+v, %v", got, err)
	}

	// A password change in user revokes only user-scope tokens.
	const newPassword = "a new correct horse password"
	if err := f.user.ChangePassword(ctx, user.ID, password, newPassword, newPassword); err != nil {
		t.Fatal(err)
	}
	if got, err := f.user.AuthenticateAPIToken(ctx, userToken.Raw); err != nil || got != nil {
		t.Fatalf("user API token survived a user password change: %+v, %v", got, err)
	}
	if got, err := f.admin.AuthenticateAPIToken(ctx, adminToken.Raw); err != nil || got == nil {
		t.Fatalf("admin API token was revoked by a user password change: %+v, %v", got, err)
	}

	// A password reset in admin revokes admin tokens and leaves user tokens.
	userToken2, err := f.user.IssueAPIToken(ctx, user.ID, "user-cli-2", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.admin.RequestPasswordReset(ctx, "ada@example.com"); err != nil {
		t.Fatal(err)
	}
	mail, ok := f.adminMailer.Last(PurposeReset)
	if !ok {
		t.Fatal("no admin reset mail")
	}
	if !strings.Contains(mail.Body, "http://example.test/admin/auth/password/reset?token=") {
		t.Fatalf("admin reset mail link lacks scope prefix: %q", mail.Body)
	}
	const adminNewPassword = "another new correct horse password"
	if _, err := f.admin.ResetPassword(ctx, mailToken(t, mail), adminNewPassword, adminNewPassword, nil); err != nil {
		t.Fatal(err)
	}
	if got, err := f.admin.AuthenticateAPIToken(ctx, adminToken.Raw); err != nil || got != nil {
		t.Fatalf("admin API token survived an admin password reset: %+v, %v", got, err)
	}
	if got, err := f.user.AuthenticateAPIToken(ctx, userToken2.Raw); err != nil || got == nil {
		t.Fatalf("user API token was revoked by an admin password reset: %+v, %v", got, err)
	}
}

func TestScopedTOTPChallengeIsolation(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(1_800_000_000, 0)
	store := NewSessionStore("_shared", time.Hour)
	userCfg := DefaultConfigForScope("user")
	userCfg.Store = NewMemoryStore()
	userCfg.Sessions = store
	userCfg.Now = func() time.Time { return now }
	adminCfg := DefaultConfigForScope("admin")
	adminCfg.Store = NewMemoryStore()
	adminCfg.Sessions = store
	adminCfg.Now = func() time.Time { return now }
	user, err := New(userCfg)
	if err != nil {
		t.Fatal(err)
	}
	admin, err := New(adminCfg)
	if err != nil {
		t.Fatal(err)
	}
	const password = "correct horse battery staple"
	userPub, err := user.Register(ctx, "ada@example.com", password, password)
	if err != nil {
		t.Fatal(err)
	}
	adminPub, err := admin.Register(ctx, "ada@example.com", password, password)
	if err != nil {
		t.Fatal(err)
	}

	userSecret, _, err := user.BeginTOTP(ctx, userPub.ID)
	if err != nil {
		t.Fatal(err)
	}
	userCode, err := GenerateTOTP(userSecret, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := user.ConfirmTOTP(ctx, userPub.ID, userCode); err != nil {
		t.Fatal(err)
	}
	adminSecret, _, err := admin.BeginTOTP(ctx, adminPub.ID)
	if err != nil {
		t.Fatal(err)
	}
	adminCode, err := GenerateTOTP(adminSecret, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admin.ConfirmTOTP(ctx, adminPub.ID, adminCode); err != nil {
		t.Fatal(err)
	}

	sess := loadSession(t, store, nil)
	userSignIn, err := user.SignIn(ctx, "ada@example.com", password, false, "", sess)
	if err != nil || !userSignIn.TOTPRequired {
		t.Fatalf("user sign-in = %+v, %v; want TOTP required", userSignIn, err)
	}
	adminSignIn, err := admin.SignIn(ctx, "ada@example.com", password, false, "", sess)
	if err != nil || !adminSignIn.TOTPRequired {
		t.Fatalf("admin sign-in = %+v, %v; want TOTP required", adminSignIn, err)
	}
	// Both pending challenges live in the same session under different keys.
	if sess.Get(sessionTOTPUserID) == "" || sess.Get(sessionTOTPUserID+".admin") == "" {
		t.Fatalf("pending TOTP challenge keys collided: %v", sess.data)
	}

	userCode, _ = GenerateTOTP(userSecret, now)
	adminCode, _ = GenerateTOTP(adminSecret, now)
	if _, err := admin.SignInTOTP(ctx, adminCode, "", sess); err != nil {
		t.Fatalf("admin TOTP: %v", err)
	}
	if got, err := admin.CurrentUser(ctx, sess); err != nil || got == nil {
		t.Fatalf("admin not signed in after its TOTP: %+v, %v", got, err)
	}
	if got, err := user.CurrentUser(ctx, sess); err != nil || got != nil {
		t.Fatalf("user signed in without its TOTP: %+v, %v", got, err)
	}
	if _, err := user.SignInTOTP(ctx, userCode, "", sess); err != nil {
		t.Fatalf("user TOTP after admin TOTP: %v", err)
	}
	userGot, err := user.CurrentUser(ctx, sess)
	if err != nil || userGot == nil {
		t.Fatalf("user not signed in after its TOTP: %+v, %v", userGot, err)
	}
	adminGot, err := admin.CurrentUser(ctx, sess)
	if err != nil || adminGot == nil {
		t.Fatalf("admin lost its session when user completed TOTP: %+v, %v", adminGot, err)
	}
	if got := readScopeEnvelope(sess).Scopes; len(got) != 2 {
		t.Fatalf("envelope scopes after both TOTP sign-ins = %v", got)
	}
}

func TestScopedOAuthStateIsolation(t *testing.T) {
	ctx := context.Background()
	store := NewSessionStore("_shared", time.Hour)
	userCfg := DefaultConfigForScope("user")
	userCfg.Store = NewMemoryStore()
	userCfg.Sessions = store
	userCfg.Google = &GoogleConfig{ClientID: "id", ClientSecret: "secret"}
	adminCfg := DefaultConfigForScope("admin")
	adminCfg.Store = NewMemoryStore()
	adminCfg.Sessions = store
	adminCfg.Google = &GoogleConfig{ClientID: "id", ClientSecret: "secret"}
	user, err := New(userCfg)
	if err != nil {
		t.Fatal(err)
	}
	admin, err := New(adminCfg)
	if err != nil {
		t.Fatal(err)
	}
	profile := GoogleProfile{Subject: "google-ada", Email: "ada@example.com", EmailVerified: true}
	user.google = fakeGoogle{profile: profile}
	admin.google = fakeGoogle{profile: profile}

	sess := loadSession(t, store, nil)
	userURL, err := user.GoogleStart(sess)
	if err != nil {
		t.Fatal(err)
	}
	adminURL, err := admin.GoogleStart(sess)
	if err != nil {
		t.Fatal(err)
	}
	parseState := func(raw string) string {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		state := u.Query().Get("state")
		if state == "" {
			t.Fatalf("no state in %q", raw)
		}
		return state
	}
	userState := parseState(userURL)
	adminState := parseState(adminURL)
	if userState == adminState {
		t.Fatal("user and admin OAuth state values are identical")
	}
	if sess.Get(sessionOAuthState) == "" || sess.Get(sessionOAuthState+".admin") == "" {
		t.Fatalf("OAuth state keys collided: %v", sess.data)
	}

	userSign, err := user.GoogleCallback(ctx, "code", userState, "", sess)
	if err != nil || userSign == nil {
		t.Fatalf("user Google callback: %+v, %v", userSign, err)
	}
	if got, err := user.CurrentUser(ctx, sess); err != nil || got == nil {
		t.Fatalf("user Google sign-in missing: %+v, %v", got, err)
	}
	if got, err := admin.CurrentUser(ctx, sess); err != nil || got != nil {
		t.Fatalf("user Google callback signed in admin: %+v, %v", got, err)
	}
	if sess.Get(sessionOAuthState) != "" {
		t.Fatal("user OAuth state was not consumed")
	}
	if sess.Get(sessionOAuthState+".admin") == "" {
		t.Fatal("user Google callback consumed the admin OAuth state")
	}

	adminSign, err := admin.GoogleCallback(ctx, "code", adminState, "", sess)
	if err != nil || adminSign == nil {
		t.Fatalf("admin Google callback after user callback: %+v, %v", adminSign, err)
	}
	if got, err := admin.CurrentUser(ctx, sess); err != nil || got == nil {
		t.Fatalf("admin Google sign-in missing: %+v, %v", got, err)
	}
	if got := readScopeEnvelope(sess).Scopes; len(got) != 2 {
		t.Fatalf("envelope scopes after both Google sign-ins = %v", got)
	}
}

func TestScopedMailLinksAndResetIsolation(t *testing.T) {
	f := newScopedFixture(t, true)
	ctx := context.Background()
	const password = "correct horse battery staple"
	if _, err := f.user.Register(ctx, "ada@example.com", password, password); err != nil {
		t.Fatal(err)
	}
	if _, err := f.admin.Register(ctx, "ada@example.com", password, password); err != nil {
		t.Fatal(err)
	}

	if err := f.user.RequestPasswordReset(ctx, "ada@example.com"); err != nil {
		t.Fatal(err)
	}
	userMail, ok := f.userMailer.Last(PurposeReset)
	if !ok {
		t.Fatal("no user reset mail")
	}
	if !strings.Contains(userMail.Body, "http://example.test/auth/password/reset?token=") ||
		strings.Contains(userMail.Body, "/admin/auth/") {
		t.Fatalf("user reset mail link uses the wrong prefix: %q", userMail.Body)
	}
	if err := f.admin.RequestPasswordReset(ctx, "ada@example.com"); err != nil {
		t.Fatal(err)
	}
	adminMail, ok := f.adminMailer.Last(PurposeReset)
	if !ok {
		t.Fatal("no admin reset mail")
	}
	if !strings.Contains(adminMail.Body, "http://example.test/admin/auth/password/reset?token=") {
		t.Fatalf("admin reset mail link lacks the scope prefix: %q", adminMail.Body)
	}
	if err := f.admin.RequestMagicLink(ctx, "ada@example.com"); err != nil {
		t.Fatal(err)
	}
	adminMagic, ok := f.adminMailer.Last(PurposeMagic)
	if !ok {
		t.Fatal("no admin magic mail")
	}
	if !strings.Contains(adminMagic.Body, "http://example.test/admin/auth/magic?token=") {
		t.Fatalf("admin magic mail link lacks the scope prefix: %q", adminMagic.Body)
	}

	// A user reset token is invalid in the admin scope and does not consume
	// the admin scope's own reset token.
	const userNewPassword = "a brand new user scope password"
	if _, err := f.admin.ResetPassword(ctx, mailToken(t, userMail), userNewPassword, userNewPassword, nil); err == nil {
		t.Fatal("user reset token worked in the admin scope")
	}
	const adminNewPassword = "a brand new admin scope password"
	if _, err := f.admin.ResetPassword(ctx, mailToken(t, adminMail), adminNewPassword, adminNewPassword, nil); err != nil {
		t.Fatalf("admin reset token failed after rejected user token: %v", err)
	}
	if _, err := f.admin.SignIn(ctx, "ada@example.com", adminNewPassword, false, "", loadSession(t, f.shared, nil)); err != nil {
		t.Fatalf("admin new password: %v", err)
	}
	if _, err := f.user.SignIn(ctx, "ada@example.com", password, false, "", loadSession(t, f.shared, nil)); err != nil {
		t.Fatalf("user password changed by an admin reset: %v", err)
	}
}

func TestScopedHTTPPrefixesAndCSRF(t *testing.T) {
	userCfg := DefaultConfigForScope("user")
	userCfg.BaseURL = "http://example.test"
	userCfg.Store = NewMemoryStore()
	userCfg.Mailer = NewMemoryMailer()
	adminCfg := DefaultConfigForScope("admin")
	adminCfg.BaseURL = "http://example.test"
	adminCfg.Store = NewMemoryStore()
	adminCfg.Mailer = NewMemoryMailer()
	registry, err := NewRegistry(userCfg, adminCfg)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(registry.Handler())
	defer server.Close()
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	get := func(path, accept string) (*http.Response, string) {
		req, _ := http.NewRequest(http.MethodGet, server.URL+path, nil)
		if accept == "json" {
			req.Header.Set("Accept", "application/json")
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp, body(t, resp)
	}
	post := func(path, csrf string, form url.Values) *http.Response {
		req, _ := http.NewRequest(http.MethodPost, server.URL+path, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if csrf != "" {
			req.Header.Set("X-CSRF-Token", csrf)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	resp, adminLogin := get("/admin/auth/login", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin login page = %d", resp.StatusCode)
	}
	if !strings.Contains(adminLogin, `action="/admin/auth/login"`) ||
		!strings.Contains(adminLogin, `href="/admin/auth/password/forgot"`) {
		t.Fatalf("admin login page has wrong scope links: %q", adminLogin)
	}
	if strings.Contains(adminLogin, `action="/auth/`) || strings.Contains(adminLogin, `href="/auth/`) {
		t.Fatalf("admin login page has a user-scope link: %q", adminLogin)
	}
	adminCSRF := csrfFrom(t, adminLogin)
	resp, userLogin := get("/auth/login", "")
	resp.Body.Close()
	userCSRF := csrfFrom(t, userLogin)
	if adminCSRF == userCSRF {
		t.Fatal("user and admin anonymous CSRF tokens are identical")
	}

	// A user-scope CSRF token is rejected on the admin mount.
	resp = post("/admin/auth/logout", userCSRF, url.Values{})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-scope CSRF logout = %d, want 403", resp.StatusCode)
	}
	resp.Body.Close()

	password := "correct horse battery staple"
	resp = post("/admin/auth/register", adminCSRF, url.Values{
		"authenticity_token": {adminCSRF}, "email": {"root@example.com"},
		"password": {password}, "password_confirmation": {password},
	})
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("admin register = %d: %s", resp.StatusCode, body(t, resp))
	}
	resp.Body.Close()
	_, adminAccount := get("/admin/auth/account", "")
	if !strings.Contains(adminAccount, `action="/admin/auth/logout"`) ||
		!strings.Contains(adminAccount, `href="/admin/auth/api-tokens"`) {
		t.Fatalf("admin account page has wrong scope links: %q", adminAccount)
	}

	// The same email registers independently in both scopes and both scopes
	// stay signed in in one browser.
	resp = post("/auth/register", userCSRF, url.Values{
		"authenticity_token": {userCSRF}, "email": {"root@example.com"},
		"password": {password}, "password_confirmation": {password},
	})
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("user register = %d: %s", resp.StatusCode, body(t, resp))
	}
	resp.Body.Close()
	_, userSession := get("/auth/session", "json")
	_, adminSession := get("/admin/auth/session", "json")
	if !strings.Contains(userSession, "root@example.com") || !strings.Contains(adminSession, "root@example.com") {
		t.Fatalf("sessions after dual registration: user=%s admin=%s", userSession, adminSession)
	}
	// Signing out of user leaves admin signed in.
	var userSessionBody, adminSessionBody struct {
		CSRF string `json:"csrf_token"`
	}
	if err := json.Unmarshal([]byte(userSession), &userSessionBody); err != nil || userSessionBody.CSRF == "" {
		t.Fatalf("user session CSRF token missing: %s (%v)", userSession, err)
	}
	if err := json.Unmarshal([]byte(adminSession), &adminSessionBody); err != nil || adminSessionBody.CSRF == "" {
		t.Fatalf("admin session CSRF token missing: %s (%v)", adminSession, err)
	}
	if userSessionBody.CSRF == adminSessionBody.CSRF {
		t.Fatal("user and admin sessions share a CSRF token")
	}
	resp = post("/auth/logout", "", url.Values{"authenticity_token": {userSessionBody.CSRF}})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("user logout = %d", resp.StatusCode)
	}
	resp.Body.Close()
	_, userAfter := get("/auth/session", "json")
	_, adminAfter := get("/admin/auth/session", "json")
	if !strings.Contains(userAfter, `"user":null`) {
		t.Fatalf("user still signed in after logout: %s", userAfter)
	}
	if !strings.Contains(adminAfter, "root@example.com") {
		t.Fatalf("admin signed out with user: %s", adminAfter)
	}
}

func newScopedThrottleFixture(t *testing.T, attempts int) scopedFixture {
	t.Helper()
	shared := NewSessionStore("_shared", time.Hour)
	userMailer := NewMemoryMailer()
	adminMailer := NewMemoryMailer()
	userCfg := DefaultConfigForScope("user")
	userCfg.BaseURL = "http://example.test"
	userCfg.Store = NewMemoryStore()
	userCfg.Mailer = userMailer
	userCfg.Sessions = shared
	userCfg.ThrottleAttempts = attempts
	userCfg.ThrottleWindow = time.Minute
	adminCfg := DefaultConfigForScope("admin")
	adminCfg.BaseURL = "http://example.test"
	adminCfg.Store = NewMemoryStore()
	adminCfg.Mailer = adminMailer
	adminCfg.Sessions = shared
	adminCfg.ThrottleAttempts = attempts
	adminCfg.ThrottleWindow = time.Minute
	user, err := New(userCfg)
	if err != nil {
		t.Fatal(err)
	}
	admin, err := New(adminCfg)
	if err != nil {
		t.Fatal(err)
	}
	return scopedFixture{shared: shared, user: user, admin: admin, userMailer: userMailer, adminMailer: adminMailer}
}

// TestScopedThrottleAccountBudgetsAreSeparate proves that the same email in
// two scopes has separate account counters and that one scope's success does
// not clear the other scope's cool-down.
func TestScopedThrottleAccountBudgetsAreSeparate(t *testing.T) {
	f := newScopedThrottleFixture(t, 2)
	ctx := context.Background()
	const email = "ada@example.com"
	const userIP = "203.0.113.20"
	const adminIP = "203.0.113.21"
	for _, a := range []*Auth{f.user, f.admin} {
		if _, err := a.Register(ctx, email, benchPassword, benchPassword); err != nil {
			t.Fatal(err)
		}
	}

	// Two wrong user attempts exhaust only the user scope's account budget.
	for i := 0; i < 2; i++ {
		_, err := f.user.SignIn(ctx, email, "wrong-password", false, userIP, serviceSession(f.user))
		requireAuthStatus(t, err, http.StatusUnauthorized)
	}
	_, err := f.user.SignIn(ctx, email, "wrong-password", false, userIP, serviceSession(f.user))
	requireAuthStatus(t, err, http.StatusTooManyRequests)

	// The admin account with the same email still has its own budget.
	if _, err := f.admin.SignIn(ctx, email, benchPassword, false, adminIP, serviceSession(f.admin)); err != nil {
		t.Fatalf("admin sign-in blocked by the user scope throttle: %v", err)
	}
	_, err = f.admin.SignIn(ctx, email, "wrong-password", false, adminIP, serviceSession(f.admin))
	requireAuthStatus(t, err, http.StatusUnauthorized)
	if _, err := f.admin.SignIn(ctx, email, benchPassword, false, adminIP, serviceSession(f.admin)); err != nil {
		t.Fatalf("admin account budget did not reset after its own success: %v", err)
	}

	// The admin success must not clear the user scope's throttle.
	_, err = f.user.SignIn(ctx, email, benchPassword, false, userIP, serviceSession(f.user))
	requireAuthStatus(t, err, http.StatusTooManyRequests)
}

// TestScopedThrottleIPBudgetIsPerMount records the agreed IP-budget
// behavior shared with Rust: each Auth service (each scope mount) owns one
// throttle map, so a client's IP budget is separate per mount. A deployment
// that needs one shared IP budget across mounts adds an edge limiter.
func TestScopedThrottleIPBudgetIsPerMount(t *testing.T) {
	f := newScopedThrottleFixture(t, 2)
	ctx := context.Background()
	const ip = "198.51.100.50"

	// The user mount allows 4 x 2 = 8 attempts from one IP across addresses.
	for i := 0; i < 8; i++ {
		_, err := f.user.SignIn(ctx, fmt.Sprintf("user-spray-%d@example.com", i), "wrong-password", false, ip, serviceSession(f.user))
		requireAuthStatus(t, err, http.StatusUnauthorized)
	}
	_, err := f.user.SignIn(ctx, "user-spray-8@example.com", "wrong-password", false, ip, serviceSession(f.user))
	requireAuthStatus(t, err, http.StatusTooManyRequests)

	// The admin mount has its own map, so the same IP still gets its first
	// attempt there; the user mount stays blocked.
	_, err = f.admin.SignIn(ctx, "admin-spray@example.com", "wrong-password", false, ip, serviceSession(f.admin))
	requireAuthStatus(t, err, http.StatusUnauthorized)
	_, err = f.user.SignIn(ctx, "user-spray-9@example.com", "wrong-password", false, ip, serviceSession(f.user))
	requireAuthStatus(t, err, http.StatusTooManyRequests)
}

func TestDefaultConfigMatchesRustParity(t *testing.T) {
	def := DefaultConfig()
	if def.MinPasswordLength != 15 || def.MaxPasswordLength != 128 {
		t.Fatalf("password bounds = %d..%d, want 15..128", def.MinPasswordLength, def.MaxPasswordLength)
	}
	if def.Timeout != 30*time.Minute || def.RememberFor != 30*24*time.Hour {
		t.Fatalf("session policy = timeout %s remember %s", def.Timeout, def.RememberFor)
	}
	if def.MaxAttempts != 5 || def.ThrottleAttempts != 10 || def.ThrottleWindow != 5*time.Minute {
		t.Fatalf("throttle policy = attempts %d max %d window %s", def.ThrottleAttempts, def.MaxAttempts, def.ThrottleWindow)
	}
	if def.TOTP.Period != 30*time.Second || def.TOTP.Skew != 1 || def.TOTP.Digits != 6 ||
		def.TOTP.RecoveryCodes != 10 || def.TOTP.ChallengeTTL != 5*time.Minute {
		t.Fatalf("TOTP defaults = %+v", def.TOTP)
	}
	a, err := New(Config{})
	if err != nil {
		t.Fatal(err)
	}
	if cfg := a.Config(); cfg.Scope != DefaultScope || cfg.PathPrefix != "/auth" || cfg.TablePrefix != "" {
		t.Fatalf("resolved default scope config = scope %q prefix %q table %q", cfg.Scope, cfg.PathPrefix, cfg.TablePrefix)
	}
	if got := a.Sessions().CookieName; got != "_iron_session" {
		t.Fatalf("default session cookie = %q", got)
	}
}
