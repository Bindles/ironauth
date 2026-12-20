// Package auth is a small, batteries-included Devise-style authentication
// layer for net/http. It has no framework dependency: mount Handler under a
// path prefix, or call the service directly from your own handlers.
package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

// Common failures returned by a Store.
var (
	ErrNotFound = errors.New("auth: not found")
	ErrConflict = errors.New("auth: conflict")
)

// Config is the complete policy for an Auth. Zero values are replaced with
// safe defaults by New; the only required field is BaseURL in production.
type Config struct {
	AppName    string
	BaseURL    string
	PathPrefix string
	// Scope names the auth identity hosted by this service. The default is
	// "user", which keeps /auth and _iron_session. A named scope defaults to
	// PathPrefix /<scope>/auth, TablePrefix <scope>_ and the
	// _iron_auth_<scope>_session cookie.
	Scope string
	// TablePrefix prefixes every table and index owned by this scope in a SQL
	// store. It is empty for the default user scope and <scope>_ for a named
	// scope unless the application sets it.
	TablePrefix string

	Confirmable               bool
	AllowUnconfirmedAccessFor time.Duration
	ResetWithin               time.Duration
	ConfirmationWithin        time.Duration
	UnlockIn                  time.Duration
	MagicWithin               time.Duration
	RememberFor               time.Duration
	Timeout                   time.Duration

	MaxAttempts        int
	MinPasswordLength  int
	MaxPasswordLength  int
	SecureCookies      bool
	ProtectFromForgery bool
	// TrustProxyHeaders makes the login throttle read X-Forwarded-For and
	// X-Real-IP. Both headers are client-controlled, so keep this false unless
	// a reverse proxy overwrites them. The default uses the socket peer.
	TrustProxyHeaders bool
	SignInAfterReset  bool
	AfterSignInPath   string
	AfterSignOutPath  string
	// ThrottleAttempts is the per-account login budget. A second budget for
	// the client address is four times wider, so a shared office address is
	// not punished like one account. Both use ThrottleWindow.
	ThrottleAttempts int
	ThrottleWindow   time.Duration

	// TOTP controls the optional authenticator-app second factor. Enrollment
	// is always available; a user enables it from the account page.
	TOTP TOTPConfig

	// Google enables one-click Google OAuth only when non-nil. The default is
	// nil: no OAuth routes, no provider dependency, no extra setup.
	Google   *GoogleConfig
	Store    Store
	Mailer   Mailer
	Sessions *SessionStore
	Now      func() time.Time
}

// DefaultConfig returns the simple password-only defaults. Google is nil.
func DefaultConfig() Config {
	return Config{
		AppName:                   "iron",
		BaseURL:                   "http://localhost:3000",
		PathPrefix:                "/auth",
		ResetWithin:               15 * time.Minute,
		ConfirmationWithin:        3 * 24 * time.Hour,
		UnlockIn:                  time.Hour,
		MagicWithin:               15 * time.Minute,
		RememberFor:               30 * 24 * time.Hour,
		Timeout:                   30 * time.Minute,
		MaxAttempts:               5,
		MinPasswordLength:         15,
		MaxPasswordLength:         128,
		ProtectFromForgery:        true,
		AfterSignInPath:           "/",
		AfterSignOutPath:          "", // New derives it from PathPrefix.
		ThrottleAttempts:          10,
		ThrottleWindow:            5 * time.Minute,
		AllowUnconfirmedAccessFor: 0,
		TOTP: TOTPConfig{
			Period:        30 * time.Second,
			Skew:          1,
			Digits:        6,
			RecoveryCodes: 10,
			ChallengeTTL:  5 * time.Minute,
		},
	}
}

// TOTPConfig controls authenticator-app two-factor authentication. The
// issuer defaults to AppName; the other zero values are filled by New.
type TOTPConfig struct {
	Issuer        string
	Period        time.Duration
	Skew          int
	Digits        int
	RecoveryCodes int
	ChallengeTTL  time.Duration
}

// GoogleConfig is an OAuth 2.0 client for Google. Create a free OAuth client
// in Google Cloud Console; see README.md and the setup brief in this directory.
type GoogleConfig struct {
	ClientID     string
	ClientSecret string
	// RedirectURL is the public callback URL registered with Google. When
	// empty it is derived from BaseURL and PathPrefix.
	RedirectURL string
}

func (g GoogleConfig) String() string {
	return fmt.Sprintf("GoogleConfig{ClientID:%q, ClientSecret:[redacted]}", g.ClientID)
}

// User is the persisted account row. PasswordHash is never exposed by the
// public API; PublicUser is the safe view.
type User struct {
	ID              int64
	Email           string
	PasswordHash    string `json:"-"`
	ConfirmedAt     time.Time
	FailedAttempts  int
	LockedAt        time.Time
	SignInCount     int
	CurrentSignInAt time.Time
	LastSignInAt    time.Time
	CurrentSignInIP string
	LastSignInIP    string
	SessionVersion  int
	OAuthProvider   string
	OAuthSubject    string `json:"-"`
	TOTPSecret      string `json:"-"`
	TOTPEnabledAt   time.Time
	// TOTPLastUsedStep is the last accepted TOTP time step. It is reset to
	// zero on enrollment and disable, and advanced only by ConsumeTOTPStep.
	TOTPLastUsedStep int64 `json:"-"`
	// TOTPRecoveryHashes is a newline-separated list of SHA-256 digests.
	// The plaintext codes are shown once, when they are generated.
	TOTPRecoveryHashes string `json:"-"`
	CreatedAt          time.Time
	UpdatedAt          time.Time
}

// PublicUser is the JSON-safe account view. It deliberately has no password
// hash, OAuth subject or session version.
type PublicUser struct {
	ID                int64     `json:"id"`
	Email             string    `json:"email"`
	Confirmed         bool      `json:"confirmed"`
	GoogleConnected   bool      `json:"google_connected"`
	PasswordSet       bool      `json:"password_set"`
	TOTPEnabled       bool      `json:"totp_enabled"`
	TOTPRecoveryCodes int       `json:"totp_recovery_codes"`
	Locked            bool      `json:"locked"`
	CreatedAt         time.Time `json:"created_at"`
	SignInCount       int       `json:"sign_in_count"`
	CurrentSignInAt   time.Time `json:"current_sign_in_at"`
	CurrentSignInIP   string    `json:"current_sign_in_ip"`
	LastSignInAt      time.Time `json:"last_sign_in_at"`
	LastSignInIP      string    `json:"last_sign_in_ip"`
}

func (u *User) public() PublicUser {
	return PublicUser{
		ID: u.ID, Email: u.Email, Confirmed: !u.ConfirmedAt.IsZero(),
		GoogleConnected:   u.OAuthProvider == "google" && u.OAuthSubject != "",
		PasswordSet:       u.PasswordHash != "",
		TOTPEnabled:       !u.TOTPEnabledAt.IsZero(),
		TOTPRecoveryCodes: len(recoveryHashes(u.TOTPRecoveryHashes)),
		Locked:            !u.LockedAt.IsZero(), CreatedAt: u.CreatedAt,
		SignInCount: u.SignInCount, CurrentSignInAt: u.CurrentSignInAt,
		CurrentSignInIP: u.CurrentSignInIP, LastSignInAt: u.LastSignInAt,
		LastSignInIP: u.LastSignInIP,
	}
}

// Token is one hashed, purpose-scoped one-time token.
type Token struct {
	ID        int64
	UserID    int64
	Purpose   string
	Digest    string
	ExpiresAt time.Time
}

const (
	PurposeReset        = "reset_password"
	PurposeConfirmation = "confirmation"
	PurposeUnlock       = "unlock"
	PurposeMagic        = "magic_link"
	PurposeRemember     = "remember"
)

// APIToken is one hashed bearer token for a non-browser client. The store
// keeps only the SHA-256 digest; the raw value is shown once, at issue time.
// LastUsedAt is zero until the token first authenticates a request.
type APIToken struct {
	ID         int64
	UserID     int64
	Name       string
	Digest     string
	ExpiresAt  time.Time
	LastUsedAt time.Time
	CreatedAt  time.Time
	UpdatedAt  time.Time
}

// IssuedAPIToken is the result of issuing a token: the stored row and the raw
// bearer value. Show Raw once; it cannot be recovered.
type IssuedAPIToken struct {
	Token APIToken
	Raw   string
}

// Store is the persistence seam. MemoryStore is included; a SQL adapter only
// has to implement this interface. ConsumeToken must atomically look up and
// delete so a reset link cannot be replayed by two concurrent requests.
type Store interface {
	CreateUser(context.Context, *User) error
	UpdateUser(context.Context, *User) error
	// UpdateUserFields applies only the named columns, so a concurrent
	// password reset or sign-in counter is not overwritten. Field names are
	// the snake_case user columns (email, password_hash, failed_attempts,
	// locked_at, session_version, confirmed_at, sign-in tracking, oauth_*,
	// totp_secret, totp_enabled_at, totp_recovery_hashes,
	// totp_last_used_step). Only BeginTOTP and DisableTOTP reset
	// totp_last_used_step to zero; ConsumeTOTPStep is the only step advance.
	UpdateUserFields(context.Context, int64, map[string]any) error
	// SetPassword applies the named password columns and revokes the account's
	// remember and API tokens as one operation. A store that can transact must
	// do both writes together, so a failed revoke cannot leave a live token.
	SetPassword(context.Context, int64, map[string]any) error
	UserByID(context.Context, int64) (*User, error)
	UserByEmail(context.Context, string) (*User, error)
	// UserByOAuthSubject finds a linked provider identity by its stable
	// subject id, independent of the address the provider currently reports.
	UserByOAuthSubject(context.Context, string, string) (*User, error)
	// ConsumeTOTPStep records a TOTP time step only when step is greater than
	// the stored totp_last_used_step. It returns false without an error when
	// the step was already spent or the user does not exist. A SQL store must
	// do the compare-and-set in one statement (for example UPDATE ... WHERE
	// id = $2 AND totp_last_used_step < $1) so concurrent replays have one
	// winner. A whole-row UpdateUser must not lower totp_last_used_step.
	ConsumeTOTPStep(context.Context, int64, int64) (bool, error)

	CreateToken(context.Context, *Token) error
	Token(context.Context, string, string) (*Token, error)
	// ConsumeToken atomically looks up and deletes the token. It returns
	// ErrNotFound when the digest/purpose pair is unknown.
	ConsumeToken(context.Context, string, string) (*Token, error)
	DeleteToken(context.Context, string) error
	DeleteTokens(context.Context, int64, string) error

	// CreateAPIToken stores a new API token and assigns its ID. The digest
	// must be unique, and an empty digest is a conflict.
	CreateAPIToken(context.Context, *APIToken) error
	// APIToken finds a token by its SHA-256 digest.
	APIToken(context.Context, string) (*APIToken, error)
	// TouchAPIToken records a successful use of a token.
	TouchAPIToken(context.Context, int64, time.Time) error
	// DeleteAPIToken revokes one token owned by the account and reports
	// whether it existed. A token of another account must not be removed.
	DeleteAPIToken(context.Context, int64, int64) (bool, error)
	// ListAPITokens returns every token for one account, oldest first. The
	// returned rows are copies; the caller must not be able to mutate storage.
	ListAPITokens(context.Context, int64) ([]APIToken, error)
}

// TOTPRecoveryConsumer is an optional Store extension. ConsumeTOTPRecoveryCode
// atomically removes one SHA-256 recovery-code digest from the account and
// reports whether it was present. MemoryStore implements it. A Store that can
// serve concurrent requests should implement it too; without it, recovery-code
// use falls back to a read-then-write and two requests can spend one code.
type TOTPRecoveryConsumer interface {
	ConsumeTOTPRecoveryCode(context.Context, int64, string) (bool, error)
}

// MemoryStore is a concurrency-safe in-memory Store for tests, examples and
// prototypes. Production applications should provide a durable adapter.
type MemoryStore struct {
	mu        sync.Mutex
	users     map[int64]*User
	byMail    map[string]int64
	tokens    map[string]*Token
	apiTokens map[int64]*APIToken
	nextID    int64
}

// NewMemoryStore returns an empty store. Values are copied on every boundary,
// so a caller cannot mutate a stored row by holding a pointer.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		users:     map[int64]*User{},
		byMail:    map[string]int64{},
		tokens:    map[string]*Token{},
		apiTokens: map[int64]*APIToken{},
	}
}

func cloneUser(u *User) *User { v := *u; return &v }

func (s *MemoryStore) CreateUser(_ context.Context, u *User) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.byMail[u.Email]; ok {
		return ErrConflict
	}
	if s.oauthSubjectTaken(u.OAuthProvider, u.OAuthSubject, 0) {
		return ErrConflict
	}
	s.nextID++
	u.ID = s.nextID
	now := time.Now().UTC()
	if u.CreatedAt.IsZero() {
		u.CreatedAt = now
	}
	u.UpdatedAt = now
	s.users[u.ID] = cloneUser(u)
	s.byMail[u.Email] = u.ID
	return nil
}

func (s *MemoryStore) UpdateUser(_ context.Context, u *User) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	old, ok := s.users[u.ID]
	if !ok {
		return ErrNotFound
	}
	if owner, exists := s.byMail[u.Email]; exists && owner != u.ID {
		return ErrConflict
	}
	if s.oauthSubjectTaken(u.OAuthProvider, u.OAuthSubject, u.ID) {
		return ErrConflict
	}
	u.UpdatedAt = time.Now().UTC()
	if old.TOTPLastUsedStep > u.TOTPLastUsedStep {
		u.TOTPLastUsedStep = old.TOTPLastUsedStep
	}
	s.users[u.ID] = cloneUser(u)
	if old.Email != u.Email {
		delete(s.byMail, old.Email)
	}
	s.byMail[u.Email] = u.ID
	return nil
}

func (s *MemoryStore) UpdateUserFields(_ context.Context, id int64, fields map[string]any) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.updateUserFieldsLocked(id, fields)
}

// updateUserFieldsLocked applies a field-only update. The caller holds s.mu.
func (s *MemoryStore) updateUserFieldsLocked(id int64, fields map[string]any) error {
	old, ok := s.users[id]
	if !ok {
		return ErrNotFound
	}
	u := cloneUser(old)
	for key, value := range fields {
		switch key {
		case "email", "password_hash", "current_sign_in_ip", "last_sign_in_ip", "oauth_provider", "oauth_subject", "totp_secret", "totp_recovery_hashes":
			text, ok := value.(string)
			if !ok {
				return fmt.Errorf("auth: %s must be a string", key)
			}
			switch key {
			case "email":
				u.Email = text
			case "password_hash":
				u.PasswordHash = text
			case "current_sign_in_ip":
				u.CurrentSignInIP = text
			case "last_sign_in_ip":
				u.LastSignInIP = text
			case "oauth_provider":
				u.OAuthProvider = text
			case "oauth_subject":
				u.OAuthSubject = text
			case "totp_secret":
				u.TOTPSecret = text
			case "totp_recovery_hashes":
				u.TOTPRecoveryHashes = text
			}
		case "failed_attempts", "sign_in_count", "session_version":
			number, ok := value.(int)
			if !ok {
				return fmt.Errorf("auth: %s must be an int", key)
			}
			switch key {
			case "failed_attempts":
				u.FailedAttempts = number
			case "sign_in_count":
				u.SignInCount = number
			case "session_version":
				u.SessionVersion = number
			}
		case "totp_last_used_step":
			number, ok := value.(int64)
			if !ok {
				return fmt.Errorf("auth: %s must be an int64", key)
			}
			u.TOTPLastUsedStep = number
		case "confirmed_at", "locked_at", "current_sign_in_at", "last_sign_in_at", "totp_enabled_at":
			stamp, ok := value.(time.Time)
			if !ok {
				return fmt.Errorf("auth: %s must be a time.Time", key)
			}
			switch key {
			case "confirmed_at":
				u.ConfirmedAt = stamp
			case "locked_at":
				u.LockedAt = stamp
			case "current_sign_in_at":
				u.CurrentSignInAt = stamp
			case "last_sign_in_at":
				u.LastSignInAt = stamp
			case "totp_enabled_at":
				u.TOTPEnabledAt = stamp
			}
		default:
			return fmt.Errorf("auth: unknown user field %q", key)
		}
	}
	if owner, exists := s.byMail[u.Email]; exists && owner != id {
		return ErrConflict
	}
	if s.oauthSubjectTaken(u.OAuthProvider, u.OAuthSubject, id) {
		return ErrConflict
	}
	u.UpdatedAt = time.Now().UTC()
	s.users[id] = u
	if old.Email != u.Email {
		delete(s.byMail, old.Email)
	}
	s.byMail[u.Email] = id
	return nil
}

func (s *MemoryStore) SetPassword(_ context.Context, id int64, fields map[string]any) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.updateUserFieldsLocked(id, fields); err != nil {
		return err
	}
	for digest, t := range s.tokens {
		if t.UserID == id && t.Purpose == PurposeRemember {
			delete(s.tokens, digest)
		}
	}
	for tokenID, t := range s.apiTokens {
		if t.UserID == id {
			delete(s.apiTokens, tokenID)
		}
	}
	return nil
}

// ConsumeTOTPRecoveryCode removes one digest under the store lock, so two
// concurrent attempts with the same recovery code cannot both succeed.
func (s *MemoryStore) ConsumeTOTPRecoveryCode(_ context.Context, id int64, digest string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.users[id]
	if !ok {
		return false, ErrNotFound
	}
	hashes := recoveryHashes(u.TOTPRecoveryHashes)
	remaining := make([]string, 0, len(hashes))
	matched := false
	for _, hash := range hashes {
		if !matched && subtle.ConstantTimeCompare([]byte(hash), []byte(digest)) == 1 {
			matched = true
			continue
		}
		remaining = append(remaining, hash)
	}
	if !matched {
		return false, nil
	}
	u.TOTPRecoveryHashes = strings.Join(remaining, "\n")
	u.UpdatedAt = time.Now().UTC()
	return true, nil
}

// ConsumeTOTPStep advances the one-use step guard under the store lock.
func (s *MemoryStore) ConsumeTOTPStep(_ context.Context, id, step int64) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.users[id]
	if !ok {
		return false, nil
	}
	if u.TOTPLastUsedStep >= step {
		return false, nil
	}
	u.TOTPLastUsedStep = step
	u.UpdatedAt = time.Now().UTC()
	return true, nil
}

func (s *MemoryStore) oauthSubjectTaken(provider, subject string, exceptID int64) bool {
	if provider == "" || subject == "" {
		return false
	}
	for id, u := range s.users {
		if id != exceptID && u.OAuthProvider == provider && u.OAuthSubject == subject {
			return true
		}
	}
	return false
}

func (s *MemoryStore) UserByID(_ context.Context, id int64) (*User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.users[id]
	if !ok {
		return nil, ErrNotFound
	}
	return cloneUser(u), nil
}

func (s *MemoryStore) UserByEmail(_ context.Context, email string) (*User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id, ok := s.byMail[email]
	if !ok {
		return nil, ErrNotFound
	}
	return cloneUser(s.users[id]), nil
}

func (s *MemoryStore) UserByOAuthSubject(_ context.Context, provider, subject string) (*User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, u := range s.users {
		if u.OAuthProvider == provider && u.OAuthSubject == subject {
			return cloneUser(u), nil
		}
	}
	return nil, ErrNotFound
}

func (s *MemoryStore) CreateToken(_ context.Context, t *Token) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nextID++
	t.ID = s.nextID
	token := *t
	s.tokens[t.Digest] = &token
	return nil
}

func (s *MemoryStore) Token(_ context.Context, digest, purpose string) (*Token, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.tokens[digest]
	if !ok || t.Purpose != purpose {
		return nil, ErrNotFound
	}
	token := *t
	return &token, nil
}

func (s *MemoryStore) ConsumeToken(_ context.Context, digest, purpose string) (*Token, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.tokens[digest]
	if !ok || t.Purpose != purpose {
		return nil, ErrNotFound
	}
	delete(s.tokens, digest)
	token := *t
	return &token, nil
}

func (s *MemoryStore) DeleteToken(_ context.Context, digest string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.tokens, digest)
	return nil
}

func (s *MemoryStore) DeleteTokens(_ context.Context, userID int64, purpose string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for digest, t := range s.tokens {
		if t.UserID == userID && t.Purpose == purpose {
			delete(s.tokens, digest)
		}
	}
	return nil
}

func (s *MemoryStore) CreateAPIToken(_ context.Context, t *APIToken) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if t.Digest == "" {
		return ErrConflict
	}
	for _, existing := range s.apiTokens {
		if existing.Digest == t.Digest {
			return ErrConflict
		}
	}
	s.nextID++
	t.ID = s.nextID
	now := time.Now().UTC()
	if t.CreatedAt.IsZero() {
		t.CreatedAt = now
	}
	if t.UpdatedAt.IsZero() {
		t.UpdatedAt = now
	}
	token := *t
	s.apiTokens[t.ID] = &token
	return nil
}

func (s *MemoryStore) APIToken(_ context.Context, digest string) (*APIToken, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, t := range s.apiTokens {
		if t.Digest == digest {
			token := *t
			return &token, nil
		}
	}
	return nil, ErrNotFound
}

func (s *MemoryStore) TouchAPIToken(_ context.Context, id int64, usedAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.apiTokens[id]
	if !ok {
		return ErrNotFound
	}
	t.LastUsedAt = usedAt
	t.UpdatedAt = usedAt
	return nil
}

func (s *MemoryStore) DeleteAPIToken(_ context.Context, userID, id int64) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.apiTokens[id]
	if !ok || t.UserID != userID {
		return false, nil
	}
	delete(s.apiTokens, id)
	return true, nil
}

func (s *MemoryStore) ListAPITokens(_ context.Context, userID int64) ([]APIToken, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	tokens := make([]APIToken, 0)
	for _, t := range s.apiTokens {
		if t.UserID == userID {
			tokens = append(tokens, *t)
		}
	}
	sort.Slice(tokens, func(i, j int) bool { return tokens[i].ID < tokens[j].ID })
	return tokens, nil
}

// Email is one outbound message. The body contains a one-time link.
type Email struct {
	To      string
	Subject string
	Body    string
	Purpose string
}

// Mailer is the delivery seam. MemoryMailer is included for tests and local
// development; a production app should plug in its own provider.
type Mailer interface {
	Deliver(context.Context, Email) error
}

// MemoryMailer records messages in memory and never sends them.
type MemoryMailer struct {
	mu       sync.Mutex
	messages []Email
}

// NewMemoryMailer returns a mailer that records every message in memory.
func NewMemoryMailer() *MemoryMailer { return &MemoryMailer{} }

// Deliver records a message. It never sends it.
func (m *MemoryMailer) Deliver(_ context.Context, e Email) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.messages = append(m.messages, e)
	return nil
}

// Messages returns a copy of every recorded message, oldest first.
func (m *MemoryMailer) Messages() []Email {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Email, len(m.messages))
	copy(out, m.messages)
	return out
}

// Last returns the most recent message for a purpose, such as PurposeReset.
func (m *MemoryMailer) Last(purpose string) (Email, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := len(m.messages) - 1; i >= 0; i-- {
		if m.messages[i].Purpose == purpose {
			return m.messages[i], true
		}
	}
	return Email{}, false
}

type noopMailer struct{}

func (noopMailer) Deliver(context.Context, Email) error { return nil }

// Error is a user-facing auth failure. Internal is never rendered.
type Error struct {
	Status   int
	Message  string
	Fields   map[string]string
	Internal error
}

// Error returns the user-facing message. Internal cause text is appended for
// logs, but that text is never rendered by the HTML or JSON adapters.
func (e *Error) Error() string {
	if e.Internal != nil {
		return e.Message + ": " + e.Internal.Error()
	}
	return e.Message
}

// Unwrap exposes the internal cause to errors.Is and errors.As.
func (e *Error) Unwrap() error { return e.Internal }

func invalidCredentials() *Error {
	return &Error{Status: 401, Message: "Invalid email or password."}
}

func fieldError(field, message string) *Error {
	return &Error{Status: 422, Message: "Check the form.", Fields: map[string]string{field: message}}
}

func internalError(err error) *Error {
	return &Error{Status: 500, Message: "Authentication is temporarily unavailable.", Internal: err}
}

func invalidToken() *Error {
	return &Error{Status: 422, Message: "That link is invalid or has expired.", Fields: map[string]string{"token": "is invalid or has expired"}}
}

func throttled() *Error {
	return &Error{Status: 429, Message: "Too many attempts. Try again in a few minutes."}
}

func lockedError() *Error {
	// Generic on purpose: a 429 here but not for an unknown email would make
	// account lockout an account-existence oracle. Unlock mail still goes out.
	return &Error{Status: 401, Message: "Invalid email or password."}
}

func unconfirmedError() *Error {
	return &Error{Status: 401, Message: "Please confirm your email address before signing in."}
}

// NormalizeEmail trims and lowercases an address, matching Devise's downcase.
func NormalizeEmail(email string) string { return strings.ToLower(strings.TrimSpace(email)) }

// ValidEmail is deliberately conservative, not RFC 5322: one @, a dot in the
// domain, no whitespace and at most 254 bytes.
func ValidEmail(email string) bool {
	email = strings.TrimSpace(email)
	if len(email) > 254 || strings.ContainsAny(email, " \t\r\n") {
		return false
	}
	at := strings.IndexByte(email, '@')
	if at <= 0 || at != strings.LastIndexByte(email, '@') || at == len(email)-1 {
		return false
	}
	return strings.Contains(email[at+1:], ".") && !strings.HasPrefix(email[at+1:], ".") && !strings.HasSuffix(email[at+1:], ".")
}

func urlEncode(v string) string { return url.QueryEscape(v) }

func randomToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func digestToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func constantTimeEqual(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
