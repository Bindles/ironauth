package auth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const maxTOTPAttempts = 5

var totpEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// GenerateTOTP returns the six-digit code for a base32 secret at a time. It is
// useful for provisioning tests and for a CLI that prints the next code.
func GenerateTOTP(secret string, at time.Time) (string, error) {
	key, err := decodeTOTPSecret(secret)
	if err != nil {
		return "", err
	}
	return hotp(key, uint64(at.Unix()/30), 6), nil
}

// VerifyTOTP checks a six-digit code with a one-step window.
func VerifyTOTP(secret, code string, at time.Time) bool {
	key, err := decodeTOTPSecret(secret)
	if err != nil {
		return false
	}
	return matchesTOTP(key, code, uint64(at.Unix()/30), 6, 1)
}

func (a *Auth) verifyTOTP(secret, code string, at time.Time) bool {
	_, ok := a.verifyTOTPStep(secret, code, at)
	return ok
}

func (a *Auth) verifyTOTPStep(secret, code string, at time.Time) (int64, bool) {
	key, err := decodeTOTPSecret(secret)
	if err != nil {
		return 0, false
	}
	period := int64(a.cfg.TOTP.Period / time.Second)
	if period < 1 {
		period = 30
	}
	step, ok := matchingTOTPStep(key, code, uint64(at.Unix()/period), a.cfg.TOTP.Digits, a.cfg.TOTP.Skew)
	if !ok || step > uint64(1<<63-1) {
		return 0, false
	}
	return int64(step), true
}

func matchingTOTPStep(key []byte, code string, counter uint64, digits, skew int) (uint64, bool) {
	code = strings.TrimSpace(code)
	if len(code) != digits {
		return 0, false
	}
	for _, c := range code {
		if c < '0' || c > '9' {
			return 0, false
		}
	}
	for offset := -skew; offset <= skew; offset++ {
		if offset < 0 && counter < uint64(-offset) {
			continue
		}
		candidate := hotp(key, counter+uint64(offset), digits)
		if subtle.ConstantTimeCompare([]byte(candidate), []byte(code)) == 1 {
			return counter + uint64(offset), true
		}
	}
	return 0, false
}

func matchesTOTP(key []byte, code string, counter uint64, digits, skew int) bool {
	_, ok := matchingTOTPStep(key, code, counter, digits, skew)
	return ok
}

// consumeTOTPOrRecovery accepts a fresh authenticator step or, when the value
// is not an authenticator code, an unused recovery code. A replayed
// authenticator code is refused and does not fall through to recovery codes.
func (a *Auth) consumeTOTPOrRecovery(ctx context.Context, u *User, code string, at time.Time) (bool, error) {
	if step, ok := a.verifyTOTPStep(u.TOTPSecret, code, at); ok {
		consumed, err := a.store.ConsumeTOTPStep(ctx, u.ID, step)
		if err != nil {
			return false, internalError(err)
		}
		return consumed, nil
	}
	return a.consumeTOTPRecovery(ctx, u, code)
}

func hotp(key []byte, counter uint64, digits int) string {
	var message [8]byte
	binary.BigEndian.PutUint64(message[:], counter)
	mac := hmac.New(sha1.New, key)
	_, _ = mac.Write(message[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	value := (uint32(sum[offset])&0x7f)<<24 |
		uint32(sum[offset+1])<<16 |
		uint32(sum[offset+2])<<8 |
		uint32(sum[offset+3])
	return fmt.Sprintf("%0*d", digits, value%totpModulus(digits))
}

func totpModulus(digits int) uint32 {
	mod := uint32(1)
	for i := 0; i < digits; i++ {
		mod *= 10
	}
	return mod
}

func decodeTOTPSecret(secret string) ([]byte, error) {
	clean := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(secret), " ", ""))
	clean = strings.TrimRight(clean, "=")
	if clean == "" {
		return nil, errors.New("auth: empty TOTP secret")
	}
	return totpEncoding.DecodeString(clean)
}

func randomTOTPSecret() (string, error) {
	b := make([]byte, 20)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return totpEncoding.EncodeToString(b), nil
}

// TOTPURL returns the otpauth:// URI for an authenticator app.
func (a *Auth) TOTPURL(account, secret string) string {
	label := url.PathEscape(a.cfg.TOTP.Issuer + ":" + account)
	q := url.Values{
		"secret":    {secret},
		"issuer":    {a.cfg.TOTP.Issuer},
		"algorithm": {"SHA1"},
		"digits":    {strconv.Itoa(a.cfg.TOTP.Digits)},
		"period":    {strconv.Itoa(int(a.cfg.TOTP.Period / time.Second))},
	}
	return "otpauth://totp/" + label + "?" + q.Encode()
}

// finishSignIn starts a session, or a short-lived second-factor challenge when
// the account has TOTP enabled. No authenticated session exists during the
// challenge.
func (a *Auth) finishSignIn(ctx context.Context, u *User, remember bool, ip string, sess *Session) (*SignIn, error) {
	if u.TOTPEnabledAt.IsZero() || sess == nil {
		return a.completeSignIn(ctx, u, remember, ip, sess)
	}
	if err := a.ensureCurrentCredentials(ctx, u); err != nil {
		return nil, err
	}
	a.startTOTPChallenge(u, remember, ip, sess)
	return &SignIn{User: u.public(), TOTPRequired: true}, nil
}

func (a *Auth) startTOTPChallenge(u *User, remember bool, ip string, sess *Session) {
	a.clearTOTPChallenge(sess)
	if err := a.clearScope(sess); err != nil {
		sess.Destroy()
	}
	sess.Regenerate()
	sess.Set(a.scopedSessionKey(sessionTOTPUserID), strconv.FormatInt(u.ID, 10))
	sess.Set(a.scopedSessionKey(sessionTOTPVersion), strconv.Itoa(u.SessionVersion))
	sess.Set(a.scopedSessionKey(sessionTOTPStarted), strconv.FormatInt(a.now().Unix(), 10))
	sess.Set(a.scopedSessionKey(sessionTOTPRemember), strconv.FormatBool(remember))
	sess.Set(a.scopedSessionKey(sessionTOTPIP), ip)
	sess.Set(a.scopedSessionKey(sessionTOTPAttempts), "0")
}

// SignInTOTP completes a pending password, magic-link or Google sign-in.
func (a *Auth) SignInTOTP(ctx context.Context, code, ip string, sess *Session) (*SignIn, error) {
	if sess == nil {
		return nil, totpChallengeExpired()
	}
	idText := sess.Get(a.scopedSessionKey(sessionTOTPUserID))
	startedText := sess.Get(a.scopedSessionKey(sessionTOTPStarted))
	version := sess.Get(a.scopedSessionKey(sessionTOTPVersion))
	remember := sess.Get(a.scopedSessionKey(sessionTOTPRemember)) == "true"
	if idText == "" || startedText == "" || version == "" {
		return nil, totpChallengeExpired()
	}
	started, err := strconv.ParseInt(startedText, 10, 64)
	if err != nil || a.now().Sub(time.Unix(started, 0)) > a.cfg.TOTP.ChallengeTTL {
		a.clearTOTPChallenge(sess)
		return nil, totpChallengeExpired()
	}
	if bound := sess.Get(a.scopedSessionKey(sessionTOTPIP)); bound != "" && bound != ip {
		a.clearTOTPChallenge(sess)
		return nil, totpChallengeExpired()
	}
	id, err := strconv.ParseInt(idText, 10, 64)
	if err != nil {
		a.clearTOTPChallenge(sess)
		return nil, totpChallengeExpired()
	}
	u, err := a.store.UserByID(ctx, id)
	if errors.Is(err, ErrNotFound) {
		a.clearTOTPChallenge(sess)
		return nil, totpChallengeExpired()
	}
	if err != nil {
		return nil, internalError(err)
	}
	if u.TOTPEnabledAt.IsZero() || strconv.Itoa(u.SessionVersion) != version {
		a.clearTOTPChallenge(sess)
		return nil, totpChallengeExpired()
	}
	if a.locked(u) {
		a.clearTOTPChallenge(sess)
		return nil, lockedError()
	}
	code = strings.TrimSpace(code)
	used, err := a.consumeTOTPOrRecovery(ctx, u, code, a.now())
	if err != nil {
		return nil, err
	}
	if used {
		signIn, err := a.completeSignIn(ctx, u, remember, ip, sess)
		if err != nil {
			return nil, err
		}
		a.clearTOTPChallenge(sess)
		return signIn, nil
	}
	attempts, _ := strconv.Atoi(sess.Get(a.scopedSessionKey(sessionTOTPAttempts)))
	attempts++
	if attempts >= maxTOTPAttempts {
		a.clearTOTPChallenge(sess)
		return nil, &Error{Status: 429, Message: "Too many codes. Sign in again."}
	}
	sess.Set(a.scopedSessionKey(sessionTOTPAttempts), strconv.Itoa(attempts))
	return nil, &Error{Status: 422, Message: "That code is not valid.", Fields: map[string]string{"code": "is not valid"}}
}

func (a *Auth) clearTOTPChallenge(sess *Session) {
	if sess == nil {
		return
	}
	for _, key := range []string{
		sessionTOTPUserID, sessionTOTPVersion, sessionTOTPStarted,
		sessionTOTPRemember, sessionTOTPIP, sessionTOTPAttempts,
	} {
		sess.Remove(a.scopedSessionKey(key))
	}
}

func totpChallengeExpired() *Error {
	return &Error{Status: 401, Message: "That sign-in attempt expired. Sign in again."}
}

// BeginTOTP creates a secret for the signed-in account. The secret is not
// active until ConfirmTOTP verifies a code from the authenticator app.
func (a *Auth) BeginTOTP(ctx context.Context, userID int64) (secret, uri string, err error) {
	u, err := a.store.UserByID(ctx, userID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return "", "", &Error{Status: 401, Message: "That account is no longer available."}
		}
		return "", "", internalError(err)
	}
	if !u.TOTPEnabledAt.IsZero() {
		return "", "", &Error{Status: 409, Message: "Two-factor authentication is already on."}
	}
	secret, err = randomTOTPSecret()
	if err != nil {
		return "", "", internalError(err)
	}
	if err := a.store.UpdateUserFields(ctx, u.ID, map[string]any{
		"totp_secret":          secret,
		"totp_enabled_at":      time.Time{},
		"totp_recovery_hashes": "",
		"totp_last_used_step":  int64(0),
	}); err != nil {
		return "", "", internalError(err)
	}
	return secret, a.TOTPURL(u.Email, secret), nil
}

// ConfirmTOTP turns on the second factor and returns the plaintext recovery
// codes. This is the only time the codes are available.
func (a *Auth) ConfirmTOTP(ctx context.Context, userID int64, code string) ([]string, error) {
	u, err := a.store.UserByID(ctx, userID)
	if err != nil {
		return nil, internalError(err)
	}
	if !u.TOTPEnabledAt.IsZero() {
		return nil, &Error{Status: 409, Message: "Two-factor authentication is already on."}
	}
	if u.TOTPSecret == "" || !a.verifyTOTP(u.TOTPSecret, code, a.now()) {
		return nil, fieldError("code", "is not valid")
	}
	codes, hashes, err := generateRecoveryCodes(a.cfg.TOTP.RecoveryCodes)
	if err != nil {
		return nil, internalError(err)
	}
	if err := a.store.UpdateUserFields(ctx, u.ID, map[string]any{
		"totp_enabled_at":      a.now(),
		"totp_recovery_hashes": hashes,
	}); err != nil {
		return nil, internalError(err)
	}
	// A browser remembered before enrollment must not skip the new factor.
	if err := a.store.DeleteTokens(ctx, u.ID, PurposeRemember); err != nil {
		return nil, internalError(err)
	}
	return codes, nil
}

// DisableTOTP turns the second factor off. It requires a current authenticator
// code or an unused recovery code.
func (a *Auth) DisableTOTP(ctx context.Context, userID int64, code string) error {
	u, err := a.store.UserByID(ctx, userID)
	if err != nil {
		return internalError(err)
	}
	if u.TOTPEnabledAt.IsZero() {
		return &Error{Status: 409, Message: "Two-factor authentication is not on."}
	}
	used, err := a.consumeTOTPOrRecovery(ctx, u, code, a.now())
	if err != nil {
		return err
	}
	if !used {
		return fieldError("code", "is not valid")
	}
	if err := a.store.UpdateUserFields(ctx, u.ID, map[string]any{
		"totp_secret":          "",
		"totp_enabled_at":      time.Time{},
		"totp_recovery_hashes": "",
		"totp_last_used_step":  int64(0),
	}); err != nil {
		return internalError(err)
	}
	return nil
}

// RegenerateTOTPRecoveryCodes replaces every unused recovery code. It
// requires a current authenticator code or an unused recovery code.
func (a *Auth) RegenerateTOTPRecoveryCodes(ctx context.Context, userID int64, code string) ([]string, error) {
	u, err := a.store.UserByID(ctx, userID)
	if err != nil {
		return nil, internalError(err)
	}
	if u.TOTPEnabledAt.IsZero() {
		return nil, &Error{Status: 409, Message: "Two-factor authentication is not on."}
	}
	used, err := a.consumeTOTPOrRecovery(ctx, u, code, a.now())
	if err != nil {
		return nil, err
	}
	if !used {
		return nil, fieldError("code", "is not valid")
	}
	codes, hashes, err := generateRecoveryCodes(a.cfg.TOTP.RecoveryCodes)
	if err != nil {
		return nil, internalError(err)
	}
	if err := a.store.UpdateUserFields(ctx, u.ID, map[string]any{"totp_recovery_hashes": hashes}); err != nil {
		return nil, internalError(err)
	}
	return codes, nil
}

// consumeTOTPRecovery removes one recovery code. A Store that implements
// TOTPRecoveryConsumer gets an atomic compare-and-remove; other stores use the
// read-then-write fallback and must be single-writer for this operation.
func (a *Auth) consumeTOTPRecovery(ctx context.Context, u *User, code string) (bool, error) {
	if store, ok := a.store.(TOTPRecoveryConsumer); ok {
		used, err := store.ConsumeTOTPRecoveryCode(ctx, u.ID, hashRecoveryCode(code))
		if err != nil {
			return false, internalError(err)
		}
		if used {
			if fresh, err := a.store.UserByID(ctx, u.ID); err == nil {
				*u = *fresh
			}
		}
		return used, nil
	}
	remaining, used := consumeRecoveryCode(u.TOTPRecoveryHashes, code)
	if !used {
		return false, nil
	}
	if err := a.store.UpdateUserFields(ctx, u.ID, map[string]any{"totp_recovery_hashes": remaining}); err != nil {
		return false, internalError(err)
	}
	u.TOTPRecoveryHashes = remaining
	return true, nil
}

func recoveryHashes(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, "\n")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

func normalizeRecoveryCode(code string) string {
	var b strings.Builder
	for _, c := range strings.ToUpper(strings.TrimSpace(code)) {
		if (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') {
			b.WriteRune(c)
		}
	}
	return b.String()
}

func hashRecoveryCode(code string) string {
	sum := sha256.Sum256([]byte(normalizeRecoveryCode(code)))
	return hex.EncodeToString(sum[:])
}

func consumeRecoveryCode(raw, code string) (string, bool) {
	hashes := recoveryHashes(raw)
	if len(hashes) == 0 {
		return raw, false
	}
	want := hashRecoveryCode(code)
	remaining := make([]string, 0, len(hashes))
	matched := false
	for _, hash := range hashes {
		if subtle.ConstantTimeCompare([]byte(hash), []byte(want)) == 1 && !matched {
			matched = true
			continue
		}
		remaining = append(remaining, hash)
	}
	if !matched {
		return raw, false
	}
	return strings.Join(remaining, "\n"), true
}

func generateRecoveryCodes(count int) ([]string, string, error) {
	if count < 0 {
		count = 0
	}
	codes := make([]string, 0, count)
	hashes := make([]string, 0, count)
	for i := 0; i < count; i++ {
		b := make([]byte, 10)
		if _, err := rand.Read(b); err != nil {
			return nil, "", err
		}
		raw := totpEncoding.EncodeToString(b)
		code := raw[0:4] + "-" + raw[4:8] + "-" + raw[8:12] + "-" + raw[12:16]
		codes = append(codes, code)
		hashes = append(hashes, hashRecoveryCode(code))
	}
	return codes, strings.Join(hashes, "\n"), nil
}
