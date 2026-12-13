package auth

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"
)

const apiTokenPrefix = "iron_api_"

// BearerToken returns the bearer value from an Authorization header. The scheme
// is case-insensitive. A missing or malformed header returns "".
func BearerToken(r *http.Request) string {
	if r == nil {
		return ""
	}
	scheme, token, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return ""
	}
	return strings.TrimSpace(token)
}

// RequestGuard is the request-shaped entry point for API tokens. It reads the
// Authorization: Bearer header and returns the account for the token, or nil
// when the header is absent or the token is unknown, expired or revoked. The
// caller answers 401, or sends the user to the sign-in page.
func (a *Auth) RequestGuard(r *http.Request) (*PublicUser, error) {
	raw := BearerToken(r)
	if raw == "" {
		return nil, nil
	}
	return a.AuthenticateAPIToken(r.Context(), raw)
}

// IssueAPIToken returns a bearer token for an account. The raw value is
// returned once in IssuedAPIToken.Raw; the store receives only its SHA-256
// digest. An empty name becomes "API token", and a name longer than 100
// characters is cut to 100. A zero or negative ttl is refused.
func (a *Auth) IssueAPIToken(ctx context.Context, userID int64, name string, ttl time.Duration) (*IssuedAPIToken, error) {
	if ttl <= 0 {
		return nil, &Error{Status: http.StatusUnprocessableEntity, Message: "API token expiry must be greater than zero."}
	}
	if _, err := a.store.UserByID(ctx, userID); errors.Is(err, ErrNotFound) {
		return nil, &Error{Status: http.StatusNotFound, Message: "Account not found."}
	} else if err != nil {
		return nil, internalError(err)
	}

	name = strings.TrimSpace(name)
	if name == "" {
		name = "API token"
	}
	if runes := []rune(name); len(runes) > 100 {
		name = string(runes[:100])
	}
	random, err := randomToken()
	if err != nil {
		return nil, internalError(err)
	}
	raw := apiTokenPrefix + random
	now := a.now().UTC()
	token := &APIToken{
		UserID:    userID,
		Name:      name,
		Digest:    digestToken(raw),
		ExpiresAt: now.Add(ttl),
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := a.store.CreateAPIToken(ctx, token); err != nil {
		return nil, internalError(err)
	}
	return &IssuedAPIToken{Token: *token, Raw: raw}, nil
}

// ListAPITokens returns an account's tokens, oldest first. The digest is
// cleared before the rows leave the service, so a caller cannot leak it.
func (a *Auth) ListAPITokens(ctx context.Context, userID int64) ([]APIToken, error) {
	tokens, err := a.store.ListAPITokens(ctx, userID)
	if err != nil {
		return nil, internalError(err)
	}
	for i := range tokens {
		tokens[i].Digest = ""
	}
	return tokens, nil
}

// RevokeAPIToken deletes one API token owned by userID. It returns false when
// the id is unknown or belongs to another account.
func (a *Auth) RevokeAPIToken(ctx context.Context, userID, tokenID int64) (bool, error) {
	deleted, err := a.store.DeleteAPIToken(ctx, userID, tokenID)
	if err != nil {
		return false, internalError(err)
	}
	return deleted, nil
}

// AuthenticateAPIToken verifies a raw bearer token and returns its account.
//
// An empty, unknown, expired or revoked token returns nil, nil. Expired tokens
// are deleted. A locked account and, when Confirmable is on, an unconfirmed
// account do not authenticate. Recording the last-used time is best effort: a
// failed write does not reject an otherwise valid token.
func (a *Auth) AuthenticateAPIToken(ctx context.Context, raw string) (*PublicUser, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	token, err := a.store.APIToken(ctx, digestToken(raw))
	if errors.Is(err, ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, internalError(err)
	}
	if !token.ExpiresAt.After(a.now()) {
		_, _ = a.store.DeleteAPIToken(ctx, token.UserID, token.ID)
		return nil, nil
	}
	u, err := a.store.UserByID(ctx, token.UserID)
	if errors.Is(err, ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, internalError(err)
	}
	if a.locked(u) {
		return nil, nil
	}
	if a.cfg.Confirmable && u.ConfirmedAt.IsZero() && !a.grace(u) {
		return nil, nil
	}
	_ = a.store.TouchAPIToken(ctx, token.ID, a.now())
	p := u.public()
	return &p, nil
}
