package auth

import (
	"context"
	"errors"
	"time"
)

// ChangeEmail updates the address after checking the current password. When
// Confirmable is on the new address must be confirmed again, so existing
// sessions stop working until the link is used.
func (a *Auth) ChangeEmail(ctx context.Context, userID int64, email, password string) (PublicUser, error) {
	u, err := a.store.UserByID(ctx, userID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return PublicUser{}, &Error{Status: 401, Message: "That account is no longer available."}
		}
		return PublicUser{}, internalError(err)
	}
	if u.PasswordHash == "" || !verifyPassword(password, u.PasswordHash) {
		return PublicUser{}, fieldError("current_password", "is not valid")
	}
	email = NormalizeEmail(email)
	if !ValidEmail(email) {
		return PublicUser{}, fieldError("email", "is invalid")
	}
	if email == u.Email {
		return u.public(), nil
	}
	if other, lookupErr := a.store.UserByEmail(ctx, email); lookupErr == nil && other.ID != u.ID {
		return PublicUser{}, fieldError("email", "has already been taken")
	} else if lookupErr != nil && !errors.Is(lookupErr, ErrNotFound) {
		return PublicUser{}, internalError(lookupErr)
	}
	u.Email = email
	fields := map[string]any{"email": email}
	if a.cfg.Confirmable {
		u.ConfirmedAt = time.Time{}
		fields["confirmed_at"] = u.ConfirmedAt
	}
	if err := a.store.UpdateUserFields(ctx, u.ID, fields); err != nil {
		if errors.Is(err, ErrConflict) {
			return PublicUser{}, fieldError("email", "has already been taken")
		}
		return PublicUser{}, internalError(err)
	}
	for _, purpose := range []string{PurposeReset, PurposeMagic, PurposeUnlock, PurposeConfirmation} {
		_ = a.store.DeleteTokens(ctx, u.ID, purpose)
	}
	if a.cfg.Confirmable {
		_ = a.sendConfirmation(ctx, u)
	}
	return u.public(), nil
}

// ChangePassword replaces the password. The current password is required
// unless the account has no password yet, which is the case for an account
// first created through Google. Every other session and remember token is
// revoked.
func (a *Auth) ChangePassword(ctx context.Context, userID int64, current, password, confirmation string) error {
	u, err := a.store.UserByID(ctx, userID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return &Error{Status: 401, Message: "That account is no longer available."}
		}
		return internalError(err)
	}
	if u.PasswordHash != "" && !verifyPassword(current, u.PasswordHash) {
		return fieldError("current_password", "is not valid")
	}
	if err := a.validatePassword(password, confirmation); err != nil {
		return err
	}
	hash, err := hashPassword(password)
	if err != nil {
		return internalError(err)
	}
	u.PasswordHash = hash
	u.SessionVersion++
	u.FailedAttempts = 0
	u.LockedAt = time.Time{}
	if err := a.store.UpdateUserFields(ctx, u.ID, map[string]any{
		"password_hash":   u.PasswordHash,
		"session_version": u.SessionVersion,
		"failed_attempts": u.FailedAttempts,
		"locked_at":       u.LockedAt,
	}); err != nil {
		return internalError(err)
	}
	_ = a.store.DeleteTokens(ctx, u.ID, PurposeRemember)
	return nil
}

// DisconnectGoogle removes the Google subject from an account that has a
// password. An account created through Google must set a password first, so it
// cannot be left without a way to sign in.
func (a *Auth) DisconnectGoogle(ctx context.Context, userID int64) error {
	u, err := a.store.UserByID(ctx, userID)
	if err != nil {
		return internalError(err)
	}
	if u.OAuthProvider != "google" || u.OAuthSubject == "" {
		return &Error{Status: 409, Message: "Google is not connected to this account."}
	}
	if u.PasswordHash == "" {
		return &Error{Status: 409, Message: "Set a password before you disconnect Google."}
	}
	if err := a.store.UpdateUserFields(ctx, u.ID, map[string]any{
		"oauth_provider": "",
		"oauth_subject":  "",
	}); err != nil {
		return internalError(err)
	}
	return nil
}
