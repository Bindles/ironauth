package auth

import (
	"fmt"
	"html"
	"net/http"
	"strings"
)

func (a *Auth) accountPage(in *incoming) *reply {
	if in.user == nil {
		return redirectReply(http.StatusSeeOther, a.cfg.PathPrefix+"/login")
	}
	return htmlReply(http.StatusOK, a.accountHTML(in, "", "", ""))
}

func (a *Auth) changeEmail(in *incoming) *reply {
	if in.user == nil {
		return redirectReply(http.StatusSeeOther, a.cfg.PathPrefix+"/login")
	}
	user, err := a.ChangeEmail(in.r.Context(), in.user.ID, in.field("email"), in.field("current_password"))
	if err != nil {
		return a.authError(in, err, a.accountHTML(in, errorMessage(err), "", ""))
	}
	if in.wantsJSON {
		return jsonReply(http.StatusOK, map[string]any{"user": user})
	}
	if a.cfg.Confirmable {
		if err := a.clearScopeAndRegenerate(in.sess); err != nil {
			return a.authError(in, err, a.accountHTML(in, "", "", ""))
		}
		return htmlReply(http.StatusOK, a.messageHTML("Confirm your new email", "We sent a confirmation link to "+user.Email+". Sign in again after you use it.", a.cfg.PathPrefix+"/login", "Sign in"))
	}
	return redirectReply(http.StatusSeeOther, a.cfg.PathPrefix+"/account?email=changed")
}

func (a *Auth) changePassword(in *incoming) *reply {
	if in.user == nil {
		return redirectReply(http.StatusSeeOther, a.cfg.PathPrefix+"/login")
	}
	err := a.ChangePassword(in.r.Context(), in.user.ID, in.field("current_password"), in.field("password"), in.field("password_confirmation"))
	if err != nil {
		return a.authError(in, err, a.accountHTML(in, "", errorMessage(err), ""))
	}
	a.clearTOTPChallenge(in.sess)
	if err := a.clearScopeAndRegenerate(in.sess); err != nil {
		return a.authError(in, err, a.accountHTML(in, "", "", ""))
	}
	in.forgetRemember = true
	if in.wantsJSON {
		return jsonReply(http.StatusOK, map[string]bool{"changed": true, "signed_out": true})
	}
	return redirectReply(http.StatusSeeOther, a.cfg.PathPrefix+"/login?password=changed")
}

func (a *Auth) disconnectGoogle(in *incoming) *reply {
	if in.user == nil {
		return redirectReply(http.StatusSeeOther, a.cfg.PathPrefix+"/login")
	}
	if err := a.DisconnectGoogle(in.r.Context(), in.user.ID); err != nil {
		return a.authError(in, err, a.accountHTML(in, "", "", errorMessage(err)))
	}
	if in.wantsJSON {
		return jsonReply(http.StatusOK, map[string]bool{"google_connected": false})
	}
	return redirectReply(http.StatusSeeOther, a.cfg.PathPrefix+"/account?google=disconnected")
}

func (a *Auth) startTOTP(in *incoming) *reply {
	if in.user == nil {
		return redirectReply(http.StatusSeeOther, a.cfg.PathPrefix+"/login")
	}
	secret, uri, err := a.BeginTOTP(in.r.Context(), in.user.ID)
	if err != nil {
		return a.authError(in, err, a.accountHTML(in, "", "", errorMessage(err)))
	}
	if in.wantsJSON {
		return jsonReply(http.StatusOK, map[string]string{"secret": secret, "otpauth_uri": uri})
	}
	return htmlReply(http.StatusOK, a.totpSetupHTML(in, secret, uri, ""))
}

func (a *Auth) confirmTOTP(in *incoming) *reply {
	if in.user == nil {
		return redirectReply(http.StatusSeeOther, a.cfg.PathPrefix+"/login")
	}
	codes, err := a.ConfirmTOTP(in.r.Context(), in.user.ID, in.field("code"))
	if err != nil {
		return a.authError(in, err, a.accountHTML(in, "", "", errorMessage(err)))
	}
	if in.wantsJSON {
		return jsonReply(http.StatusOK, map[string]any{"enabled": true, "recovery_codes": codes})
	}
	return htmlReply(http.StatusOK, a.recoveryCodesHTML(in, "Two-factor authentication is on", "Keep these codes somewhere safe. Each works once, and this is the only time they are shown.", codes))
}

func (a *Auth) disableTOTP(in *incoming) *reply {
	if in.user == nil {
		return redirectReply(http.StatusSeeOther, a.cfg.PathPrefix+"/login")
	}
	if err := a.DisableTOTP(in.r.Context(), in.user.ID, in.field("code")); err != nil {
		return a.authError(in, err, a.accountHTML(in, "", "", errorMessage(err)))
	}
	if in.wantsJSON {
		return jsonReply(http.StatusOK, map[string]bool{"enabled": false})
	}
	return redirectReply(http.StatusSeeOther, a.cfg.PathPrefix+"/account?totp=off")
}

func (a *Auth) regenerateRecovery(in *incoming) *reply {
	if in.user == nil {
		return redirectReply(http.StatusSeeOther, a.cfg.PathPrefix+"/login")
	}
	codes, err := a.RegenerateTOTPRecoveryCodes(in.r.Context(), in.user.ID, in.field("code"))
	if err != nil {
		return a.authError(in, err, a.accountHTML(in, "", "", errorMessage(err)))
	}
	if in.wantsJSON {
		return jsonReply(http.StatusOK, map[string]any{"recovery_codes": codes})
	}
	return htmlReply(http.StatusOK, a.recoveryCodesHTML(in, "New recovery codes", "The old codes no longer work. This is the only time the new codes are shown.", codes))
}

func (a *Auth) totpChallengePage(in *incoming) *reply {
	if in.user != nil {
		return redirectReply(http.StatusSeeOther, a.cfg.AfterSignInPath)
	}
	if in.sess.Get(a.scopedSessionKey(sessionTOTPUserID)) == "" {
		return redirectReply(http.StatusSeeOther, a.cfg.PathPrefix+"/login")
	}
	return htmlReply(http.StatusOK, a.totpChallengeHTML(in, ""))
}

func (a *Auth) totpChallenge(in *incoming) *reply {
	signIn, err := a.SignInTOTP(in.r.Context(), in.field("code"), in.clientIP, in.sess)
	if err != nil {
		return a.authError(in, err, a.totpChallengeHTML(in, errorMessage(err)))
	}
	if signIn.RememberToken != "" {
		return a.withRemember(in, signIn.RememberToken, a.signedIn(in, signIn.User, true))
	}
	return a.signedIn(in, signIn.User, false)
}

func (a *Auth) totpRequiredReply(in *incoming, user PublicUser) *reply {
	if in.wantsJSON {
		return jsonReply(http.StatusOK, map[string]any{"user": user, "totp_required": true})
	}
	return redirectReply(http.StatusSeeOther, a.cfg.PathPrefix+"/totp")
}

func (a *Auth) accountHTML(in *incoming, emailErr, passwordErr, totpErr string) string {
	u := in.user
	if u == nil {
		return ""
	}
	errorBlock := func(msg string) string {
		if msg == "" {
			return ""
		}
		return `<p class="error" role="alert">` + html.EscapeString(msg) + `</p>`
	}
	google := ""
	if a.cfg.Google != nil {
		if u.GoogleConnected {
			disconnect := ""
			if u.PasswordSet {
				disconnect = `<form method=post action="` + a.cfg.PathPrefix + `/account/google/disconnect">` + csrfField(a.csrfToken(in.sess)) +
					`<button class="secondary" type=submit>Disconnect Google</button></form>`
			}
			google = `<p class=muted>Google connected.</p>` + disconnect
		} else {
			google = `<p class=links><a href="` + a.cfg.PathPrefix + `/oauth/google/start">Connect Google</a></p>`
		}
	}
	passwordNote := ""
	currentPassword := `<label>Current password<input type=password name=current_password autocomplete=current-password required></label>`
	emailForm := `<form method=post action="` + a.cfg.PathPrefix + `/account/email">` + csrfField(a.csrfToken(in.sess)) +
		`<label>New email<input type=email name=email autocomplete=email required></label>` + currentPassword +
		`<button type=submit>Change email</button></form>`
	if !u.PasswordSet {
		passwordNote = `<p class=muted>This account has no password yet. Set one here so you can sign in without Google.</p>`
		currentPassword = ""
		emailForm = `<p class=muted>Set a password before you change your email.</p>`
	}
	totp := `<p class=muted>Authenticator-app codes add a second step after your password, a magic link or Google.</p>` +
		`<form method=post action="` + a.cfg.PathPrefix + `/account/totp/start">` + csrfField(a.csrfToken(in.sess)) +
		`<button type=submit>Set up two-factor authentication</button></form>`
	if u.TOTPEnabled {
		totp = fmt.Sprintf(`<p class=muted>Two-factor authentication is on. <strong>%d</strong> recovery codes left.</p>`, u.TOTPRecoveryCodes) +
			`<form method=post action="` + a.cfg.PathPrefix + `/account/totp/recovery">` + csrfField(a.csrfToken(in.sess)) +
			`<label>Authenticator or recovery code<input type=text name=code autocomplete=one-time-code required></label>` +
			`<button class=secondary type=submit>New recovery codes</button></form>` +
			`<form method=post action="` + a.cfg.PathPrefix + `/account/totp/disable">` + csrfField(a.csrfToken(in.sess)) +
			`<label>Authenticator or recovery code<input type=text name=code autocomplete=one-time-code required></label>` +
			`<button class=secondary type=submit>Turn off two-factor authentication</button></form>`
	}
	return a.page("Your account", `<h1>Your account</h1><p class=muted>Signed in as <strong>`+html.EscapeString(u.Email)+`</strong>.</p>`+
		`<h2>Email</h2>`+errorBlock(emailErr)+emailForm+
		`<h2>Password</h2>`+errorBlock(passwordErr)+passwordNote+
		`<form method=post action="`+a.cfg.PathPrefix+`/account/password">`+csrfField(a.csrfToken(in.sess))+currentPassword+
		fmt.Sprintf(`<label>New password<input type=password name=password autocomplete=new-password minlength=%d required></label>`, a.cfg.MinPasswordLength)+
		fmt.Sprintf(`<label>Confirm new password<input type=password name=password_confirmation autocomplete=new-password minlength=%d required></label>`, a.cfg.MinPasswordLength)+
		`<button type=submit>Change password</button></form>`+
		`<h2>Two-factor authentication</h2>`+errorBlock(totpErr)+totp+
		`<h2>Google</h2>`+google+
		`<h2>API tokens</h2><p class=muted>Create a bearer token for a script or another client.</p>`+
		`<p class=links><a href="`+a.cfg.PathPrefix+`/api-tokens">Manage API tokens</a></p>`+
		`<h2>Session</h2><form method=post action="`+a.cfg.PathPrefix+`/logout">`+csrfField(a.csrfToken(in.sess))+
		`<button class=secondary type=submit>Sign out</button></form>`+
		`<p class=links><a href="`+a.cfg.AfterSignInPath+`">Continue</a></p>`)
}

func (a *Auth) totpChallengeHTML(in *incoming, errMsg string) string {
	errorBlock := ""
	if errMsg != "" {
		errorBlock = `<p class="error" role="alert">` + html.EscapeString(errMsg) + `</p>`
	}
	return a.page("Two-factor authentication", `<h1>Two-factor authentication</h1><p class=muted>Enter the code from your authenticator app, or one of your recovery codes.</p>`+errorBlock+
		`<form method=post action="`+a.cfg.PathPrefix+`/totp">`+csrfField(a.csrfToken(in.sess))+
		`<label>Code<input type=text name=code inputmode=text autocomplete=one-time-code required autofocus></label>`+
		`<button type=submit>Verify</button></form><p class=links><a href="`+a.cfg.PathPrefix+`/login">Back to sign in</a></p>`)
}

func (a *Auth) totpSetupHTML(in *incoming, secret, uri, errMsg string) string {
	errorBlock := ""
	if errMsg != "" {
		errorBlock = `<p class="error" role="alert">` + html.EscapeString(errMsg) + `</p>`
	}
	return a.page("Set up two-factor authentication", `<h1>Set up two-factor authentication</h1>`+
		`<p class=muted>Add this secret to your authenticator app, then enter the code it shows.</p>`+
		`<p class=secret><code>`+html.EscapeString(secret)+`</code></p>`+
		`<p class=links><a href="`+html.EscapeString(uri)+`">Open in an authenticator app</a></p>`+errorBlock+
		`<form method=post action="`+a.cfg.PathPrefix+`/account/totp/confirm">`+csrfField(a.csrfToken(in.sess))+
		`<label>Authenticator code<input type=text name=code inputmode=text autocomplete=one-time-code required autofocus></label>`+
		`<button type=submit>Turn on two-factor authentication</button></form>`+
		`<p class=links><a href="`+a.cfg.PathPrefix+`/account">Cancel</a></p>`)
}

func (a *Auth) recoveryCodesHTML(in *incoming, title, intro string, codes []string) string {
	var list strings.Builder
	for _, code := range codes {
		list.WriteString(html.EscapeString(code))
		list.WriteString("\n")
	}
	body := `<h1>` + html.EscapeString(title) + `</h1><p class=muted>` + html.EscapeString(intro) + `</p>`
	if len(codes) == 0 {
		body += `<p class=muted>No recovery codes were generated. You can turn recovery codes on by raising TOTP.RecoveryCodes and regenerating them.</p>`
	} else {
		body += `<pre class=codes>` + list.String() + `</pre>`
	}
	body += `<p class=links><a href="` + a.cfg.PathPrefix + `/account">Back to your account</a></p>`
	return a.page(title, body)
}
