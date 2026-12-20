package auth

import (
	"fmt"
	"html"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	defaultAPITokenDays = 30
	maxAPITokenDays     = 3650
)

// apiTokenView is the JSON-safe token row. The digest and the raw value never
// leave the service; the raw value appears only in the issue response.
type apiTokenView struct {
	ID         int64      `json:"id"`
	Name       string     `json:"name"`
	CreatedAt  time.Time  `json:"created_at"`
	ExpiresAt  time.Time  `json:"expires_at"`
	LastUsedAt *time.Time `json:"last_used_at"`
	UpdatedAt  time.Time  `json:"updated_at"`
}

func apiTokenViewOf(token APIToken) apiTokenView {
	view := apiTokenView{
		ID:        token.ID,
		Name:      token.Name,
		CreatedAt: token.CreatedAt,
		ExpiresAt: token.ExpiresAt,
		UpdatedAt: token.UpdatedAt,
	}
	if !token.LastUsedAt.IsZero() {
		used := token.LastUsedAt
		view.LastUsedAt = &used
	}
	return view
}

func apiTokenViews(tokens []APIToken) []apiTokenView {
	views := make([]apiTokenView, 0, len(tokens))
	for _, token := range tokens {
		views = append(views, apiTokenViewOf(token))
	}
	return views
}

// requireAPITokenUser sends an anonymous HTML request to the sign-in page and
// gives a JSON client the standard error envelope.
func (a *Auth) requireAPITokenUser(in *incoming) *reply {
	if in.user != nil {
		return nil
	}
	if in.wantsJSON {
		return a.errorReply(in, &Error{Status: http.StatusUnauthorized, Message: "Sign in to manage API tokens."})
	}
	return redirectReply(http.StatusSeeOther, a.cfg.PathPrefix+"/login")
}

func (a *Auth) apiTokensPage(in *incoming) *reply {
	if rep := a.requireAPITokenUser(in); rep != nil {
		return rep
	}
	tokens, err := a.ListAPITokens(in.r.Context(), in.user.ID)
	if err != nil {
		return a.authError(in, err, "")
	}
	views := apiTokenViews(tokens)
	if in.wantsJSON {
		return jsonReply(http.StatusOK, map[string]any{"tokens": views})
	}
	notice := ""
	if in.r.URL.Query().Get("revoked") == "1" {
		notice = "The token was revoked."
	}
	return htmlReply(http.StatusOK, a.apiTokensHTML(in, views, "", notice, ""))
}

func (a *Auth) issueAPIToken(in *incoming) *reply {
	if rep := a.requireAPITokenUser(in); rep != nil {
		return rep
	}
	ttl, err := apiTokenTTL(in.field("expires_in_days"))
	if err != nil {
		return a.apiTokenError(in, err)
	}
	issued, err := a.IssueAPIToken(in.r.Context(), in.user.ID, in.field("name"), ttl)
	if err != nil {
		return a.apiTokenError(in, err)
	}
	if in.wantsJSON {
		return jsonReply(http.StatusCreated, map[string]any{
			"token": apiTokenViewOf(issued.Token),
			"raw":   issued.Raw,
		})
	}
	tokens, listErr := a.ListAPITokens(in.r.Context(), in.user.ID)
	if listErr != nil {
		tokens = []APIToken{issued.Token}
	}
	return htmlReply(http.StatusCreated, a.apiTokensHTML(in, apiTokenViews(tokens), issued.Raw, "", ""))
}

func (a *Auth) revokeAPIToken(in *incoming) *reply {
	if rep := a.requireAPITokenUser(in); rep != nil {
		return rep
	}
	id, err := strconv.ParseInt(in.r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		return a.apiTokenNotFound(in)
	}
	revoked, err := a.RevokeAPIToken(in.r.Context(), in.user.ID, id)
	if err != nil {
		return a.apiTokenError(in, err)
	}
	if !revoked {
		return a.apiTokenNotFound(in)
	}
	if in.wantsJSON {
		return jsonReply(http.StatusOK, map[string]bool{"revoked": true})
	}
	return redirectReply(http.StatusSeeOther, a.cfg.PathPrefix+"/api-tokens?revoked=1")
}

func (a *Auth) apiTokenNotFound(in *incoming) *reply {
	return a.errorReply(in, &Error{Status: http.StatusNotFound, Message: "API token not found."})
}

func (a *Auth) apiTokenError(in *incoming, err error) *reply {
	authErr, ok := err.(*Error)
	if !ok {
		authErr = internalError(err)
	}
	if in.wantsJSON {
		return a.errorReply(in, authErr)
	}
	var tokens []APIToken
	if in.user != nil {
		tokens, _ = a.ListAPITokens(in.r.Context(), in.user.ID)
	}
	return htmlReply(authErr.Status, a.apiTokensHTML(in, apiTokenViews(tokens), "", "", errorMessage(authErr)))
}

func apiTokenTTL(raw string) (time.Duration, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		raw = strconv.Itoa(defaultAPITokenDays)
	}
	days, err := strconv.Atoi(raw)
	if err != nil || days < 1 || days > maxAPITokenDays {
		return 0, fieldError("expires_in_days", fmt.Sprintf("must be between 1 and %d days", maxAPITokenDays))
	}
	return time.Duration(days) * 24 * time.Hour, nil
}

func (a *Auth) apiTokensHTML(in *incoming, tokens []apiTokenView, raw, notice, errMsg string) string {
	errorBlock := ""
	if errMsg != "" {
		errorBlock = `<p class="error" role="alert">` + html.EscapeString(errMsg) + `</p>`
	}
	noticeBlock := ""
	if notice != "" {
		noticeBlock = `<p class=muted role=status>` + html.EscapeString(notice) + `</p>`
	}
	rawBlock := ""
	if raw != "" {
		rawBlock = `<h2>Your new token</h2><p class=muted>Copy it now. It is shown only once.</p>` +
			`<p class=secret><code>` + html.EscapeString(raw) + `</code></p>`
	}

	rows := strings.Builder{}
	for _, token := range tokens {
		status := "Active"
		if !token.ExpiresAt.After(a.now()) {
			status = "Expired"
		}
		lastUsed := "Never"
		if token.LastUsedAt != nil {
			lastUsed = token.LastUsedAt.UTC().Format("2006-01-02 15:04 UTC")
		}
		fmt.Fprintf(&rows,
			`<div class=token><p><strong>%s</strong> <span class=muted>%s · created %s · expires %s · last used %s</span></p>`+
				`<form method=post action="%s/api-tokens/%d/revoke">%s<button class=secondary type=submit>Revoke</button></form></div>`,
			html.EscapeString(token.Name),
			status,
			token.CreatedAt.UTC().Format("2006-01-02"),
			token.ExpiresAt.UTC().Format("2006-01-02"),
			lastUsed,
			a.cfg.PathPrefix,
			token.ID,
			csrfField(a.csrfToken(in.sess)),
		)
	}
	list := `<p class=muted>No API tokens yet.</p>`
	if len(tokens) > 0 {
		list = rows.String()
	}

	name := html.EscapeString(in.field("name"))
	days := html.EscapeString(in.field("expires_in_days"))
	if days == "" {
		days = strconv.Itoa(defaultAPITokenDays)
	}
	form := `<form method=post action="` + a.cfg.PathPrefix + `/api-tokens">` + csrfField(a.csrfToken(in.sess)) +
		`<label>Name<input type=text name=name value="` + name + `" autocomplete=off placeholder="Deploy script"></label>` +
		`<label>Expires in days<input type=text name=expires_in_days value="` + days + `" inputmode=numeric required></label>` +
		`<button type=submit>Create token</button></form>`

	return a.page("API tokens", `<h1>API tokens</h1>`+
		`<p class=muted>API tokens authenticate a script or another client with an Authorization: Bearer header. They do not replace a browser session.</p>`+
		noticeBlock+errorBlock+rawBlock+
		`<h2>Existing tokens</h2>`+list+
		`<h2>Create a token</h2>`+form+
		`<p class=links><a href="`+a.cfg.PathPrefix+`/account">Back to your account</a></p>`)
}
