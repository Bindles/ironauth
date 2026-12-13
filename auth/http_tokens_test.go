package auth

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

var (
	issuedTokenRE = regexp.MustCompile(`iron_api_[a-f0-9]{64}`)
	revokePathRE  = regexp.MustCompile(`/auth/api-tokens/(\d+)/revoke`)
)

func (e *testEnv) jsonCall(t *testing.T, method, path string, form url.Values, csrf string) (*http.Response, []byte) {
	t.Helper()
	var reader io.Reader
	if form != nil {
		reader = strings.NewReader(form.Encode())
	}
	req, _ := http.NewRequest(method, e.server.URL+path, reader)
	req.Header.Set("Accept", "application/json")
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if csrf != "" {
		req.Header.Set("X-CSRF-Token", csrf)
	}
	resp, err := e.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, data
}

type jsonToken struct {
	ID         int64   `json:"id"`
	Name       string  `json:"name"`
	CreatedAt  string  `json:"created_at"`
	ExpiresAt  string  `json:"expires_at"`
	LastUsedAt *string `json:"last_used_at"`
	UpdatedAt  string  `json:"updated_at"`
}

func TestAPITokenHTMLPageIssuesShowsOnceAndRevokes(t *testing.T) {
	e := newEnv(t, nil)
	defer e.close()
	e.register(t, "ada@example.com")

	page := body(t, e.get(t, "/auth/api-tokens"))
	if !strings.Contains(page, "No API tokens yet.") || !strings.Contains(page, "Create token") {
		t.Fatalf("empty token page: %q", page)
	}
	if strings.Contains(page, "iron_api_") {
		t.Fatal("the empty page leaked a token")
	}

	csrf := e.csrf(t)
	resp := e.post(t, "/auth/api-tokens", url.Values{
		"authenticity_token": {csrf},
		"name":               {"deploy"},
		"expires_in_days":    {"7"},
	}, "")
	issued := body(t, resp)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("issue: %s: %s", resp.Status, issued)
	}
	raw := issuedTokenRE.FindString(issued)
	if raw == "" {
		t.Fatalf("no raw token on the issue page: %q", issued)
	}
	if strings.Count(issued, raw) != 1 {
		t.Fatalf("raw token shown more than once: %q", issued)
	}
	if !strings.Contains(issued, "Copy it now. It is shown only once.") || !strings.Contains(issued, "deploy") {
		t.Fatalf("issue page is missing the one-time note or the name: %q", issued)
	}
	if !strings.Contains(issued, "Active") {
		t.Fatalf("issue page does not mark the new token active: %q", issued)
	}

	page = body(t, e.get(t, "/auth/api-tokens"))
	if strings.Contains(page, raw) {
		t.Fatal("the list page leaked the raw token")
	}
	if !strings.Contains(page, "deploy") {
		t.Fatalf("the list page is missing the token: %q", page)
	}
	match := revokePathRE.FindStringSubmatch(page)
	if len(match) != 2 {
		t.Fatalf("no revoke form in %q", page)
	}

	csrf = e.csrf(t)
	resp = e.post(t, "/auth/api-tokens/"+match[1]+"/revoke", url.Values{
		"authenticity_token": {csrf},
	}, "")
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/auth/api-tokens?revoked=1" {
		t.Fatalf("revoke: %s %s", resp.Status, resp.Header.Get("Location"))
	}

	page = body(t, e.get(t, "/auth/api-tokens?revoked=1"))
	if !strings.Contains(page, "The token was revoked.") || !strings.Contains(page, "No API tokens yet.") {
		t.Fatalf("revoked page: %q", page)
	}

	account := body(t, e.get(t, "/auth/account"))
	if !strings.Contains(account, "/auth/api-tokens") || !strings.Contains(account, "Manage API tokens") {
		t.Fatalf("account page has no API token link: %q", account)
	}
}

func TestAPITokenHTMLRejectsMissingCSRFAndBadExpiry(t *testing.T) {
	e := newEnv(t, nil)
	defer e.close()
	e.register(t, "ada@example.com")

	resp := e.post(t, "/auth/api-tokens", url.Values{"name": {"cli"}}, "")
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("missing CSRF: %s", resp.Status)
	}

	resp = e.post(t, "/auth/api-tokens", url.Values{
		"authenticity_token": {e.csrf(t)},
		"name":               {"cli"},
		"expires_in_days":    {"0"},
	}, "")
	page := body(t, resp)
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("bad expiry: %s: %s", resp.Status, page)
	}
	if !strings.Contains(page, "between 1 and 3650 days") {
		t.Fatalf("bad expiry page: %q", page)
	}
}

func TestAPITokenJSONLifecycle(t *testing.T) {
	e := newEnv(t, nil)
	defer e.close()
	e.register(t, "ada@example.com")
	ctx := context.Background()

	csrf := e.csrf(t)
	resp, data := e.jsonCall(t, http.MethodPost, "/auth/api-tokens", url.Values{
		"name":            {"cli"},
		"expires_in_days": {"30"},
	}, csrf)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("JSON issue: %s: %s", resp.Status, data)
	}
	var issued struct {
		Token jsonToken `json:"token"`
		Raw   string    `json:"raw"`
	}
	if err := json.Unmarshal(data, &issued); err != nil {
		t.Fatalf("decode issue: %v: %s", err, data)
	}
	if issued.Token.ID == 0 || issued.Token.Name != "cli" || issued.Token.LastUsedAt != nil {
		t.Fatalf("issued token: %+v", issued.Token)
	}
	if !strings.HasPrefix(issued.Raw, "iron_api_") || len(issued.Raw) != len("iron_api_")+64 {
		t.Fatalf("raw token: %q", issued.Raw)
	}
	created, err := time.Parse(time.RFC3339Nano, issued.Token.CreatedAt)
	if err != nil {
		t.Fatalf("created_at: %v", err)
	}
	expires, err := time.Parse(time.RFC3339Nano, issued.Token.ExpiresAt)
	if err != nil {
		t.Fatalf("expires_at: %v", err)
	}
	if expires.Sub(created) != 30*24*time.Hour {
		t.Fatalf("expiry is %v, want 30 days", expires.Sub(created))
	}
	if strings.Contains(string(data), "digest") {
		t.Fatal("the issue response leaked the digest")
	}
	if found, err := e.auth.AuthenticateAPIToken(ctx, issued.Raw); err != nil || found == nil {
		t.Fatalf("the issued token did not authenticate: %+v, %v", found, err)
	}

	resp, data = e.jsonCall(t, http.MethodGet, "/auth/api-tokens", nil, "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("JSON list: %s: %s", resp.Status, data)
	}
	var listed struct {
		Tokens []jsonToken `json:"tokens"`
	}
	if err := json.Unmarshal(data, &listed); err != nil {
		t.Fatalf("decode list: %v: %s", err, data)
	}
	if len(listed.Tokens) != 1 || listed.Tokens[0].ID != issued.Token.ID {
		t.Fatalf("listed tokens: %+v", listed.Tokens)
	}
	if listed.Tokens[0].LastUsedAt == nil {
		t.Fatal("the list did not record the token's last use")
	}
	if strings.Contains(string(data), "digest") || strings.Contains(string(data), "raw") {
		t.Fatal("the list response leaked a secret")
	}

	// A token owned by another account cannot be revoked through this session.
	bob, err := e.auth.Register(ctx, "bob@example.com", password, password)
	if err != nil {
		t.Fatalf("register bob: %v", err)
	}
	bobToken, err := e.auth.IssueAPIToken(ctx, bob.ID, "bob-cli", time.Hour)
	if err != nil {
		t.Fatalf("issue bob token: %v", err)
	}
	resp, data = e.jsonCall(t, http.MethodPost, "/auth/api-tokens/"+strconv.FormatInt(bobToken.Token.ID, 10)+"/revoke", nil, csrf)
	if resp.StatusCode != http.StatusNotFound || !strings.Contains(string(data), "API token not found.") {
		t.Fatalf("wrong owner revoke: %s: %s", resp.Status, data)
	}
	if found, err := e.auth.AuthenticateAPIToken(ctx, bobToken.Raw); err != nil || found == nil {
		t.Fatalf("another account's token was revoked: %+v, %v", found, err)
	}

	resp, data = e.jsonCall(t, http.MethodPost, "/auth/api-tokens/"+strconv.FormatInt(issued.Token.ID, 10)+"/revoke", nil, csrf)
	if resp.StatusCode != http.StatusOK || string(data) != "{\"revoked\":true}\n" {
		t.Fatalf("revoke: %s: %s", resp.Status, data)
	}
	if found, err := e.auth.AuthenticateAPIToken(ctx, issued.Raw); err != nil || found != nil {
		t.Fatalf("the revoked token still authenticates: %+v, %v", found, err)
	}
}

func TestAPITokenRoutesRequireSignIn(t *testing.T) {
	e := newEnv(t, nil)
	defer e.close()

	resp := e.get(t, "/auth/api-tokens")
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/auth/login" {
		t.Fatalf("anonymous HTML: %s %s", resp.Status, resp.Header.Get("Location"))
	}

	resp, data := e.jsonCall(t, http.MethodGet, "/auth/api-tokens", nil, "")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("anonymous JSON: %s: %s", resp.Status, data)
	}
	var envelope struct {
		Error struct {
			Message string            `json:"message"`
			Fields  map[string]string `json:"fields"`
		} `json:"error"`
	}
	if err := json.Unmarshal(data, &envelope); err != nil || envelope.Error.Message == "" {
		t.Fatalf("anonymous JSON envelope: %v: %s", err, data)
	}
}
