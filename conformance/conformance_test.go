package conformance

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/Bindles/ironauth/auth"
)

type fixture struct {
	Config struct {
		ThrottleAttempts int `json:"throttle_attempts"`
	} `json:"config"`
	Cases []testCase `json:"cases"`
}

type testCase struct {
	Name   string   `json:"name"`
	Scopes []string `json:"scopes"`
	Steps  []step   `json:"steps"`
}

type step struct {
	Method   string            `json:"method"`
	Path     string            `json:"path"`
	Accept   string            `json:"accept"`
	Form     map[string]string `json:"form"`
	JSON     map[string]any    `json:"json"`
	CSRF     string            `json:"csrf"`
	ClientIP string            `json:"client_ip"`
	Expect   expectation       `json:"expect"`
	Capture  map[string]string `json:"capture"`
}

type expectation struct {
	Status          int               `json:"status"`
	HTMLContains    []string          `json:"html_contains"`
	JSONSubset      any               `json:"json_subset"`
	JSONPrefix      map[string]string `json:"json_prefix"`
	BodyNotContains []string          `json:"body_not_contains"`
	Headers         map[string]string `json:"headers"`
	CaptureCSRF     string            `json:"capture_csrf"`
}

func TestSharedConformanceVectors(t *testing.T) {
	data, err := os.ReadFile(fixturePath())
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	var suite fixture
	if err := json.Unmarshal(data, &suite); err != nil {
		t.Fatalf("parse fixture: %v", err)
	}
	if len(suite.Cases) == 0 {
		t.Fatal("fixture has no cases")
	}

	for _, tc := range suite.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			runCase(t, tc, suite.Config.ThrottleAttempts)
		})
	}
}

func fixturePath() string {
	if path := os.Getenv("AUTH_CONFORMANCE_VECTORS"); path != "" {
		return path
	}
	return "vectors.json"
}

func runCase(t *testing.T, tc testCase, throttleAttempts int) {
	t.Helper()

	var handler http.Handler
	basePrefix := "/auth"
	if len(tc.Scopes) > 0 {
		configs := make([]auth.Config, 0, len(tc.Scopes))
		for _, scope := range tc.Scopes {
			cfg := auth.DefaultConfigForScope(scope)
			cfg.BaseURL = "http://example.test"
			cfg.Store = auth.NewMemoryStore()
			cfg.Mailer = auth.NewMemoryMailer()
			cfg.TrustProxyHeaders = true
			if throttleAttempts > 0 {
				cfg.ThrottleAttempts = throttleAttempts
			}
			configs = append(configs, cfg)
		}
		registry, err := auth.NewRegistry(configs...)
		if err != nil {
			t.Fatalf("build auth registry: %v", err)
		}
		handler = registry.Handler()
		basePrefix = ""
	} else {
		cfg := auth.DefaultConfig()
		cfg.BaseURL = "http://example.test"
		cfg.Store = auth.NewMemoryStore()
		cfg.Mailer = auth.NewMemoryMailer()
		// The fixture supplies client_ip as a host-trusted address. A real
		// deployment enables this only behind a proxy that overwrites the header.
		cfg.TrustProxyHeaders = true
		if throttleAttempts > 0 {
			cfg.ThrottleAttempts = throttleAttempts
		}
		service, err := auth.New(cfg)
		if err != nil {
			t.Fatalf("build auth service: %v", err)
		}
		handler = service.Handler()
	}

	server := httptest.NewServer(handler)
	defer server.Close()

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookie jar: %v", err)
	}
	client := &http.Client{
		Jar: jar,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	vars := map[string]string{}
	for index, st := range tc.Steps {
		runStep(t, client, server.URL, basePrefix, index, st, vars)
	}
}

func runStep(t *testing.T, client *http.Client, baseURL, basePrefix string, index int, st step, vars map[string]string) {
	t.Helper()

	path, err := render(st.Path, vars)
	if err != nil {
		t.Fatalf("step %d path: %v", index+1, err)
	}
	requestURL := baseURL + basePrefix + path

	var body io.Reader
	contentType := ""
	switch {
	case st.JSON != nil:
		value := renderValue(st.JSON, vars)
		encoded, err := json.Marshal(value)
		if err != nil {
			t.Fatalf("step %d JSON body: %v", index+1, err)
		}
		body = bytes.NewReader(encoded)
		contentType = "application/json"
	case st.Form != nil:
		values := url.Values{}
		for key, value := range st.Form {
			rendered, err := render(value, vars)
			if err != nil {
				t.Fatalf("step %d form %s: %v", index+1, key, err)
			}
			values.Set(key, rendered)
		}
		body = strings.NewReader(values.Encode())
		contentType = "application/x-www-form-urlencoded"
	}

	req, err := http.NewRequest(st.Method, requestURL, body)
	if err != nil {
		t.Fatalf("step %d request: %v", index+1, err)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if st.Accept == "json" {
		req.Header.Set("Accept", "application/json")
	}
	if st.CSRF != "" {
		token, err := render(st.CSRF, vars)
		if err != nil {
			t.Fatalf("step %d CSRF: %v", index+1, err)
		}
		req.Header.Set("X-CSRF-Token", token)
	}
	if st.ClientIP != "" {
		ip, err := render(st.ClientIP, vars)
		if err != nil {
			t.Fatalf("step %d client IP: %v", index+1, err)
		}
		req.Header.Set("X-Forwarded-For", ip)
	}

	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("step %d request: %v", index+1, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("step %d read body: %v", index+1, err)
	}
	text := string(raw)

	if resp.StatusCode != st.Expect.Status {
		t.Fatalf("step %d %s %s: status %d, want %d\nbody: %s", index+1, st.Method, path, resp.StatusCode, st.Expect.Status, text)
	}
	for _, needle := range st.Expect.HTMLContains {
		if !strings.Contains(text, needle) {
			t.Fatalf("step %d body does not contain %q\nbody: %s", index+1, needle, text)
		}
	}
	for _, needle := range st.Expect.BodyNotContains {
		if strings.Contains(text, needle) {
			t.Fatalf("step %d body contains forbidden %q\nbody: %s", index+1, needle, text)
		}
	}
	for name, want := range st.Expect.Headers {
		if got := resp.Header.Get(name); got != want {
			t.Fatalf("step %d header %s = %q, want %q", index+1, name, got, want)
		}
	}

	var document any
	if st.Accept == "json" || strings.Contains(resp.Header.Get("Content-Type"), "application/json") {
		if err := json.Unmarshal(raw, &document); err != nil {
			t.Fatalf("step %d JSON response: %v\nbody: %s", index+1, err, text)
		}
	}
	if st.Expect.JSONSubset != nil {
		if document == nil {
			t.Fatalf("step %d expected JSON but body is not JSON: %s", index+1, text)
		}
		if !jsonSubset(st.Expect.JSONSubset, document) {
			t.Fatalf("step %d JSON subset mismatch\nwant subset: %s\nbody: %s", index+1, compactJSON(st.Expect.JSONSubset), text)
		}
	}
	for pointer, prefix := range st.Expect.JSONPrefix {
		value, ok := jsonPointer(document, pointer)
		if !ok {
			t.Fatalf("step %d JSON pointer %s is missing\nbody: %s", index+1, pointer, text)
		}
		textValue, ok := value.(string)
		if !ok || !strings.HasPrefix(textValue, prefix) {
			t.Fatalf("step %d JSON pointer %s = %v, want prefix %q", index+1, pointer, value, prefix)
		}
	}

	if st.Expect.CaptureCSRF != "" {
		token, ok := csrfFromHTML(text)
		if !ok {
			t.Fatalf("step %d no CSRF field in body: %s", index+1, text)
		}
		vars[st.Expect.CaptureCSRF] = token
	}
	for name, pointer := range st.Capture {
		value, ok := jsonPointer(document, pointer)
		if !ok {
			t.Fatalf("step %d capture %s: JSON pointer %s is missing\nbody: %s", index+1, name, pointer, text)
		}
		vars[name] = jsonScalar(value)
	}
}

func render(input string, vars map[string]string) (string, error) {
	result := input
	for name, value := range vars {
		result = strings.ReplaceAll(result, "{{"+name+"}}", value)
	}
	if strings.Contains(result, "{{") {
		return "", fmt.Errorf("unresolved template in %q", result)
	}
	return result, nil
}

func renderValue(value any, vars map[string]string) any {
	switch typed := value.(type) {
	case string:
		rendered, err := render(typed, vars)
		if err != nil {
			return typed
		}
		return rendered
	case map[string]any:
		out := make(map[string]any, len(typed))
		for key, child := range typed {
			out[key] = renderValue(child, vars)
		}
		return out
	case []any:
		out := make([]any, len(typed))
		for index, child := range typed {
			out[index] = renderValue(child, vars)
		}
		return out
	default:
		return value
	}
}

func csrfFromHTML(body string) (string, bool) {
	const marker = `name="authenticity_token" value="`
	_, rest, ok := strings.Cut(body, marker)
	if !ok {
		return "", false
	}
	token, _, ok := strings.Cut(rest, `"`)
	return token, ok
}

func jsonPointer(value any, pointer string) (any, bool) {
	if pointer == "" || pointer == "/" {
		return value, true
	}
	current := value
	for _, part := range strings.Split(strings.TrimPrefix(pointer, "/"), "/") {
		part = strings.ReplaceAll(strings.ReplaceAll(part, "~1", "/"), "~0", "~")
		switch node := current.(type) {
		case map[string]any:
			next, ok := node[part]
			if !ok {
				return nil, false
			}
			current = next
		case []any:
			index, err := strconv.Atoi(part)
			if err != nil || index < 0 || index >= len(node) {
				return nil, false
			}
			current = node[index]
		default:
			return nil, false
		}
	}
	return current, true
}

func jsonScalar(value any) string {
	switch typed := value.(type) {
	case string:
		return typed
	case float64:
		return strconv.FormatFloat(typed, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(typed)
	case nil:
		return ""
	default:
		return fmt.Sprint(value)
	}
}

func jsonSubset(expected, actual any) bool {
	switch want := expected.(type) {
	case map[string]any:
		got, ok := actual.(map[string]any)
		if !ok {
			return false
		}
		for key, child := range want {
			actualChild, ok := got[key]
			if !ok || !jsonSubset(child, actualChild) {
				return false
			}
		}
		return true
	case []any:
		got, ok := actual.([]any)
		if !ok || len(want) != len(got) {
			return false
		}
		for index := range want {
			if !jsonSubset(want[index], got[index]) {
				return false
			}
		}
		return true
	default:
		return reflect.DeepEqual(expected, actual)
	}
}

func compactJSON(value any) string {
	encoded, err := json.Marshal(value)
	if err != nil {
		return fmt.Sprint(value)
	}
	return string(encoded)
}
