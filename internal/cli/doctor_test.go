package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aetherplatform/aether-cli/internal/client"
)

type memRoundTripper func(*http.Request) (*http.Response, error)

func (f memRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func testJSONResponse(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func TestExitCodeAndFormatError(t *testing.T) {
	cases := []struct {
		name     string
		err      error
		wantCode int
	}{
		{"nil", nil, ExitOK},
		{"usage prefix", errors.New("unknown command \"nope\""), ExitUsage},
		{"requires", errors.New("auth token requires --audience"), ExitUsage},
		{"invalid", errors.New("invalid <service_id> \"../x\""), ExitUsage},
		{"api 400", &client.APIError{Status: 400, Code: "bad_request", Message: "bad"}, ExitUsage},
		{"api 401", &client.APIError{Status: 401, Code: "unauthorized", Message: "denied"}, ExitAuth},
		{"api 403", &client.APIError{Status: 403, Code: "forbidden", Message: "denied"}, ExitAuth},
		{"api 404", &client.APIError{Status: 404, Code: "not_found", Message: "missing"}, ExitNotFound},
		{"api 409", &client.APIError{Status: 409, Code: "conflict", Message: "dup"}, ExitConflict},
		{"api 429", &client.APIError{Status: 429, Code: "rate_limited", Message: "slow"}, ExitConflict},
		{"api 500", &client.APIError{Status: 500, Code: "internal", Message: "boom"}, ExitServer},
		{"wrapped exit", UsageError("bad input"), ExitUsage},
	}

	for _, tc := range cases {
		if got := ExitCode(tc.err); got != tc.wantCode {
			t.Errorf("%s: got exit code %d, want %d", tc.name, got, tc.wantCode)
		}
	}

	var buf bytes.Buffer
	FormatError(&buf, &client.APIError{Status: 404, Code: "service_missing", Message: "no such service"}, true)
	var envelope struct {
		Error struct {
			Code     string `json:"code"`
			Message  string `json:"message"`
			ExitCode int    `json:"exit_code"`
			Status   int    `json:"status"`
		} `json:"error"`
	}
	if err := json.Unmarshal(buf.Bytes(), &envelope); err != nil {
		t.Fatalf("FormatError JSON parse failed: %v (raw=%s)", err, buf.String())
	}
	if envelope.Error.Code != "service_missing" || envelope.Error.ExitCode != ExitNotFound || envelope.Error.Status != 404 {
		t.Fatalf("unexpected error envelope: %+v", envelope.Error)
	}
	if !WantsJSON([]string{"db", "list", "--json"}) {
		t.Fatal("expected WantsJSON to detect --json")
	}
	if WantsJSON([]string{"api", "GET", "/x", "--", "--json"}) {
		t.Fatal("expected WantsJSON to ignore --json after --")
	}
}

func TestDoctorChecksAndOfflineMode(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	getenv := func(k string) string {
		if k == "AETHER_CONFIG_PATH" {
			return cfgPath
		}
		return ""
	}

	var stdout, stderr bytes.Buffer
	deps := Deps{
		Getenv: getenv,
		Stdout: &stdout,
		Stderr: &stderr,
		HTTPClient: &http.Client{Transport: memRoundTripper(func(r *http.Request) (*http.Response, error) {
			if r.URL.Path == "/.well-known/openid-configuration" {
				return testJSONResponse(200, `{"issuer":"https://auth.useaether.test","token_endpoint":"https://auth.useaether.test/oauth/token"}`), nil
			}
			return testJSONResponse(404, `{"code":"not_found","message":"unexpected path"}`), nil
		})},
		PollInterval: time.Millisecond,
	}

	if err := Run(context.Background(), []string{
		"doctor", "--json",
		"--api-url", "https://api.useaether.test",
		"--auth-url", "https://auth.useaether.test",
		"--token", "tok_secret_value",
	}, deps); err != nil {
		t.Fatalf("doctor pass failed: %v (stderr=%s)", err, stderr.String())
	}
	if strings.Contains(stdout.String(), "tok_secret_value") {
		t.Fatal("doctor output must never leak raw bearer token")
	}
	var report doctorReport
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatalf("parse doctor JSON: %v", err)
	}
	if !report.OK {
		t.Fatalf("expected ok=true, got %+v", report)
	}

	// Offline mode skips discovery.
	stdout.Reset()
	deps.HTTPClient = &http.Client{Transport: memRoundTripper(func(r *http.Request) (*http.Response, error) {
		t.Fatalf("unexpected HTTP request in --offline mode: %s", r.URL.String())
		return nil, nil
	})}
	if err := Run(context.Background(), []string{"doctor", "--offline", "--json"}, deps); err != nil {
		t.Fatalf("doctor --offline failed: %v", err)
	}

	// Failing discovery returns ExitServer.
	stdout.Reset()
	deps.HTTPClient = &http.Client{Transport: memRoundTripper(func(r *http.Request) (*http.Response, error) {
		return testJSONResponse(503, `{"code":"unavailable","message":"down"}`), nil
	})}
	err := Run(context.Background(), []string{
		"doctor", "--json",
		"--auth-url", "https://auth.useaether.test",
	}, deps)
	if err == nil {
		t.Fatal("expected doctor failure on HTTP 503")
	}
	if ExitCode(err) != ExitServer {
		t.Fatalf("expected ExitServer (%d), got %d (%v)", ExitServer, ExitCode(err), err)
	}
}

func TestConfigJSONAndAuthJSONCommands(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	getenv := func(k string) string {
		if k == "AETHER_CONFIG_PATH" {
			return cfgPath
		}
		return ""
	}

	run := func(args ...string) string {
		t.Helper()
		var out, errBuf bytes.Buffer
		err := Run(context.Background(), args, Deps{
			Getenv: getenv,
			Stdout: &out,
			Stderr: &errBuf,
		})
		if err != nil {
			t.Fatalf("command %v failed: %v (stderr=%s)", args, err, errBuf.String())
		}
		return out.String()
	}

	// version --json
	var ver map[string]string
	if err := json.Unmarshal([]byte(run("version", "--json")), &ver); err != nil {
		t.Fatalf("version --json invalid: %v", err)
	}
	if ver["version"] != Version {
		t.Fatalf("unexpected version: %+v", ver)
	}

	// auth login --json (never leaks secret)
	loginOut := run("auth", "login", "--profile", "work", "--client-id", "ac_1", "--client-secret", "super_secret_pw", "--json")
	if strings.Contains(loginOut, "super_secret_pw") {
		t.Fatal("auth login --json leaked client secret")
	}
	var loginDoc map[string]any
	if err := json.Unmarshal([]byte(loginOut), &loginDoc); err != nil {
		t.Fatalf("auth login --json invalid: %v", err)
	}
	if loginDoc["profile"] != "work" {
		t.Fatalf("unexpected login profile: %+v", loginDoc)
	}

	// config profiles --json
	var profiles []map[string]any
	if err := json.Unmarshal([]byte(run("config", "profiles", "--json")), &profiles); err != nil {
		t.Fatalf("config profiles --json invalid: %v", err)
	}
	foundWork := false
	for _, p := range profiles {
		if p["profile"] == "work" && p["active"] == true {
			foundWork = true
		}
	}
	if !foundWork {
		t.Fatalf("expected active profile \"work\" in %+v", profiles)
	}

	// config set --json
	var setDoc map[string]any
	if err := json.Unmarshal([]byte(run("config", "set", "default_region", "eu-north-1", "--json")), &setDoc); err != nil {
		t.Fatalf("config set --json invalid: %v", err)
	}
	if setDoc["updated"] != true {
		t.Fatalf("unexpected config set response: %+v", setDoc)
	}

	// config show --json
	showOut := run("config", "show", "--json")
	if strings.Contains(showOut, "super_secret_pw") {
		t.Fatal("config show leaked client secret")
	}

	// config use --json
	var useDoc map[string]any
	if err := json.Unmarshal([]byte(run("config", "use", "staging", "--json")), &useDoc); err != nil {
		t.Fatalf("config use --json invalid: %v", err)
	}
	if useDoc["active_profile"] != "staging" {
		t.Fatalf("unexpected config use response: %+v", useDoc)
	}

	// auth logout --json
	var logoutDoc map[string]any
	if err := json.Unmarshal([]byte(run("auth", "logout", "--profile", "work", "--json")), &logoutDoc); err != nil {
		t.Fatalf("auth logout --json invalid: %v", err)
	}
	if logoutDoc["cleared"] != true {
		t.Fatalf("unexpected auth logout response: %+v", logoutDoc)
	}
}
