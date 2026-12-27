package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func newTestDeps(cfgPath string, stdout, stderr *bytes.Buffer, rt http.RoundTripper) Deps {
	return Deps{
		Getenv: func(k string) string {
			if k == "AETHER_CONFIG_PATH" {
				return cfgPath
			}
			return ""
		},
		Stdout:       stdout,
		Stderr:       stderr,
		HTTPClient:   &http.Client{Transport: rt},
		PollInterval: 2 * time.Millisecond,
		NewKey:       func() (string, error) { return "idem-test-key", nil },
		RunCmd: func(_ context.Context, _ io.Reader, _, _ io.Writer, _ string, _ ...string) error {
			return nil
		},
	}
}

func jsonResp(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func TestAuthProfileAndAllPlatformsSmoke(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")
	staticDir := filepath.Join(tmp, "dist")
	_ = os.MkdirAll(staticDir, 0o755)
	_ = os.WriteFile(filepath.Join(staticDir, "index.html"), []byte("<h1>aether</h1>"), 0o644)
	uploadFile := filepath.Join(tmp, "hello.txt")
	_ = os.WriteFile(uploadFile, []byte("hello storage"), 0o644)

	var seen []string
	var envPutBody map[string]any
	var downloaded []byte

	rt := rtFunc(func(r *http.Request) (*http.Response, error) {
		seen = append(seen, r.Method+" "+r.URL.Host+r.URL.Path)
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/oauth/token":
			return jsonResp(200, `{"access_token":"tok-oauth","token_type":"Bearer","expires_in":300}`), nil
		case r.URL.Path == "/.well-known/openid-configuration":
			return jsonResp(200, `{"issuer":"http://127.0.0.1:4001"}`), nil
		case r.URL.Path == "/v1/compute/services":
			return jsonResp(200, `{"data":[{"id":"svc_1","name":"web","workload_kind":"static_site","status":"active","region":"eu-north-1","default_url":"https://web.useaether.run"}]}`), nil
		case r.Method == http.MethodGet && r.URL.Path == "/v1/compute/services/svc_1/env-vars":
			return jsonResp(200, `{"data":[{"key":"DB_PASS","is_secret":true,"available_at_build":false,"available_in_previews":true},{"key":"LOG_LEVEL","value_preview":"info","is_secret":false}]}`), nil
		case r.Method == http.MethodPut && r.URL.Path == "/v1/compute/services/svc_1/env-vars":
			raw, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(raw, &envPutBody)
			return jsonResp(200, `{"data":[]}`), nil
		case r.Method == http.MethodPost && r.URL.Path == "/v1/compute/services/svc_1/source-uploads":
			return jsonResp(201, `{"data":{"source_upload_id":"cmp_upl_1","upload_url":"https://put.test/bundle.tar.gz"}}`), nil
		case r.Method == http.MethodPut && r.URL.Host == "put.test":
			return jsonResp(200, ""), nil
		case r.Method == http.MethodPost && r.URL.Path == "/v1/compute/services/svc_1/builds":
			return jsonResp(202, `{"data":{"id":"cmp_bld_1","status":"queued"}}`), nil
		case r.Method == http.MethodGet && r.URL.Path == "/v1/compute/services/svc_1/builds/cmp_bld_1":
			return jsonResp(200, `{"data":{"id":"cmp_bld_1","status":"succeeded","static_release_id":"cmp_srel_9"}}`), nil
		case r.URL.Path == "/v1/db/instances":
			return jsonResp(200, `{"data":[{"id":"dbi_1","name":"core-pg","region":"eu-north-1","compute_profile":"db.small","storage_gib":20,"status":"ready"}]}`), nil
		case r.URL.Path == "/v1/kv/instances":
			return jsonResp(200, `{"data":[{"id":"kvi_1","name":"cache","region":"eu-north-1","topology_mode":"standalone","status":"ready"}]}`), nil
		case r.Method == http.MethodPost && r.URL.Path == "/v1/storage/upload-intents":
			return jsonResp(200, `{"upload_id":"upl_st_1","upload_url":"https://storage-put.test/obj"}`), nil
		case r.Method == http.MethodPut && r.URL.Host == "storage-put.test":
			return jsonResp(200, ""), nil
		case r.Method == http.MethodPost && r.URL.Path == "/v1/storage/uploads/upl_st_1/complete":
			return jsonResp(200, `{"data":{"id":"obj_1","status":"ready"}}`), nil
		case r.Method == http.MethodGet && r.URL.Path == "/v1/storage/objects/obj_1/download-intent":
			return jsonResp(200, `{"download_url":"https://storage-get.test/obj"}`), nil
		case r.Method == http.MethodGet && r.URL.Host == "storage-get.test":
			downloaded = []byte("hello storage")
			return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(downloaded))}, nil
		case r.URL.Path == "/v1/events/catalog":
			return jsonResp(200, `{"data":[{"type":"compute.service.created"}]}`), nil
		case r.URL.Path == "/v1/webhooks/subscriptions":
			return jsonResp(200, `{"data":[{"id":"whsub_1"}]}`), nil
		case r.URL.Path == "/v1/notifications/email/reputation":
			return jsonResp(200, `{"reputation":{"status":"healthy"}}`), nil
		case r.URL.Path == "/v1/custom/ping":
			return jsonResp(200, `{"pong":true}`), nil
		default:
			return jsonResp(404, `{"error":{"code":"not_found","message":"unexpected route"}}`), nil
		}
	})

	var stdout, stderr bytes.Buffer
	deps := newTestDeps(cfgPath, &stdout, &stderr, rt)

	// 1. Auth login + status --verify + token exchange
	if err := Run(context.Background(), []string{
		"auth", "login",
		"--profile", "local",
		"--api-url", "http://127.0.0.1:4000",
		"--auth-url", "http://127.0.0.1:4001",
		"--client-id", "ac_local",
		"--client-secret", "sec_local",
	}, deps); err != nil {
		t.Fatalf("auth login: %v", err)
	}
	if err := Run(context.Background(), []string{"auth", "status", "--verify"}, deps); err != nil {
		t.Fatalf("auth status --verify: %v", err)
	}
	if err := Run(context.Background(), []string{"auth", "token", "--audience", "aether-compute", "--scope", "compute:services/*:read"}, deps); err != nil {
		t.Fatalf("auth token: %v", err)
	}
	if !strings.Contains(stdout.String(), "tok-oauth") {
		t.Fatalf("expected exchanged token in output: %s", stdout.String())
	}

	// 2. Compute: services list, env set preserving secret envelope, deploy --static --wait
	if err := Run(context.Background(), []string{"compute", "services", "list"}, deps); err != nil {
		t.Fatalf("compute services list: %v", err)
	}
	if err := Run(context.Background(), []string{"compute", "env", "set", "svc_1", "NEW_KEY=hello", "--previews"}, deps); err != nil {
		t.Fatalf("compute env set: %v", err)
	}
	vars, _ := envPutBody["variables"].([]any)
	foundSecretPreserved := false
	for _, raw := range vars {
		m := raw.(map[string]any)
		if m["key"] == "DB_PASS" {
			if _, hasVal := m["value"]; hasVal {
				t.Fatalf("expected existing secret DB_PASS value to be omitted, got %v", m)
			}
			foundSecretPreserved = m["available_in_previews"] == true
		}
	}
	if !foundSecretPreserved {
		t.Fatalf("DB_PASS not preserved properly: %v", vars)
	}
	if err := Run(context.Background(), []string{"compute", "deploy", "svc_1", "--static", staticDir, "--wait"}, deps); err != nil {
		t.Fatalf("compute deploy --static: %v", err)
	}
	if !strings.Contains(stdout.String(), "static_release=cmp_srel_9") {
		t.Fatalf("expected static_release=cmp_srel_9 in output:\n%s", stdout.String())
	}

	// 3. DB, KV, Storage (3-step upload + 2-step download), Events, Webhooks, Notifications, Identity, API
	dlPath := filepath.Join(tmp, "out.txt")
	cmds := [][]string{
		{"db", "instances", "list"},
		{"kv", "instances", "list"},
		{"storage", "upload", uploadFile, "--namespace", "ns_1", "--key", "docs/hello.txt", "--content-type", "text/plain"},
		{"storage", "download", "obj_1", "--output", dlPath},
		{"events", "types", "list"},
		{"webhooks", "subscriptions", "list"},
		{"notifications", "reputation"},
		{"identity", "discovery"},
		{"api", "POST", "/v1/custom/ping", "--platform", "compute", "--data", `{"hi":true}`},
	}
	for _, args := range cmds {
		if err := Run(context.Background(), args, deps); err != nil {
			t.Fatalf("command %v failed: %v", args, err)
		}
	}
	gotDL, err := os.ReadFile(dlPath)
	if err != nil || string(gotDL) != "hello storage" {
		t.Fatalf("unexpected downloaded file content: %q (err=%v)", string(gotDL), err)
	}
	if !strings.Contains(stdout.String(), `"pong": true`) {
		t.Fatalf("expected api ping output in stdout:\n%s", stdout.String())
	}
}
