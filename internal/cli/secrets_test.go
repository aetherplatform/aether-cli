package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestSecretsCommandsRoundTrip(t *testing.T) {
	var seen []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		_ = body
		seen = append(seen, r.Method+" "+r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/secrets/vaults":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"data":{"id":"sec_vlt_1","slug":"core","name":"Core","status":"active","active_dek_generation":1}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/secrets/vaults/sec_vlt_1/rotate-dek":
			_, _ = w.Write([]byte(`{"data":{"vault_id":"sec_vlt_1","previous_generation":1,"active_generation":2,"reencrypted_count":2}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/secrets/vaults/sec_vlt_1/items":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"data":{"id":"sec_itm_1","key":"API_KEY","kind":"secret","active_version":1,"is_expired":false}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/secrets/items/sec_itm_1/rollback":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"data":{"id":"sec_ver_2","version":2,"state":"active"}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/secrets/items/sec_itm_1/versions/1/revoke":
			_, _ = w.Write([]byte(`{"data":{"id":"sec_ver_1","version":1,"state":"revoked"}}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/secrets/items/sec_itm_1/versions/1":
			_, _ = w.Write([]byte(`{"data":{"id":"sec_ver_1","version":1,"state":"destroyed"}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/secrets/items/sec_itm_1/reveal":
			_, _ = w.Write([]byte(`{"data":{"item_id":"sec_itm_1","key":"API_KEY","value":"sk_live"}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/secrets/vaults/sec_vlt_1/config":
			_, _ = w.Write([]byte(`{"data":{"vault_id":"sec_vlt_1","configs":{},"flags":{}}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/secrets/vaults/sec_vlt_1/flags/evaluate":
			_, _ = w.Write([]byte(`{"data":{"vault_id":"sec_vlt_1","revision_seq":1,"flags":{"new_ui":true}}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/secrets/vaults/sec_vlt_1/audit":
			_, _ = w.Write([]byte(`{"data":[{"id":"sec_aud_1","action":"reveal"}],"next_cursor":null}`))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":{"code":"not_found","message":"unexpected"}}`))
		}
	}))
	defer srv.Close()

	run := func(args ...string) string {
		t.Helper()
		var out, errBuf bytes.Buffer
		var full []string
		if args[1] == "vaults" || args[1] == "items" || args[1] == "versions" || args[1] == "config" || args[1] == "flags" {
			full = append(full, args[0], args[1], args[2], "--api-url", srv.URL, "--token", "tok_test", "--allow-insecure-http")
			full = append(full, args[3:]...)
		} else {
			full = append(full, args[0], args[1], "--api-url", srv.URL, "--token", "tok_test", "--allow-insecure-http")
			full = append(full, args[2:]...)
		}
		if err := Run(context.Background(), full, Deps{Stdout: &out, Stderr: &errBuf}); err != nil {
			t.Fatalf("aether %v failed: %v (stderr: %s)", args, err, errBuf.String())
		}
		return out.String()
	}

	run("secrets", "vaults", "create", "--name", "Core", "--slug", "core")
	run("secrets", "vaults", "rotate-dek", "sec_vlt_1")
	run("secrets", "items", "create", "--key", "API_KEY", "--kind", "secret", "--value", "sk_live", "sec_vlt_1")
	run("secrets", "versions", "rollback", "--target-version", "1", "sec_itm_1")
	run("secrets", "versions", "revoke", "sec_itm_1", "1")
	run("secrets", "versions", "destroy", "sec_itm_1", "1")
	if !strings.Contains(run("secrets", "reveal", "sec_itm_1"), "sk_live") {
		t.Fatal("expected revealed value in output")
	}
	run("secrets", "config", "get", "--vault", "sec_vlt_1")
	run("secrets", "flags", "evaluate", "--vault", "sec_vlt_1", "--subject", "u_1", "--attr", "plan=pro")
	run("secrets", "audit", "--vault", "sec_vlt_1", "--limit", "10")

	if len(seen) != 10 {
		t.Fatalf("expected 10 HTTP calls, got %d: %v", len(seen), seen)
	}
}

func TestSecretsRunMemoryOnlyAndDenylist(t *testing.T) {
	var exportPayload map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPost && r.URL.Path == "/v1/secrets/vaults/sec_vlt_1/export" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
					"vault_id":     "sec_vlt_1",
					"context":      "runtime",
					"revision_seq": 1,
					"values":       exportPayload,
				},
			})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	// 1. Memory-only injection inside a clean temp dir leaves zero files on disk
	tmp := t.TempDir()
	origWD, _ := os.Getwd()
	if err := os.Chdir(tmp); err != nil {
		t.Fatalf("chdir: %v", err)
	}
	defer func() { _ = os.Chdir(origWD) }()

	exportPayload = map[string]string{"API_KEY": "sk_live_mem", "APP_PORT": "8080"}
	var out, errBuf bytes.Buffer
	err := Run(context.Background(), []string{
		"secrets", "run",
		"--vault", "sec_vlt_1",
		"--api-url", srv.URL,
		"--token", "tok_test",
		"--allow-insecure-http",
		"--", "/bin/sh", "-c", `printf "%s|%s" "$API_KEY" "$APP_PORT"`,
	}, Deps{Stdout: &out, Stderr: &errBuf})
	if err != nil {
		t.Fatalf("aether secrets run failed: %v (stderr: %s)", err, errBuf.String())
	}
	if out.String() != "sk_live_mem|8080" {
		t.Fatalf("expected sk_live_mem|8080, got %q", out.String())
	}
	entries, _ := os.ReadDir(tmp)
	if len(entries) != 0 {
		t.Fatalf("expected zero files written to disk, found %d", len(entries))
	}

	// 2. Dangerous env var (LD_PRELOAD) must fail closed without executing child
	exportPayload = map[string]string{"LD_PRELOAD": "/tmp/evil.so"}
	out.Reset()
	errBuf.Reset()
	err = Run(context.Background(), []string{
		"secrets", "run",
		"--vault", "sec_vlt_1",
		"--api-url", srv.URL,
		"--token", "tok_test",
		"--allow-insecure-http",
		"--", "/bin/sh", "-c", "echo SHOULD_NOT_RUN",
	}, Deps{Stdout: &out, Stderr: &errBuf})
	if err == nil || !strings.Contains(err.Error(), "secrets_forbidden_env_key") {
		t.Fatalf("expected secrets_forbidden_env_key error, got %v", err)
	}
	if strings.Contains(out.String(), "SHOULD_NOT_RUN") {
		t.Fatal("child command executed despite forbidden env var")
	}
}
