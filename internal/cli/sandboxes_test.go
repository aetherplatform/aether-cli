package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aetherplatform/aether-cli/internal/config"
)

func TestSandboxesCLICommands(t *testing.T) {
	seen := []string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Method+" "+r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/sandboxes/templates":
			if r.Header.Get("Idempotency-Key") == "" {
				t.Errorf("expected auto-generated Idempotency-Key on templates create")
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"id": "sbxt_1"}})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/sandboxes/templates":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []any{}})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/sandboxes/templates/sbxt_1":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"id": "sbxt_1"}})
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/sandboxes/templates/sbxt_1":
			_ = json.NewEncoder(w).Encode(map[string]any{"deleted": true, "template_id": "sbxt_1"})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/sandboxes":
			if r.Header.Get("Idempotency-Key") == "" {
				t.Errorf("expected auto-generated Idempotency-Key on create")
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"id": "sbx_1"}})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/sandboxes":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []any{}})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/sandboxes/sbx_1":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"id": "sbx_1"}, "ports": []any{}})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/sandboxes/sbx_1/extend":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"id": "sbx_1"}})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/sandboxes/sbx_1/pause":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"status": "paused"}})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/sandboxes/sbx_1/resume":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"status": "running"}})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/sandboxes/sbx_1/exec":
			_ = json.NewEncoder(w).Encode(map[string]any{"exec_id": "sbxe_1", "exit_code": 0, "stdout": "ok\n"})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/sandboxes/sbx_1/files/list":
			_ = json.NewEncoder(w).Encode(map[string]any{"path": "/workspace", "entries": []any{}})
		case r.Method == http.MethodPut && r.URL.Path == "/v1/sandboxes/sbx_1/files":
			_ = json.NewEncoder(w).Encode(map[string]any{"path": "/workspace/a.txt", "size_bytes": 2})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/sandboxes/sbx_1/files":
			_ = json.NewEncoder(w).Encode(map[string]any{"path": "/workspace/a.txt", "content_base64": "b2s="})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/sandboxes/sbx_1/ports":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"port": 3000}, "preview_token": "sbxtok_1"})
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/sandboxes/sbx_1/ports/3000":
			_ = json.NewEncoder(w).Encode(map[string]any{"closed": true, "sandbox_id": "sbx_1", "port": 3000})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/sandboxes/sbx_1/audit-logs":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []any{}})
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/sandboxes/sbx_1":
			_ = json.NewEncoder(w).Encode(map[string]any{"deleted": true, "status": "stopped"})
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	// Verify config set sandboxes_url
	prof := &config.Profile{}
	if err := config.SetProfileField(prof, "sandboxes_url", srv.URL); err != nil {
		t.Fatalf("SetProfileField sandboxes_url: %v", err)
	}
	if prof.PlatformURLs["sandboxes"] != srv.URL {
		t.Fatalf("expected PlatformURLs[sandboxes]=%s, got %q", srv.URL, prof.PlatformURLs["sandboxes"])
	}

	run := func(args ...string) {
		t.Helper()
		var out, errBuf bytes.Buffer
		common := []string{"--api-url", srv.URL, "--token", "tok-test", "--allow-insecure-http"}
		var full []string
		splitIdx := -1
		for i, a := range args {
			if a == "--" {
				splitIdx = i
				break
			}
		}
		if splitIdx >= 0 {
			full = append(full, args[:splitIdx]...)
			full = append(full, common...)
			full = append(full, args[splitIdx:]...)
		} else {
			full = append(full, args...)
			full = append(full, common...)
		}
		deps := Deps{
			Stdout: &out,
			Stderr: &errBuf,
			Getenv: func(string) string { return "" },
			NewKey: func() (string, error) { return "idem-cli-sbx", nil },
		}
		if err := Run(context.Background(), full, deps); err != nil {
			t.Fatalf("Run(%v) failed: %v (stderr: %s)", args, err, errBuf.String())
		}
	}

	run("sandboxes", "templates", "create", "--slug", "custom-py", "--image-ref", "registry.useaether.co/acme/py@sha256:"+strings.Repeat("a", 64))
	run("sandboxes", "templates", "list", "--limit", "10")
	run("sandboxes", "templates", "get", "sbxt_1")
	run("sandboxes", "templates", "delete", "sbxt_1")
	run("sandboxes", "create", "--template", "python-3.12", "--cpu", "1000", "--memory", "1024", "--network-policy", "egress_allowlist", "--egress-allowlist", "pypi.org", "--env", "FOO=bar")
	run("sandboxes", "list", "--status", "running", "--limit", "10")
	run("sandboxes", "get", "sbx_1")
	run("sandboxes", "extend", "sbx_1", "--seconds", "600")
	run("sandboxes", "pause", "sbx_1")
	run("sandboxes", "resume", "sbx_1")
	run("sandboxes", "exec", "sbx_1", "--cwd", "/workspace", "--", "python3", "-c", "print(1)")
	run("sandboxes", "files", "list", "sbx_1", "--path", "/workspace")
	run("sandboxes", "files", "write", "sbx_1", "--path", "/workspace/a.txt", "--content", "ok")
	run("sandboxes", "files", "read", "sbx_1", "--path", "/workspace/a.txt")
	run("sandboxes", "ports", "expose", "sbx_1", "--port", "3000", "--auth-mode", "token")
	run("sandboxes", "ports", "close", "sbx_1", "3000")
	run("sandboxes", "audit-logs", "sbx_1", "--limit", "5")
	run("sandboxes", "delete", "sbx_1")

	if len(seen) != 18 {
		t.Fatalf("expected 18 HTTP calls, got %d: %s", len(seen), strings.Join(seen, ", "))
	}
}
