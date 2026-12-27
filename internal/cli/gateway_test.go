package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestGatewayCLICommands(t *testing.T) {
	var seen []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Method+" "+r.URL.RequestURI())
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/gateway/gateways":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "gw_1", "name": "Public API", "managed_hostname": "gw-public-a1b2.useaether.run", "status": "active"})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/gateway/gateways/gw_1/routes":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "gwr_1", "priority": 10, "path_pattern": "/v1"})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/gateway/gateways/gw_1/policies":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "gwp_1", "name": "rl"})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/gateway/gateways/gw_1/keys":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"key":     map[string]any{"id": "gwk_1", "key_prefix": "agw_live_abc"},
				"api_key": "agw_live_once_secret",
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/gateway/keys/gwk_1/rotate":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"key":     map[string]any{"id": "gwk_1", "key_prefix": "agw_live_def", "prev_expires_at": "2026-12-26T08:00:00Z"},
				"api_key": "agw_live_two_secret",
			})
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/gateway/keys/gwk_1":
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "gwk_1", "status": "revoked"})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/gateway/gateways/gw_1/domains":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "gwd_1", "hostname": "api.example.com", "status": "pending"})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/gateway/domains/gwd_1/verify":
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "gwd_1", "hostname": "api.example.com", "status": "active"})
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/gateway/domains/gwd_1":
			_ = json.NewEncoder(w).Encode(map[string]any{"deleted": true, "id": "gwd_1"})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/gateway/gateways/gw_1/audit-logs":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []map[string]any{{"id": "gwa_1", "action": "gateway.created", "actor_type": "application", "resource_id": "gw_1", "created_at": "2026-12-25T08:00:00Z"}}})
		default:
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]any{})
		}
	}))
	defer server.Close()

	run := func(args ...string) string {
		t.Helper()
		var out, errBuf bytes.Buffer
		deps := Deps{
			Getenv:     func(string) string { return "" },
			Stdout:     &out,
			Stderr:     &errBuf,
			HTTPClient: server.Client(),
			NewKey:     func() (string, error) { return "idem-test", nil },
		}
		full := append([]string{"gateway"}, args...)
		full = append(full, "--api-url", server.URL, "--token", "tok", "--allow-insecure-http")
		if err := Run(context.Background(), full, deps); err != nil {
			t.Fatalf("aether %v failed: %v (stderr=%s)", full, err, errBuf.String())
		}
		return out.String()
	}

	if out := run("create", "--name", "Public API", "--api-key-header", "x-custom-key"); !strings.Contains(out, "gw_1") {
		t.Fatalf("unexpected create output: %s", out)
	}
	if out := run("routes", "create", "gw_1", "--name", "r1", "--priority", "10", "--match-type", "prefix", "--path", "/v1", "--upstream-kind", "compute_service", "--upstream-ref", "svc_1", "--auth-mode", "api_key", "--strip-prefix"); !strings.Contains(out, "gwr_1") {
		t.Fatalf("unexpected route output: %s", out)
	}
	if out := run("policies", "create", "gw_1", "--name", "rl", "--rate-limit-requests", "100", "--rate-limit-window", "60", "--rate-limit-key-by", "api_key"); !strings.Contains(out, "gwp_1") {
		t.Fatalf("unexpected policy output: %s", out)
	}
	if out := run("keys", "create", "gw_1", "--name", "k1", "--scopes", "orders:read"); !strings.Contains(out, "agw_live_once_secret") {
		t.Fatalf("expected one-time api_key in create output: %s", out)
	}
	if out := run("keys", "rotate", "gwk_1"); !strings.Contains(out, "agw_live_two_secret") {
		t.Fatalf("expected one-time api_key in rotate output: %s", out)
	}
	run("keys", "revoke", "gwk_1")
	run("domains", "create", "gw_1", "--hostname", "api.example.com")
	if out := run("domains", "verify", "gwd_1"); !strings.Contains(out, "active") {
		t.Fatalf("unexpected verify output: %s", out)
	}
	run("domains", "delete", "gwd_1")
	if out := run("audit-logs", "list", "gw_1", "--limit", "10", "--json"); !strings.Contains(out, "gwa_1") {
		t.Fatalf("unexpected audit-logs json output: %s", out)
	}
	if len(seen) != 10 {
		t.Fatalf("expected 10 HTTP calls, got %d: %v", len(seen), seen)
	}
}
