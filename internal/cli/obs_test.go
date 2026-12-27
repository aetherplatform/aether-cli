package cli

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestObsCommandsRoundTrip(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/observability/logs":
			_, _ = w.Write([]byte(`{"data":[],"next_cursor":null}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/observability/metrics":
			_, _ = w.Write([]byte(`{"data":[]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/observability/traces":
			_, _ = w.Write([]byte(`{"data":[]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/observability/traces/4bf92f3577b34da6a3ce929d0e0e4736":
			_, _ = w.Write([]byte(`{"data":[]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/observability/drains":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"data":{"id":"obs_drn_1"},"signing_secret":"obssec_1"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/observability/drains":
			_, _ = w.Write([]byte(`{"data":[{"id":"obs_drn_1"}]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/observability/drains/obs_drn_1/test":
			_, _ = w.Write([]byte(`{"data":{"ok":true,"destination_kind":"https_ndjson","latency_ms":10}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/observability/drains/obs_drn_1/rotate-secret":
			_, _ = w.Write([]byte(`{"data":{"id":"obs_drn_1"},"signing_secret":"obssec_2"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/observability/alerts/rules":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"data":{"id":"obs_alr_1"}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/observability/alerts/rules":
			_, _ = w.Write([]byte(`{"data":[{"id":"obs_alr_1"}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/observability/alerts/incidents":
			_, _ = w.Write([]byte(`{"data":[{"id":"obs_inc_1"}]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/observability/alerts/incidents/obs_inc_1/ack":
			_, _ = w.Write([]byte(`{"data":{"id":"obs_inc_1","status":"acknowledged"}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/observability/alerts/silences":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"data":{"id":"obs_sil_1"}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/observability/alerts/silences":
			_, _ = w.Write([]byte(`{"data":[{"id":"obs_sil_1"}]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":{"code":"not_found","message":"unexpected"}}`))
		}
	}))
	defer srv.Close()

	run := func(nested bool, args ...string) {
		t.Helper()
		var out, errBuf bytes.Buffer
		var full []string
		if nested {
			full = append(full, args[0], args[1], args[2], "--api-url", srv.URL, "--token", "tok_test", "--allow-insecure-http")
			full = append(full, args[3:]...)
		} else {
			full = append(full, args[0], args[1], "--api-url", srv.URL, "--token", "tok_test", "--allow-insecure-http")
			full = append(full, args[2:]...)
		}
		if err := Run(context.Background(), full, Deps{Stdout: &out, Stderr: &errBuf}); err != nil {
			t.Fatalf("aether %v failed: %v (stderr: %s)", args, err, errBuf.String())
		}
	}

	run(false, "obs", "logs", "--platform", "compute")
	run(false, "obs", "metrics", "--metric", "latency_ms", "--aggregation", "p95")
	run(true, "obs", "traces", "list")
	run(true, "obs", "traces", "get", "4bf92f3577b34da6a3ce929d0e0e4736")
	run(true, "obs", "drains", "create", "--name", "siem", "--kind", "https_ndjson", "--endpoint", "https://logs.example.com")
	run(true, "obs", "drains", "list")
	run(true, "obs", "drains", "test", "obs_drn_1")
	run(true, "obs", "drains", "rotate-secret", "--overlap-hours", "24", "obs_drn_1")
	run(true, "obs", "alerts", "create", "--name", "high-err", "--metric", "log_error_count", "--operator", "gt", "--threshold", "5")
	run(true, "obs", "alerts", "list")
	run(true, "obs", "incidents", "list")
	run(true, "obs", "incidents", "ack", "obs_inc_1")
	run(true, "obs", "silences", "create", "--reason", "maint", "--starts-at", "2026-12-22T15:00:00Z", "--ends-at", "2026-12-22T16:00:00Z")
	run(true, "obs", "silences", "list")
}
