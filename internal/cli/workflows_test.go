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

func TestWorkflowsCLICommands(t *testing.T) {
	seen := []string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Method+" "+r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/workflows":
			if r.Header.Get("Idempotency-Key") == "" {
				t.Errorf("expected auto-generated Idempotency-Key on create")
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"id": "wfl_1"}, "signing_secret": "wfsec_1"})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/workflows":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []any{}})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/workflows/wfl_1":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"id": "wfl_1"}})
		case r.Method == http.MethodPatch && r.URL.Path == "/v1/workflows/wfl_1":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"id": "wfl_1", "max_concurrency": 15}})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/workflows/wfl_1/pause":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"status": "paused"}})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/workflows/wfl_1/resume":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"status": "active"}})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/workflows/wfl_1/rotate-secret":
			_ = json.NewEncoder(w).Encode(map[string]any{"signing_secret": "wfsec_2"})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/workflows/wfl_1/runs":
			if r.Header.Get("Idempotency-Key") == "" {
				t.Errorf("expected Idempotency-Key on trigger")
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"id": "wfr_1"}})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/workflows/wfl_1/runs":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []any{}})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/workflows/runs/wfr_1":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"id": "wfr_1"}, "steps": []any{}})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/workflows/runs/wfr_1/cancel":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"status": "cancelled"}})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/workflows/runs/wfr_1/replay":
			if r.Header.Get("Idempotency-Key") == "" {
				t.Errorf("expected Idempotency-Key on replay")
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"id": "wfr_2"}})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/workflows/events":
			if r.Header.Get("Idempotency-Key") == "" {
				t.Errorf("expected Idempotency-Key on events publish")
			}
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(map[string]any{"event_id": "wfev_1", "woken_runs": 1})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/workflows/wfl_1/audit-logs":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []any{}})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/workflows/wfl_1/metrics":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"completed_runs": 2}})
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/workflows/wfl_1":
			_ = json.NewEncoder(w).Encode(map[string]any{"deleted": true, "status": "deleting"})
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	// Verify config set workflows_url
	prof := &config.Profile{}
	if err := config.SetProfileField(prof, "workflows_url", srv.URL); err != nil {
		t.Fatalf("SetProfileField workflows_url: %v", err)
	}
	if prof.PlatformURLs["workflows"] != srv.URL {
		t.Fatalf("expected PlatformURLs[workflows]=%s, got %q", srv.URL, prof.PlatformURLs["workflows"])
	}

	run := func(args ...string) {
		t.Helper()
		var out, errBuf bytes.Buffer
		full := append(append([]string{}, args...), "--api-url", srv.URL, "--token", "tok-test", "--allow-insecure-http")
		deps := Deps{
			Stdout: &out,
			Stderr: &errBuf,
			Getenv: func(string) string { return "" },
			NewKey: func() (string, error) { return "idem-cli-wf", nil },
		}
		if err := Run(context.Background(), full, deps); err != nil {
			t.Fatalf("Run(%v) failed: %v (stderr: %s)", args, err, errBuf.String())
		}
	}

	run("workflows", "create", "--name", "order-flow", "--url", "https://worker.example.com/step", "--header", "x-auth=tok")
	run("workflows", "list", "--status", "active", "--limit", "10")
	run("workflows", "get", "wfl_1")
	run("workflows", "update", "wfl_1", "--max-concurrency", "15")
	run("workflows", "pause", "wfl_1")
	run("workflows", "resume", "wfl_1")
	run("workflows", "rotate-secret", "wfl_1")
	run("workflows", "trigger", "wfl_1", "--input", `{"order_id":"o1"}`, "--delay", "10")
	run("workflows", "runs", "list", "wfl_1", "--status", "queued")
	run("workflows", "runs", "get", "wfr_1")
	run("workflows", "runs", "cancel", "wfr_1")
	run("workflows", "runs", "replay", "wfr_1", "--from-step", "s2")
	run("workflows", "events", "publish", "--name", "order.approved", "--match-key", "o1", "--payload", `{"ok":true}`)
	run("workflows", "audit", "wfl_1", "--limit", "5")
	run("workflows", "metrics", "wfl_1")
	run("workflows", "delete", "wfl_1")

	if len(seen) != 16 {
		t.Fatalf("expected 16 HTTP calls, got %d: %s", len(seen), strings.Join(seen, ", "))
	}
}
