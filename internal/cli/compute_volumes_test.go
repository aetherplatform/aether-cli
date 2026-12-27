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

func TestComputeVolumesCLICommands(t *testing.T) {
	seen := []string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Method+" "+r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/compute/volumes":
			if r.Header.Get("Idempotency-Key") == "" {
				t.Errorf("expected Idempotency-Key on create")
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"id": "cmp_vol_1"}})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/compute/volumes":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []any{}})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/compute/volumes/cmp_vol_1":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"id": "cmp_vol_1"}})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/compute/volumes/cmp_vol_1/resize":
			if r.Header.Get("Idempotency-Key") == "" {
				t.Errorf("expected Idempotency-Key on resize")
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"id": "cmp_vol_1", "size_gib": 30}})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/compute/volumes/cmp_vol_1/attach":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"status": "attached"}})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/compute/volumes/cmp_vol_1/detach":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"status": "available"}})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/compute/volumes/cmp_vol_1/snapshots":
			if r.Header.Get("Idempotency-Key") == "" {
				t.Errorf("expected Idempotency-Key on snapshot create")
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"id": "cmp_vsnap_1"}})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/compute/volumes/cmp_vol_1/snapshots":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []any{}})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/compute/volume-snapshots/cmp_vsnap_1":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"id": "cmp_vsnap_1"}})
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/compute/volume-snapshots/cmp_vsnap_1":
			_ = json.NewEncoder(w).Encode(map[string]any{"deleted": true, "snapshot_id": "cmp_vsnap_1", "status": "deleted"})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/compute/volumes/cmp_vol_1/audit-logs":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []any{}})
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/compute/volumes/cmp_vol_1":
			_ = json.NewEncoder(w).Encode(map[string]any{"deleted": true, "volume_id": "cmp_vol_1", "status": "deleted"})
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	run := func(args ...string) {
		t.Helper()
		var out, errBuf bytes.Buffer
		full := append(append([]string{}, args...), "--api-url", srv.URL, "--token", "tok-test", "--allow-insecure-http")
		deps := Deps{
			Stdout: &out,
			Stderr: &errBuf,
			Getenv: func(string) string { return "" },
			NewKey: func() (string, error) { return "idem-cli-vol", nil },
		}
		if err := Run(context.Background(), full, deps); err != nil {
			t.Fatalf("Run(%v) failed: %v (stderr: %s)", args, err, errBuf.String())
		}
	}

	run("compute", "volumes", "create", "--name", "app-data", "--region", "eu-west-1", "--size-gib", "10")
	run("compute", "volumes", "list", "--region", "eu-west-1", "--limit", "10")
	run("compute", "volumes", "get", "cmp_vol_1")
	run("compute", "volumes", "resize", "cmp_vol_1", "--size-gib", "30")
	run("compute", "volumes", "attach", "cmp_vol_1", "--service", "cmp_svc_1", "--mount-path", "/data")
	run("compute", "volumes", "detach", "cmp_vol_1")
	run("compute", "volumes", "snapshots", "create", "cmp_vol_1", "--name", "snap-1")
	run("compute", "volumes", "snapshots", "list", "cmp_vol_1", "--limit", "10")
	run("compute", "volumes", "snapshots", "get", "cmp_vsnap_1")
	run("compute", "volumes", "snapshots", "delete", "cmp_vsnap_1")
	run("compute", "volumes", "audit-logs", "cmp_vol_1", "--limit", "10")
	run("compute", "volumes", "delete", "cmp_vol_1")

	if len(seen) != 12 {
		t.Fatalf("expected 12 HTTP calls, got %d: %s", len(seen), strings.Join(seen, ", "))
	}
}
