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

func TestBackupCLICommands(t *testing.T) {
	seen := []string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Method+" "+r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/db/backup/policies":
			if r.Header.Get("Idempotency-Key") == "" {
				t.Errorf("expected Idempotency-Key on policy create")
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"id": "bkp_pol_1"}})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/db/backup/policies":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []any{}, "next_cursor": nil})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/db/backup/policies/bkp_pol_1":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"id": "bkp_pol_1"}})
		case r.Method == http.MethodPatch && r.URL.Path == "/v1/db/backup/policies/bkp_pol_1":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"id": "bkp_pol_1", "status": "paused"}})
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/db/backup/policies/bkp_pol_1":
			_ = json.NewEncoder(w).Encode(map[string]any{"deleted": true, "policy_id": "bkp_pol_1", "pruned_recovery_points": 0, "status": "deleted"})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/db/backup/policies/bkp_pol_1/run":
			if r.Header.Get("Idempotency-Key") == "" {
				t.Errorf("expected Idempotency-Key on policy run")
			}
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"id": "bkp_pt_1"}})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/db/backup/recovery-points":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []any{}, "next_cursor": nil})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/db/backup/recovery-points/bkp_pt_1":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"id": "bkp_pt_1"}})
		case r.Method == http.MethodPatch && r.URL.Path == "/v1/db/backup/recovery-points/bkp_pt_1":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"id": "bkp_pt_1", "legal_hold": true}})
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/db/backup/recovery-points/bkp_pt_1":
			_ = json.NewEncoder(w).Encode(map[string]any{"deleted": true, "recovery_point_id": "bkp_pt_1", "status": "deleted"})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/db/backup/recovery-points/bkp_pt_1/restore":
			if r.Header.Get("Idempotency-Key") == "" {
				t.Errorf("expected Idempotency-Key on restore")
			}
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"id": "bkp_rst_1"}})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/db/backup/recovery-points/bkp_pt_1/drill":
			if r.Header.Get("Idempotency-Key") == "" {
				t.Errorf("expected Idempotency-Key on drill")
			}
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"id": "bkp_rst_2"}})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/db/backup/restore-jobs":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []any{}, "next_cursor": nil})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/db/backup/restore-jobs/bkp_rst_1":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"id": "bkp_rst_1"}})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/db/backup/posture":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"total_policies": 1}})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/db/backup/audit-logs":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []any{}, "next_cursor": nil})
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
			NewKey: func() (string, error) { return "idem-cli-bkp", nil },
		}
		if err := Run(context.Background(), full, deps); err != nil {
			t.Fatalf("Run(%v) failed: %v (stderr: %s)", args, err, errBuf.String())
		}
	}

	run("backup", "policies", "create", "--name", "db-daily", "--target-kind", "db_instance", "--target-id", "db_inst_1", "--region", "eu-north-1", "--schedule-kind", "daily", "--rpo-minutes", "1440", "--retention-days", "30")
	run("backup", "policies", "list", "--target-kind", "db_instance", "--limit", "10")
	run("backup", "policies", "get", "bkp_pol_1")
	run("backup", "policies", "update", "bkp_pol_1", "--status", "paused")
	run("backup", "policies", "run", "bkp_pol_1")
	run("backup", "points", "list", "--policy-id", "bkp_pol_1", "--limit", "10")
	run("backup", "points", "get", "bkp_pt_1")
	run("backup", "points", "legal-hold", "bkp_pt_1", "--enabled=true", "--reason", "audit")
	run("backup", "restore", "bkp_pt_1", "--destination-name", "db-restored")
	run("backup", "drill", "bkp_pt_1", "--reason", "monthly test")
	run("backup", "jobs", "list", "--job-kind", "drill", "--limit", "10")
	run("backup", "jobs", "get", "bkp_rst_1")
	run("backup", "posture")
	run("backup", "audit-logs", "--policy-id", "bkp_pol_1", "--limit", "10")
	run("backup", "points", "delete", "bkp_pt_1")
	run("backup", "policies", "delete", "bkp_pol_1")

	if len(seen) != 16 {
		t.Fatalf("expected 16 HTTP calls, got %d: %s", len(seen), strings.Join(seen, ", "))
	}
}
