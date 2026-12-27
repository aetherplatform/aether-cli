package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDBDataAPIAndRealtimeCLICommands(t *testing.T) {
	var seen []string
	var lastUserToken string
	var lastIdemKey string
	var lastDeleteBody map[string]any
	var lastPubBody map[string]any

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Method+" "+r.URL.RequestURI())
		if tok := r.Header.Get("X-Aether-User-Token"); tok != "" {
			lastUserToken = tok
		}
		if key := r.Header.Get("Idempotency-Key"); key != "" {
			lastIdemKey = key
		}
		bodyBytes, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/db/instances/dbi_1/data-api/config":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"instance_id": "dbi_1", "enabled": false, "require_rls": true, "allow_rpc": false, "exposed_schemas": []string{"public"}}})
		case r.Method == http.MethodPut && r.URL.Path == "/v1/db/instances/dbi_1/data-api/config":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"instance_id": "dbi_1", "enabled": true}})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/db/instances/dbi_1/data-api/schema":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"tables": []map[string]any{{"schema": "public", "name": "orders", "rls_enabled": true, "replica_identity": "full"}}}})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/db/instances/dbi_1/data-api/audit-logs":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []map[string]any{{"id": "aud_1", "action": "data_api.config.updated", "actor_id": "app_1", "created_at": "2026-12-26T00:00:00Z"}}})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/db/instances/dbi_1/data-api/query":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []map[string]any{{"id": "ord_1"}}, "meta": map[string]any{"returned": 1, "rls_mode": "end_user_jwt", "total_count": 1}})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/db/instances/dbi_1/data-api/tables/public/orders/rows":
			_ = json.NewEncoder(w).Encode(map[string]any{"affected_count": 1, "rls_mode": "trusted_server"})
		case r.Method == http.MethodPatch && r.URL.Path == "/v1/db/instances/dbi_1/data-api/tables/public/orders/rows":
			_ = json.NewEncoder(w).Encode(map[string]any{"affected_count": 1, "rls_mode": "trusted_server"})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/db/instances/dbi_1/data-api/tables/public/orders/delete":
			_ = json.Unmarshal(bodyBytes, &lastDeleteBody)
			_ = json.NewEncoder(w).Encode(map[string]any{"affected_count": 1, "rls_mode": "trusted_server"})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/db/instances/dbi_1/data-api/rpc/public/get_order_count":
			_ = json.NewEncoder(w).Encode(map[string]any{"result": 3, "rls_mode": "trusted_server"})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/db/instances/dbi_1/realtime/publications":
			_ = json.Unmarshal(bodyBytes, &lastPubBody)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"id": "pub_1", "name": "orders-live", "slot_name": "aether_rt_slot_1", "status": "active"}})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/db/instances/dbi_1/realtime/publications":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []map[string]any{{"id": "pub_1", "name": "orders-live", "database_name": "app", "status": "active", "slot_lag_bytes": 0}}})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/db/instances/dbi_1/realtime/publications/pub_1":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"id": "pub_1", "name": "orders-live", "slot_name": "aether_rt_slot_1", "status": "active", "slot_lag_bytes": 0}})
		case r.Method == http.MethodPatch && r.URL.Path == "/v1/db/instances/dbi_1/realtime/publications/pub_1":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"id": "pub_1", "status": "paused"}})
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/db/instances/dbi_1/realtime/publications/pub_1":
			_ = json.NewEncoder(w).Encode(map[string]any{"publication_id": "pub_1", "status": "deleted"})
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
			NewKey:     func() (string, error) { return "idem-dapi-1", nil },
		}
		full := append([]string{"db"}, args...)
		full = append(full, "--api-url", server.URL, "--token", "tok", "--allow-insecure-http")
		if err := Run(context.Background(), full, deps); err != nil {
			t.Fatalf("aether %v failed: %v (stderr=%s)", full, err, errBuf.String())
		}
		return out.String()
	}

	if out := run("data-api", "config", "get", "dbi_1"); !strings.Contains(out, "enabled=false") {
		t.Fatalf("unexpected config get output: %s", out)
	}
	if out := run("data-api", "config", "set", "dbi_1", "--enabled", "true", "--allow-rpc", "true", "--allowed-rpc", "public.get_order_count"); !strings.Contains(out, "enabled=true") {
		t.Fatalf("unexpected config set output: %s", out)
	}
	if out := run("data-api", "schema", "dbi_1", "--database", "app"); !strings.Contains(out, "orders") {
		t.Fatalf("unexpected schema output: %s", out)
	}
	if out := run("data-api", "audit-logs", "dbi_1", "--limit", "10"); !strings.Contains(out, "data_api.config.updated") {
		t.Fatalf("unexpected audit output: %s", out)
	}
	if out := run("data-api", "query", "dbi_1", "--table", "orders", "--user-token", "user.jwt.tok", "--count", "exact"); !strings.Contains(out, "rls_mode=end_user_jwt") {
		t.Fatalf("unexpected query output: %s", out)
	}
	if lastUserToken != "user.jwt.tok" {
		t.Fatalf("expected X-Aether-User-Token=user.jwt.tok, got %q", lastUserToken)
	}
	run("data-api", "rows", "insert", "dbi_1", "public", "orders", "--rows", `[{"id":"ord_1"}]`, "--on-conflict", "id")
	run("data-api", "rows", "update", "dbi_1", "public", "orders", "--filter", `{"id":"ord_1"}`, "--values", `{"status":"paid"}`)
	run("data-api", "rows", "delete", "dbi_1", "public", "orders", "--filter", `{"id":"ord_1"}`)
	if lastDeleteBody["filter"] == nil {
		t.Fatalf("expected filter in POST .../delete body, got %#v", lastDeleteBody)
	}
	if out := run("data-api", "rpc", "dbi_1", "public", "get_order_count", "--args", `{"status":"paid"}`, "--read-only"); !strings.Contains(out, "result=3") {
		t.Fatalf("unexpected rpc output: %s", out)
	}

	if out := run("realtime", "publications", "create", "dbi_1", "--name", "orders-live", "--realtime-app-id", "app_rt_1", "--realtime-namespace-id", "rt_ns_1", "--tables", "public.orders,public.items", "--redacted-columns", "password_hash"); !strings.Contains(out, "pub_1") {
		t.Fatalf("unexpected create pub output: %s", out)
	}
	if lastIdemKey != "idem-dapi-1" {
		t.Fatalf("expected Idempotency-Key=idem-dapi-1, got %q", lastIdemKey)
	}
	if len(asSlice(lastPubBody["tables"])) != 2 {
		t.Fatalf("expected 2 parsed tables, got %#v", lastPubBody["tables"])
	}
	if out := run("realtime", "publications", "list", "dbi_1"); !strings.Contains(out, "orders-live") {
		t.Fatalf("unexpected list pub output: %s", out)
	}
	run("realtime", "publications", "get", "dbi_1", "pub_1")
	if out := run("realtime", "publications", "update", "dbi_1", "pub_1", "--status", "paused"); !strings.Contains(out, "status=paused") {
		t.Fatalf("unexpected update pub output: %s", out)
	}
	if out := run("realtime", "publications", "delete", "dbi_1", "pub_1"); !strings.Contains(out, "status=deleted") {
		t.Fatalf("unexpected delete pub output: %s", out)
	}
}
