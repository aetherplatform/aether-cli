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

func TestAICLICommands(t *testing.T) {
	var seen []string
	var providerCreateBody map[string]any
	var routeCreateBody map[string]any
	var rotateKeyBody map[string]any

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Method+" "+r.URL.RequestURI())
		bodyBytes, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/ai-gateway/gateways":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":               "aig_1",
				"name":             "Inference",
				"managed_hostname": "aig-inference-a1b2.useaether.run",
				"status":           "active",
				"cache_epoch":      1,
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/ai-gateway/gateways":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []map[string]any{{
					"id":                    "aig_1",
					"name":                  "Inference",
					"status":                "active",
					"delinquency_suspended": false,
					"cache_epoch":           1,
					"managed_hostname":      "aig-inference-a1b2.useaether.run",
				}},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/ai-gateway/gateways/aig_1":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":               "aig_1",
				"name":             "Inference",
				"status":           "active",
				"managed_hostname": "aig-inference-a1b2.useaether.run",
				"cache_epoch":      1,
				"fail_mode":        "local_fallback",
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/ai-gateway/gateways/aig_1/cache/purge":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"gateway_id":  "aig_1",
				"cache_epoch": 2,
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/ai-gateway/gateways/aig_1/providers":
			_ = json.Unmarshal(bodyBytes, &providerCreateBody)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":          "aip_1",
				"name":        "primary-model",
				"protocol":    "chat_completions_v1",
				"has_api_key": true,
				"key_version": 1,
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/ai-gateway/providers/aip_1/rotate-key":
			_ = json.Unmarshal(bodyBytes, &rotateKeyBody)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":          "aip_1",
				"key_version": 2,
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/ai-gateway/gateways/aig_1/routes":
			_ = json.Unmarshal(bodyBytes, &routeCreateBody)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":            "air_1",
				"priority":      10,
				"model_pattern": "chat-fast",
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/ai-gateway/gateways/aig_1/keys":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"key":     map[string]any{"id": "aik_1", "key_prefix": "aig_live_abc"},
				"api_key": "aig_live_once_secret",
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/ai-gateway/keys/aik_1/rotate":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"key":     map[string]any{"id": "aik_1", "key_prefix": "aig_live_def", "prev_expires_at": "2026-12-26T08:00:00Z"},
				"api_key": "aig_live_two_secret",
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/ai-gateway/gateways/aig_1/domains":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":       "aid_1",
				"hostname": "ai.example.com",
				"status":   "pending",
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/ai-gateway/domains/aid_1/verify":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":       "aid_1",
				"hostname": "ai.example.com",
				"status":   "active",
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/ai-gateway/gateways/aig_1/audit-logs":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []map[string]any{{
					"id":          "aia_1",
					"action":      "ai_gateway.created",
					"actor_type":  "application",
					"resource_id": "aig_1",
					"created_at":  "2026-12-25T08:00:00Z",
				}},
			})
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
			NewKey:     func() (string, error) { return "idem-ai-test", nil },
		}
		full := append([]string{"ai"}, args...)
		full = append(full, "--api-url", server.URL, "--token", "tok", "--allow-insecure-http")
		if err := Run(context.Background(), full, deps); err != nil {
			t.Fatalf("aether %v failed: %v (stderr=%s)", full, err, errBuf.String())
		}
		return out.String()
	}

	if out := run("create", "--name", "Inference", "--cache-enabled", "--rpm-limit", "120"); !strings.Contains(out, "aig_1") {
		t.Fatalf("unexpected create output: %s", out)
	}
	if out := run("list"); !strings.Contains(out, "aig_1") {
		t.Fatalf("unexpected list output: %s", out)
	}
	if out := run("get", "aig_1"); !strings.Contains(out, "local_fallback") {
		t.Fatalf("unexpected get output: %s", out)
	}
	if out := run("purge-cache", "aig_1"); !strings.Contains(out, "cache_epoch=2") {
		t.Fatalf("unexpected purge-cache output: %s", out)
	}
	if out := run("providers", "create", "aig_1", "--name", "primary-model", "--protocol", "chat_completions_v1", "--base-url", "https://inference.example.com/v1", "--api-key", "sk-test", "--auth-header-name", "authorization", "--auth-header-prefix", "Bearer ", "--inject-stream-usage-opt=false", "--default-headers", `{"x-tenant":"acme"}`, "--pricing", `{"default":{"input_micro_usd_per_1k":100}}`); !strings.Contains(out, "aip_1") {
		t.Fatalf("unexpected provider create output: %s", out)
	}
	if providerCreateBody["inject_stream_usage_opt"] != false || providerCreateBody["auth_header_name"] != "authorization" {
		t.Fatalf("unexpected provider body: %+v", providerCreateBody)
	}
	if out := run("providers", "rotate-key", "aip_1", "--api-key", "sk-rotated"); !strings.Contains(out, "key_version=2") {
		t.Fatalf("unexpected rotate-key output: %s", out)
	}
	if rotateKeyBody["api_key"] != "sk-rotated" {
		t.Fatalf("unexpected rotate-key body: %+v", rotateKeyBody)
	}
	if out := run("routes", "create", "aig_1", "--name", "fast", "--priority", "10", "--endpoint-kind", "chat_completions", "--model-pattern", "chat-fast", "--provider-id", "aip_1", "--upstream-model", "model-v1", "--timeout-ms", "15000"); !strings.Contains(out, "air_1") {
		t.Fatalf("unexpected route create output: %s", out)
	}
	targets, ok := routeCreateBody["targets"].([]any)
	if !ok || len(targets) != 1 {
		t.Fatalf("unexpected route targets body: %+v", routeCreateBody)
	}
	if out := run("keys", "create", "aig_1", "--name", "app-key", "--allowed-models", "chat-fast"); !strings.Contains(out, "aig_live_once_secret") {
		t.Fatalf("expected one-time api_key in create output: %s", out)
	}
	if out := run("keys", "rotate", "aik_1"); !strings.Contains(out, "aig_live_two_secret") {
		t.Fatalf("expected one-time api_key in rotate output: %s", out)
	}
	run("domains", "create", "aig_1", "--hostname", "ai.example.com")
	if out := run("domains", "verify", "aid_1"); !strings.Contains(out, "active") {
		t.Fatalf("unexpected verify output: %s", out)
	}
	if out := run("audit-logs", "aig_1", "--limit", "10", "--json"); !strings.Contains(out, "aia_1") {
		t.Fatalf("unexpected audit-logs output: %s", out)
	}
	if len(seen) != 12 {
		t.Fatalf("expected 12 HTTP calls, got %d: %v", len(seen), seen)
	}
}
