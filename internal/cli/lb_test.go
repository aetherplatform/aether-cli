package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
)

func TestLBCommandsAllResourcesAndValidation(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")

	var seen []string
	var lastIdem string
	var splitBody map[string]any
	var hcBody map[string]any

	rt := rtFunc(func(r *http.Request) (*http.Response, error) {
		seen = append(seen, r.Method+" "+r.URL.Path)
		lastIdem = r.Header.Get("Idempotency-Key")
		var raw []byte
		if r.Body != nil {
			raw, _ = io.ReadAll(r.Body)
		}

		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/lb/balancers":
			if lastIdem == "" {
				t.Fatalf("expected Idempotency-Key on POST %s", r.URL.Path)
			}
			return jsonResp(201, `{"data":{"id":"lb_1","name":"edge-api","mode":"l7_http","status":"active","managed_hostname":"lb-edge-api-a1b2.useaether.run"}}`), nil
		case r.Method == http.MethodGet && r.URL.Path == "/v1/lb/balancers":
			return jsonResp(200, `{"data":[{"id":"lb_1","name":"edge-api","mode":"l7_http","status":"active","managed_hostname":"lb-edge-api-a1b2.useaether.run"}],"next_cursor":null}`), nil
		case r.Method == http.MethodGet && r.URL.Path == "/v1/lb/balancers/lb_1":
			return jsonResp(200, `{"data":{"id":"lb_1","name":"edge-api"}}`), nil
		case r.Method == http.MethodPut && r.URL.Path == "/v1/lb/balancers/lb_1/traffic-split":
			_ = json.Unmarshal(raw, &splitBody)
			return jsonResp(200, `{"data":{"id":"lb_1"}}`), nil
		case r.Method == http.MethodPost && r.URL.Path == "/v1/lb/balancers/lb_1/pools":
			return jsonResp(201, `{"data":{"id":"lbp_1","name":"stable"}}`), nil
		case r.Method == http.MethodGet && r.URL.Path == "/v1/lb/balancers/lb_1/pools":
			return jsonResp(200, `{"data":[{"id":"lbp_1","name":"stable","algorithm":"weighted_round_robin","affinity":"cookie","proxy_protocol_v2":false}]}`), nil
		case r.Method == http.MethodPost && r.URL.Path == "/v1/lb/pools/lbp_1/targets":
			return jsonResp(201, `{"data":{"id":"lbt_1"}}`), nil
		case r.Method == http.MethodPut && r.URL.Path == "/v1/lb/pools/lbp_1/health-check":
			_ = json.Unmarshal(raw, &hcBody)
			return jsonResp(200, `{"data":{"protocol":"http","path":"/readyz"}}`), nil
		case r.Method == http.MethodGet && r.URL.Path == "/v1/lb/pools/lbp_1/health":
			return jsonResp(200, `{"data":{"pool_id":"lbp_1","targets":{"lbt_1":{"status":"healthy"}}}}`), nil
		case r.Method == http.MethodPost && r.URL.Path == "/v1/lb/balancers/lb_1/rules":
			return jsonResp(201, `{"data":{"id":"lbr_1"}}`), nil
		case r.Method == http.MethodGet && r.URL.Path == "/v1/lb/balancers/lb_1/rules":
			return jsonResp(200, `{"data":[{"id":"lbr_1","priority":10,"action_kind":"forward","match":{"path":"/api"}}]}`), nil
		case r.Method == http.MethodPost && r.URL.Path == "/v1/lb/balancers/lb_1/domains":
			return jsonResp(201, `{"data":{"id":"lbd_1","hostname":"api.example.com","verification_status":"pending"}}`), nil
		case r.Method == http.MethodPost && r.URL.Path == "/v1/lb/domains/lbd_1/verify":
			return jsonResp(200, `{"data":{"id":"lbd_1","verification_status":"active"}}`), nil
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/lb/balancers/lb_1/domains/lbd_1":
			return jsonResp(204, ""), nil
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/lb/balancers/lb_1":
			return jsonResp(204, ""), nil
		default:
			return jsonResp(404, `{"error":{"code":"not_found","message":"unexpected route"}}`), nil
		}
	})

	run := func(args ...string) (string, error) {
		var stdout, stderr bytes.Buffer
		deps := newTestDeps(cfgPath, &stdout, &stderr, rt)
		base := append(args, "--api-url", "http://127.0.0.1:4090", "--token", "tok_lb_test")
		err := Run(context.Background(), base, deps)
		return stdout.String(), err
	}

	if _, err := run("lb", "balancers", "create", "--name", "edge-api", "--mode", "l7_http"); err != nil {
		t.Fatalf("create balancer failed: %v", err)
	}
	out, err := run("lb", "balancers", "list")
	if err != nil || !strings.Contains(out, "lb-edge-api-a1b2.useaether.run") {
		t.Fatalf("list balancers failed: err=%v out=%s", err, out)
	}
	if _, err := run("lb", "balancers", "get", "lb_1"); err != nil {
		t.Fatalf("get balancer failed: %v", err)
	}

	// Client-side validation rejects traffic splits != 10000 bps
	if _, err := run("lb", "traffic-split", "lb_1", "--split", "lbp_1=9000,lbp_2=500"); err == nil {
		t.Fatalf("expected non-10000 bps traffic split to fail client-side")
	}
	if _, err := run("lb", "traffic-split", "lb_1", "--split", "lbp_1=9000,lbp_2=1000"); err != nil {
		t.Fatalf("valid traffic-split failed: %v", err)
	}
	if len(asSlice(splitBody["splits"])) != 2 {
		t.Fatalf("expected 2 splits, got %#v", splitBody)
	}

	if _, err := run("lb", "pools", "create", "lb_1", "--name", "stable", "--affinity", "cookie"); err != nil {
		t.Fatalf("create pool failed: %v", err)
	}
	if _, err := run("lb", "pools", "list", "lb_1"); err != nil {
		t.Fatalf("list pools failed: %v", err)
	}
	if _, err := run("lb", "targets", "add", "lbp_1", "--kind", "compute_service", "--service-id", "cmp_svc_app"); err != nil {
		t.Fatalf("add compute target failed: %v", err)
	}
	if _, err := run("lb", "targets", "add", "lbp_1", "--kind", "external_origin", "--host", "origin.example.com", "--port", "443"); err != nil {
		t.Fatalf("add external target failed: %v", err)
	}
	if _, err := run("lb", "health", "set-check", "lbp_1", "--protocol", "http", "--path", "/readyz", "--expected-statuses", "200,204"); err != nil {
		t.Fatalf("set-check failed: %v", err)
	}
	if hcBody["path"] != "/readyz" {
		t.Fatalf("unexpected health-check body: %#v", hcBody)
	}
	if _, err := run("lb", "health", "get", "lbp_1"); err != nil {
		t.Fatalf("health get failed: %v", err)
	}
	if _, err := run("lb", "rules", "create", "lb_1", "--priority", "10", "--action", "forward", "--path", "/api", "--split", "lbp_1=10000", "--split-sticky"); err != nil {
		t.Fatalf("rules create failed: %v", err)
	}
	if _, err := run("lb", "rules", "list", "lb_1"); err != nil {
		t.Fatalf("rules list failed: %v", err)
	}
	if _, err := run("lb", "domains", "add", "lb_1", "--hostname", "api.example.com"); err != nil {
		t.Fatalf("domains add failed: %v", err)
	}
	if _, err := run("lb", "domains", "verify", "lbd_1"); err != nil {
		t.Fatalf("domains verify failed: %v", err)
	}
	if _, err := run("lb", "domains", "delete", "lb_1", "lbd_1"); err != nil {
		t.Fatalf("domains delete failed: %v", err)
	}
	if _, err := run("lb", "balancers", "delete", "lb_1"); err != nil {
		t.Fatalf("balancers delete failed: %v", err)
	}
	if len(seen) != 16 {
		t.Fatalf("expected 16 HTTP requests, got %d: %v", len(seen), seen)
	}
}
