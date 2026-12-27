package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestComputeMeshCommandsRoundTrip(t *testing.T) {
	var seen []string
	var lastPut map[string]any

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		seen = append(seen, r.Method+" "+r.URL.RequestURI()+" idem="+r.Header.Get("Idempotency-Key"))
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/compute/mesh/services":
			_, _ = w.Write([]byte(`{"data":[{"service_id":"cmp_svc_1","service_name":"billing","mesh_enabled":true,"mesh_fqdn":"billing.m0123456789abcdef.aether.internal"}],"mesh_slug":"m0123456789abcdef","mesh_domain":"m0123456789abcdef.aether.internal","next_cursor":null}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/compute/services/cmp_svc_1/mesh":
			_, _ = w.Write([]byte(`{"data":{"service_id":"cmp_svc_1","mesh_enabled":true,"mesh_alias":"billing","mesh_fqdn":"billing.m0123456789abcdef.aether.internal","mesh_port":80,"mesh_visibility":"app_default","mtls_mode":"required"}}`))
		case r.Method == http.MethodPut && r.URL.Path == "/v1/compute/services/cmp_svc_1/mesh":
			_ = json.Unmarshal(body, &lastPut)
			_, _ = w.Write([]byte(`{"data":{"service_id":"cmp_svc_1","mesh_enabled":true,"mesh_fqdn":"billing.m0123456789abcdef.aether.internal","mesh_port":80,"target_port":3000,"mtls_mode":"required"}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/compute/mesh/policies":
			_, _ = w.Write([]byte(`{"data":[{"id":"cmp_mpol_1","source_service_id":"cmp_svc_2","target_service_id":"cmp_svc_1","status":"active"}],"next_cursor":null}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/compute/mesh/policies":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"data":{"id":"cmp_mpol_1","source_service_id":"cmp_svc_2","target_service_id":"cmp_svc_1","status":"active"}}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/compute/mesh/policies/cmp_mpol_1":
			_, _ = w.Write([]byte(`{"data":{"id":"cmp_mpol_1","source_service_id":"cmp_svc_2","target_service_id":"cmp_svc_1","status":"active"}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":{"code":"not_found","message":"unexpected"}}`))
		}
	}))
	defer srv.Close()

	run := func(args ...string) {
		t.Helper()
		var out, errBuf bytes.Buffer
		full := append(args, "--api-url", srv.URL, "--token", "tok_test", "--allow-insecure-http")
		if err := Run(context.Background(), full, Deps{Stdout: &out, Stderr: &errBuf}); err != nil {
			t.Fatalf("aether %v failed: %v (stderr: %s)", args, err, errBuf.String())
		}
	}

	run("compute", "mesh", "status")
	run("compute", "mesh", "status", "cmp_svc_1")
	run("compute", "mesh", "enable", "cmp_svc_1", "--alias", "billing", "--port", "80", "--protocol", "grpc", "--visibility", "explicit_allow", "--force", "--idempotency-key", "idem-en")
	if lastPut["mesh_enabled"] != true || lastPut["mesh_alias"] != "billing" || lastPut["force"] != true {
		t.Fatalf("unexpected enable payload: %#v", lastPut)
	}
	run("compute", "mesh", "disable", "cmp_svc_1", "--idempotency-key", "idem-dis")
	if lastPut["mesh_enabled"] != false {
		t.Fatalf("unexpected disable payload: %#v", lastPut)
	}
	run("compute", "mesh", "policies", "list", "--target", "cmp_svc_1")
	run("compute", "mesh", "policies", "create", "--source", "cmp_svc_2", "--target", "cmp_svc_1", "--idempotency-key", "idem-pc")
	run("compute", "mesh", "policies", "delete", "cmp_mpol_1", "--idempotency-key", "idem-pd")

	if len(seen) != 7 {
		t.Fatalf("expected 7 requests, got %d: %v", len(seen), seen)
	}
	if seen[4] != "GET /v1/compute/mesh/policies?target_service_id=cmp_svc_1 idem=" {
		t.Fatalf("unexpected policies list request: %s", seen[4])
	}
	if seen[5] != "POST /v1/compute/mesh/policies idem=idem-pc" {
		t.Fatalf("unexpected policies create request: %s", seen[5])
	}
	if seen[6] != "DELETE /v1/compute/mesh/policies/cmp_mpol_1 idem=idem-pd" {
		t.Fatalf("unexpected policies delete request: %s", seen[6])
	}
}
