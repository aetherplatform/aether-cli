package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aetherplatform/aether-cli/internal/config"
)

func TestDomainsCLICommands(t *testing.T) {
	var seen []string
	var createBody map[string]any
	var createIdem string
	var uploadBody map[string]any
	var uploadIdem string
	var updateBody map[string]any
	var attachBodies []map[string]any

	sampleCert := map[string]any{
		"id":               "cert_abc123",
		"base_domain":      "customer.example",
		"sans":             []string{"*.customer.example", "customer.example"},
		"source_kind":      "managed_acme",
		"is_wildcard":      true,
		"include_apex":     true,
		"challenge_mode":   "cname_delegated",
		"dcv_cname_name":   "_acme-challenge.customer.example",
		"dcv_cname_target": "tok123.dcv.useaether.run",
		"status":           "pending_dcv",
		"auto_renew":       true,
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Method+" "+r.URL.RequestURI())
		bodyBytes, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/domains/certificates":
			createIdem = r.Header.Get("Idempotency-Key")
			_ = json.Unmarshal(bodyBytes, &createBody)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": sampleCert})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/domains/certificates/upload":
			uploadIdem = r.Header.Get("Idempotency-Key")
			_ = json.Unmarshal(bodyBytes, &uploadBody)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
				"id":          "cert_byoc1",
				"base_domain": "byoc.example",
				"sans":        []string{"byoc.example"},
				"source_kind": "uploaded",
				"status":      "active",
			}})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/domains/certificates":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []map[string]any{sampleCert}})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/domains/certificates/cert_abc123":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": sampleCert})
		case r.Method == http.MethodPatch && r.URL.Path == "/v1/domains/certificates/cert_abc123":
			_ = json.Unmarshal(bodyBytes, &updateBody)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": sampleCert})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/domains/certificates/cert_abc123/verify-dcv":
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"certificate": sampleCert,
				"order":       map[string]any{"id": "ord_1", "status": "validating"},
				"dcv_ready":   true,
				"caa_ok":      true,
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/domains/certificates/cert_abc123/renew":
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
				"id": "ord_2", "certificate_id": "cert_abc123", "status": "pending", "attempt_count": 0,
			}})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/domains/certificates/cert_abc123/orders":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []map[string]any{{
				"id": "ord_1", "status": "validating", "attempt_count": 1,
			}}})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/domains/certificates/cert_abc123/chain":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"certificate_id": "cert_abc123",
				"leaf_pem":       "-----BEGIN CERTIFICATE-----\nLEAF\n-----END CERTIFICATE-----\n",
				"chain_pem":      "-----BEGIN CERTIFICATE-----\nMID\n-----END CERTIFICATE-----\n",
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/domains/inventory":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []map[string]any{{
				"domain_id": "dom_1", "hostname": "app.customer.example", "owner_kind": "load_balancer",
				"owner_id": "lb_1", "verification_status": "active", "tls_status": "covered",
				"certificate_id": "cert_abc123",
			}}})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/domains/attach-certificate":
			var m map[string]any
			_ = json.Unmarshal(bodyBytes, &m)
			attachBodies = append(attachBodies, m)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
				"domain_id": m["domain_id"], "hostname": "app.customer.example",
				"owner_kind": "load_balancer", "certificate_id": m["certificate_id"], "tls_status": "covered",
			}})
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/domains/certificates/cert_abc123":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"deleted": true, "certificate_id": "cert_abc123", "status": "revoked", "ca_revoked": true,
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	tmpDir := t.TempDir()
	leafPath := filepath.Join(tmpDir, "leaf.pem")
	keyPath := filepath.Join(tmpDir, "priv.pem")
	chainOut := filepath.Join(tmpDir, "out-chain.pem")
	secretKey := "-----BEGIN PRIVATE KEY-----\nNEVER-ECHO-SECRET-KEY\n-----END PRIVATE KEY-----\n"
	if err := os.WriteFile(leafPath, []byte("-----BEGIN CERTIFICATE-----\nLEAF\n-----END CERTIFICATE-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, []byte(secretKey), 0o600); err != nil {
		t.Fatal(err)
	}

	run := func(args ...string) (string, error) {
		var out, errBuf bytes.Buffer
		full := append(args, "--api-url", server.URL, "--token", "tok_test", "--allow-insecure-http")
		err := Run(context.Background(), full, Deps{
			Getenv: func(string) string { return "" },
			Stdout: &out,
			Stderr: &errBuf,
			NewKey: func() (string, error) { return "idem-cli-key", nil },
		})
		return out.String(), err
	}

	out, err := run("domains", "certs", "create", "--base-domain", "customer.example", "--wildcard", "--include-apex", "--label", "primary")
	if err != nil {
		t.Fatalf("create failed: %v", err)
	}
	if createIdem != "idem-cli-key" || createBody["is_wildcard"] != true || createBody["include_apex"] != true {
		t.Fatalf("unexpected create request: key=%q body=%v", createIdem, createBody)
	}
	if !strings.Contains(out, "_acme-challenge.customer.example") || !strings.Contains(out, "tok123.dcv.useaether.run") {
		t.Fatalf("missing CNAME delegation instructions in output:\n%s", out)
	}

	uploadOut, err := run("domains", "upload", "--leaf", leafPath, "--key", keyPath, "--label", "byoc")
	if err != nil {
		t.Fatalf("upload failed: %v", err)
	}
	if uploadIdem != "idem-cli-key" || uploadBody["label"] != "byoc" {
		t.Fatalf("unexpected upload request: key=%q body=%v", uploadIdem, uploadBody)
	}
	if strings.Contains(uploadOut, "NEVER-ECHO-SECRET-KEY") {
		t.Fatalf("upload output leaked private key material!")
	}

	if _, err := run("domains", "certs", "list", "--status", "pending_dcv", "--limit", "10"); err != nil {
		t.Fatalf("list failed: %v", err)
	}
	if _, err := run("domains", "certs", "get", "cert_abc123"); err != nil {
		t.Fatalf("get failed: %v", err)
	}
	if _, err := run("domains", "certs", "update", "cert_abc123", "--label", "renamed", "--auto-renew=false"); err != nil {
		t.Fatalf("update failed: %v", err)
	}
	if updateBody["label"] != "renamed" || updateBody["auto_renew"] != false {
		t.Fatalf("unexpected update body: %v", updateBody)
	}
	if _, err := run("domains", "verify-dcv", "cert_abc123"); err != nil {
		t.Fatalf("verify-dcv failed: %v", err)
	}
	if _, err := run("domains", "renew", "cert_abc123"); err != nil {
		t.Fatalf("renew failed: %v", err)
	}
	if _, err := run("domains", "certs", "orders", "cert_abc123", "--limit", "5"); err != nil {
		t.Fatalf("orders failed: %v", err)
	}
	if _, err := run("domains", "certs", "chain", "cert_abc123", "--out", chainOut); err != nil {
		t.Fatalf("chain failed: %v", err)
	}
	if raw, err := os.ReadFile(chainOut); err != nil || !strings.Contains(string(raw), "MID") {
		t.Fatalf("chain file missing intermediate: %v %q", err, string(raw))
	}
	if _, err := run("domains", "inventory", "--owner-kind", "load_balancer", "--tls-status", "covered"); err != nil {
		t.Fatalf("inventory failed: %v", err)
	}
	if _, err := run("domains", "attach", "--domain-id", "dom_1", "--certificate-id", "cert_abc123"); err != nil {
		t.Fatalf("attach failed: %v", err)
	}
	if _, err := run("domains", "attach", "--domain-id", "dom_1", "--detach"); err != nil {
		t.Fatalf("detach failed: %v", err)
	}
	if len(attachBodies) != 2 || attachBodies[0]["certificate_id"] != "cert_abc123" || attachBodies[1]["certificate_id"] != nil {
		t.Fatalf("unexpected attach/detach payloads: %v", attachBodies)
	}
	if _, err := run("domains", "certs", "delete", "cert_abc123", "--force", "--revoke-at-ca"); err != nil {
		t.Fatalf("delete failed: %v", err)
	}

	if len(seen) != 13 {
		t.Fatalf("expected 13 HTTP requests, got %d: %v", len(seen), seen)
	}

	prof := &config.Profile{}
	if err := config.SetProfileField(prof, "domains_url", "https://domains.example.com/"); err != nil {
		t.Fatalf("SetProfileField(domains_url): %v", err)
	}
	if prof.PlatformURLs["domains"] != "https://domains.example.com" {
		t.Fatalf("unexpected domains URL: %+v", prof.PlatformURLs)
	}
}
