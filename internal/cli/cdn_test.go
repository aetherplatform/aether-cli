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

func TestCDNCommandsRoundTrip(t *testing.T) {
	type call struct {
		method string
		path   string
		idem   string
		body   map[string]any
	}
	var calls []call

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var parsed map[string]any
		_ = json.Unmarshal(raw, &parsed)
		calls = append(calls, call{
			method: r.Method,
			path:   r.URL.Path,
			idem:   r.Header.Get("Idempotency-Key"),
			body:   parsed,
		})
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/cdn/distributions":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"data":{"id":"cdn_1","name":"media","managed_hostname":"cdn-media-a1b2.useaether.run","purge_epoch":1,"status":"active"}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/cdn/distributions":
			_, _ = w.Write([]byte(`{"data":[{"id":"cdn_1","name":"media","origin_kind":"storage_namespace","status":"active","purge_epoch":1,"managed_hostname":"cdn-media-a1b2.useaether.run"}]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/cdn/distributions/cdn_1/domains":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"data":{"id":"cdnd_1","hostname":"assets.example.com","verification_status":"pending"}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/cdn/domains/cdnd_1/verify":
			_, _ = w.Write([]byte(`{"data":{"id":"cdnd_1","hostname":"assets.example.com","verification_status":"active"}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/cdn/distributions/cdn_1/rules":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"data":{"id":"cdnr_1","priority":10}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/cdn/distributions/cdn_1/signing-keys":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"data":{"key_id":"cdnk_1","status":"active","signing_secret":"sec_once_xyz"}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/cdn/distributions/cdn_1/purges":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"data":{"id":"cdnp_1","scope":"prefix","resulting_epoch":2}}`))
		case r.Method == http.MethodPut && r.URL.Path == "/v1/cdn/distributions/cdn_1/media-policy":
			_, _ = w.Write([]byte(`{"data":{"enabled":true,"require_signed_transforms":true,"default_format":"webp"}}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/cdn/distributions/cdn_1/signing-keys/cdnk_1":
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":{"code":"not_found","message":"unexpected"}}`))
		}
	}))
	defer srv.Close()

	run := func(args ...string) string {
		t.Helper()
		var out, errBuf bytes.Buffer
		deps := Deps{
			Getenv: func(k string) string { return "" },
			Stdout: &out,
			Stderr: &errBuf,
			NewKey: func() (string, error) { return "idem-test", nil },
		}
		full := append(args, "--api-url", srv.URL, "--token", "tok", "--allow-insecure-http")
		if err := Run(context.Background(), full, deps); err != nil {
			t.Fatalf("command %v failed: %v (stderr: %s)", args, err, errBuf.String())
		}
		return out.String()
	}

	out := run("cdn", "distributions", "create", "--name", "media", "--namespace-id", "ns_1", "--bucket-prefix", "org/media")
	if !strings.Contains(out, "cdn-media-a1b2.useaether.run") {
		t.Fatalf("unexpected create output: %s", out)
	}
	if out := run("cdn", "distributions", "list"); !strings.Contains(out, "cdn_1") {
		t.Fatalf("unexpected list output: %s", out)
	}
	run("cdn", "domains", "add", "cdn_1", "--hostname", "assets.example.com")
	run("cdn", "domains", "verify", "cdnd_1")
	run("cdn", "rules", "create", "cdn_1", "--priority", "10", "--path", "/img", "--extensions", "jpg,png", "--edge-ttl", "86400")
	keyOut := run("cdn", "keys", "create", "cdn_1")
	if !strings.Contains(keyOut, "sec_once_xyz") {
		t.Fatalf("expected one-time signing secret in output, got: %s", keyOut)
	}
	run("cdn", "purges", "create", "cdn_1", "--scope", "prefix", "--targets", "/avatars")
	run("cdn", "media", "set", "cdn_1", "--enabled", "--require-signed-transforms", "--allowed-widths", "160,320", "--default-format", "webp")
	run("cdn", "keys", "delete", "cdn_1", "cdnk_1")

	if len(calls) != 9 {
		t.Fatalf("expected 9 HTTP calls, got %d", len(calls))
	}
	if calls[0].idem != "idem-test" || calls[0].body["origin_kind"] != "storage_namespace" {
		t.Fatalf("unexpected create call: %+v", calls[0])
	}
	if calls[7].body["default_format"] != "webp" {
		t.Fatalf("unexpected media set call: %+v", calls[7])
	}
}
