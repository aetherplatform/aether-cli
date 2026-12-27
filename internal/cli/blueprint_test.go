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
	"time"
)

func TestLintBlueprintManifestYAML(t *testing.T) {
	valid := `apiVersion: aether.dev/v1
name: shop-core
secrets:
  app_vault:
    slug: app_vault
    items:
      SESSION_SECRET:
        generate: true
      EXT_KEY:
        from_env: MY_EXT_KEY
      MANUAL_KEY:
        sync: false
`
	res, err := lintBlueprintManifestYAML(valid)
	if err != nil {
		t.Fatalf("expected valid manifest, got error: %v", err)
	}
	if res.Name != "shop-core" || len(res.FromEnv) != 1 || res.FromEnv[0].EnvVar != "MY_EXT_KEY" {
		t.Fatalf("unexpected lint result: %#v", res)
	}

	cases := []struct {
		name string
		yaml string
		want string
	}{
		{
			name: "oversized manifest",
			yaml: "apiVersion: aether.dev/v1\nname: big\n" + strings.Repeat("#", maxBlueprintManifestBytes+1),
			want: "manifest_too_large",
		},
		{
			name: "yaml anchor",
			yaml: "apiVersion: aether.dev/v1\nname: bad\ndefaults: &d\n  region: eu-west-1\n",
			want: "blueprint_yaml_anchors_forbidden",
		},
		{
			name: "yaml alias",
			yaml: "apiVersion: aether.dev/v1\nname: bad\ndefaults: *d\n",
			want: "blueprint_yaml_anchors_forbidden",
		},
		{
			name: "plaintext sk_live token",
			yaml: "apiVersion: aether.dev/v1\nname: bad\nservices:\n  api:\n    env:\n      K: sk_live_1234567890abcdef\n",
			want: "blueprint_plaintext_secret_detected",
		},
		{
			name: "private key block",
			yaml: "apiVersion: aether.dev/v1\nname: bad\nservices:\n  api:\n    env:\n      K: |\n        -----BEGIN RSA PRIVATE KEY-----\n",
			want: "blueprint_plaintext_secret_detected",
		},
		{
			name: "bare string secret item",
			yaml: "apiVersion: aether.dev/v1\nname: bad\nsecrets:\n  v:\n    items:\n      API_KEY: literal_secret_value\n",
			want: "blueprint_plaintext_secret_detected",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := lintBlueprintManifestYAML(tc.yaml)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected error containing %q, got %v", tc.want, err)
			}
		})
	}
}

func TestBlueprintCommandsRoundTrip(t *testing.T) {
	tmpDir := t.TempDir()
	manifestPath := filepath.Join(tmpDir, "aether.yaml")
	manifest := `apiVersion: aether.dev/v1
name: shop-core
secrets:
  app_vault:
    slug: app_vault
    items:
      EXT_API_KEY:
        from_env: SHOP_EXT_API_KEY
queues:
  jobs:
    mode: pull
`
	if err := os.WriteFile(manifestPath, []byte(manifest), 0o600); err != nil {
		t.Fatalf("write manifest: %v", err)
	}

	const secretValue = "super-secret-value-never-in-compute"
	var seen []string
	var computeBodies []string
	var secretBodies []string
	applyPolls := 0
	destroyPolls := 0

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bodyBytes, _ := io.ReadAll(r.Body)
		bodyStr := string(bodyBytes)
		seen = append(seen, r.Method+" "+r.URL.RequestURI())

		if strings.HasPrefix(r.URL.Path, "/v1/compute/") {
			computeBodies = append(computeBodies, bodyStr)
		}
		if strings.HasPrefix(r.URL.Path, "/v1/secrets/") {
			secretBodies = append(secretBodies, bodyStr)
		}

		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/compute/blueprints/validate":
			_, _ = w.Write([]byte(`{"valid":true,"manifest_hash":"sha256:abc","resource_count":2,"waves":[["secrets.app_vault","queues.jobs"]],"diagnostics":[]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/compute/blueprints":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"data":{"id":"bp_1","name":"shop-core","source_kind":"cli","auto_sync":false,"last_applied_revision":0,"status":"active"}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/compute/blueprints":
			_, _ = w.Write([]byte(`{"data":[{"id":"bp_1","name":"shop-core","source_kind":"cli","auto_sync":false,"last_applied_revision":0,"status":"active"}]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/compute/blueprints/bp_1/plans":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"data":{"id":"bp_sync_p1","plan_hash":"sha256:0123456789abcdef0123456789abcdef","expires_at":"2026-12-25T19:30:00Z","summary":{"create":2,"recreate_blocked":0},"steps":[{"wave":0,"layer":1,"action":"create","resource_key":"queues.jobs","kind":"queue","changed_fields":[]}]}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/secrets/vaults":
			_, _ = w.Write([]byte(`{"data":[{"id":"sec_v_1","slug":"app_vault","name":"App Vault"}]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/secrets/vaults/sec_v_1/items":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"data":{"id":"sec_itm_1","key":"EXT_API_KEY"}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/compute/blueprints/bp_1/apply":
			var req map[string]any
			_ = json.Unmarshal(bodyBytes, &req)
			if req["plan_id"] != "bp_sync_p1" {
				t.Errorf("unexpected plan_id: %#v", req)
			}
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"data":{"id":"bp_sync_a1","status":"queued"}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/compute/blueprints/bp_1/syncs/bp_sync_a1":
			applyPolls++
			if applyPolls < 2 {
				_, _ = w.Write([]byte(`{"data":{"id":"bp_sync_a1","status":"running","operation":"apply","trigger_source":"api"}}`))
			} else {
				_, _ = w.Write([]byte(`{"data":{"id":"bp_sync_a1","status":"succeeded","operation":"apply","trigger_source":"api"}}`))
			}
		case r.Method == http.MethodPost && r.URL.Path == "/v1/compute/blueprints/bp_1/drift":
			_, _ = w.Write([]byte(`{"blueprint_id":"bp_1","drifted_count":1,"items":[{"resource_key":"queues.jobs","target_platform":"queues","target_resource_id":"que_1","sync_state":"drifted","changed_fields":["retention_seconds"]}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/compute/blueprints/bp_1":
			_, _ = w.Write([]byte(`{"data":{"id":"bp_1","name":"shop-core","source_kind":"cli","auto_sync":false,"last_applied_revision":1,"status":"active"}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/compute/blueprints/bp_1/resources":
			_, _ = w.Write([]byte(`{"data":[{"resource_key":"queues.jobs","target_platform":"queues","target_resource_id":"que_1","sync_state":"converged"}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/compute/blueprints/bp_1/syncs":
			_, _ = w.Write([]byte(`{"data":[{"id":"bp_sync_a1","operation":"apply","trigger_source":"api","status":"succeeded"}]}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/compute/blueprints/bp_1":
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"data":{"id":"bp_sync_d1","status":"queued"}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/compute/blueprints/bp_1/syncs/bp_sync_d1":
			destroyPolls++
			if destroyPolls == 1 {
				_, _ = w.Write([]byte(`{"data":{"id":"bp_sync_d1","status":"running"}}`))
			} else {
				// Blueprint row deleted once reverse-DAG teardown finishes
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"error":{"code":"not_found","message":"deleted"}}`))
			}
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":{"code":"not_found","message":"unexpected route"}}`))
		}
	}))
	defer srv.Close()

	run := func(args ...string) (string, string) {
		t.Helper()
		var out, errBuf bytes.Buffer
		full := append(args, "--api-url", srv.URL, "--token", "tok_test", "--allow-insecure-http")
		deps := Deps{
			Stdout:       &out,
			Stderr:       &errBuf,
			PollInterval: 5 * time.Millisecond,
			Getenv: func(k string) string {
				if k == "SHOP_EXT_API_KEY" {
					return secretValue
				}
				return ""
			},
		}
		if err := Run(context.Background(), full, deps); err != nil {
			t.Fatalf("aether %v failed: %v (stderr: %s)", args, err, errBuf.String())
		}
		return out.String(), errBuf.String()
	}

	run("blueprint", "validate", "--file", manifestPath, "--offline")
	run("blueprint", "validate", "--file", manifestPath)
	run("blueprint", "create", "--name", "shop-core", "--idempotency-key", "idem-bp-c")
	run("blueprint", "list")
	run("blueprint", "plan", "bp_1", "--file", manifestPath)

	out1, err1 := run("blueprint", "apply", "bp_1", "--file", manifestPath, "--resolve-env", "--wait")
	if strings.Contains(out1, secretValue) || strings.Contains(err1, secretValue) {
		t.Fatalf("secret value leaked to stdout/stderr during apply")
	}

	// Explicit plan-id / plan-hash flow
	run("blueprint", "apply", "bp_1", "--plan-id", "bp_sync_p1", "--plan-hash", "sha256:0123456789abcdef0123456789abcdef")

	run("blueprint", "diff", "bp_1")
	run("blueprint", "status", "bp_1")
	run("blueprint", "destroy", "bp_1", "--destroy-resources", "--allow-destructive", "--wait")

	for _, b := range computeBodies {
		if strings.Contains(b, secretValue) {
			t.Fatalf("secret value leaked into compute request body: %s", b)
		}
	}
	foundSecretWrite := false
	for _, b := range secretBodies {
		if strings.Contains(b, secretValue) {
			foundSecretWrite = true
			break
		}
	}
	if !foundSecretWrite {
		t.Fatalf("expected --resolve-env to write secret directly to /v1/secrets/..., saw bodies: %v", secretBodies)
	}
	if destroyPolls < 2 {
		t.Fatalf("expected destroy --wait to poll until 404 completion, got %d polls", destroyPolls)
	}
}
