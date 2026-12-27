package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
)

func TestMCPInitRemoteFormatsNoStdioNoSecrets(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	getenv := func(k string) string {
		if k == "AETHER_CONFIG_PATH" {
			return cfgPath
		}
		return ""
	}
	run := func(args ...string) string {
		t.Helper()
		var out, errBuf bytes.Buffer
		if err := Run(context.Background(), args, Deps{Getenv: getenv, Stdout: &out, Stderr: &errBuf}); err != nil {
			t.Fatalf("command %v failed: %v (stderr=%s)", args, err, errBuf.String())
		}
		return out.String()
	}

	// Ensure secrets in profile never leak into generated configs.
	run("auth", "login", "--client-id", "ac_live_42", "--client-secret", "do_not_leak_me")

	for _, fmtName := range []string{"json", "http"} {
		cfg := run("mcp", "init", "--org", "org_abc", "--format", fmtName)
		if strings.Contains(cfg, "do_not_leak_me") || strings.Contains(cfg, `"serve"`) || strings.Contains(cfg, "mcp serve") {
			t.Fatalf("format %s leaked secret or emitted stdio serve: %s", fmtName, cfg)
		}
		if !strings.Contains(cfg, defaultRemoteMCPEndpoint) || !strings.Contains(cfg, "X-Aether-Org") || !strings.Contains(cfg, "org_abc") {
			t.Fatalf("format %s missing remote URL or org header: %s", fmtName, cfg)
		}
	}

	tomlCfg := run("mcp", "init", "--org", "org_abc", "--format", "toml")
	if strings.Contains(tomlCfg, "do_not_leak_me") || strings.Contains(tomlCfg, `"serve"`) || strings.Contains(tomlCfg, "mcp serve") {
		t.Fatalf("toml leaked secret or emitted stdio serve: %s", tomlCfg)
	}
	if !strings.Contains(tomlCfg, `url = "https://mcp.useaether.co/mcp"`) || !strings.Contains(tomlCfg, "X-Aether-Org") {
		t.Fatalf("unexpected toml config: %s", tomlCfg)
	}
}

func TestMCPDoctorAndURL(t *testing.T) {
	var stdout, stderr bytes.Buffer
	deps := Deps{
		Stdout: &stdout,
		Stderr: &stderr,
		HTTPClient: &http.Client{Transport: memRoundTripper(func(r *http.Request) (*http.Response, error) {
			switch r.URL.Path {
			case "/healthz":
				return testJSONResponse(200, `{"ok":true,"transport":"streamable-http","version":"0.2.0"}`), nil
			case "/.well-known/oauth-protected-resource":
				return testJSONResponse(200, `{"resource":"https://mcp.useaether.co/mcp"}`), nil
			case "/.well-known/oauth-authorization-server":
				return testJSONResponse(200, `{"registration_endpoint":"https://mcp.useaether.co/oauth/register"}`), nil
			default:
				return testJSONResponse(404, `{"error":"not_found"}`), nil
			}
		})},
	}

	if err := Run(context.Background(), []string{"mcp", "doctor", "--org", "org_1", "--json"}, deps); err != nil {
		t.Fatalf("mcp doctor failed: %v (stderr=%s)", err, stderr.String())
	}
	var report map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatalf("parse mcp doctor JSON: %v", err)
	}
	if report["ok"] != true || report["transport"] != "streamable-http" {
		t.Fatalf("unexpected doctor report: %+v", report)
	}

	stdout.Reset()
	if err := Run(context.Background(), []string{"mcp", "url", "--json"}, deps); err != nil {
		t.Fatalf("mcp url failed: %v", err)
	}
	var urls map[string]string
	if err := json.Unmarshal(stdout.Bytes(), &urls); err != nil {
		t.Fatalf("parse mcp url JSON: %v", err)
	}
	if urls["url"] != defaultRemoteMCPEndpoint {
		t.Fatalf("unexpected mcp url: %+v", urls)
	}

	// Ensure removed stdio `mcp serve` fails with ExitUsage pointing to remote endpoint.
	err := Run(context.Background(), []string{"mcp", "serve"}, deps)
	if err == nil {
		t.Fatal("expected mcp serve to return usage error")
	}
	if ExitCode(err) != ExitUsage || !strings.Contains(err.Error(), defaultRemoteMCPEndpoint) {
		t.Fatalf("unexpected mcp serve error (exit=%d): %v", ExitCode(err), err)
	}
}
