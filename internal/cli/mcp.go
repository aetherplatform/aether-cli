package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/aetherplatform/aether-cli/internal/client"
)

const (
	defaultRemoteMCPBaseURL = "https://mcp.useaether.co"
	defaultRemoteMCPEndpoint = "https://mcp.useaether.co/mcp"
)

func runMCP(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(deps.Stdout, `Usage: aether mcp <command> [flags]

Commands:
  init      Generate remote Streamable HTTPS MCP config (json, toml, or http)
  doctor    Verify remote MCP /healthz and OAuth 2.0 + DCR discovery metadata
  url       Print the remote Streamable HTTPS MCP and OAuth discovery URLs

Aether MCP is hosted remotely at https://mcp.useaether.co/mcp (Streamable HTTPS + OAuth 2.0 DCR).`)
		return nil
	}

	sub, rest := args[0], args[1:]
	switch sub {
	case "init":
		return runMCPInit(rest, deps)
	case "doctor", "status":
		return runMCPDoctor(ctx, rest, deps)
	case "url":
		return runMCPURL(rest, deps)
	case "serve":
		return UsageError("local stdio `aether mcp serve` has been removed; connect directly to the remote Streamable HTTPS server at %s (run `aether mcp init` or `aether mcp doctor`)", defaultRemoteMCPEndpoint)
	default:
		return UsageError("unknown mcp subcommand %q (expected init, doctor, or url)", sub)
	}
}

func resolveRemoteMCPURLs(rawURL string, allowHTTP bool) (baseURL string, mcpURL string, err error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return defaultRemoteMCPBaseURL, defaultRemoteMCPEndpoint, nil
	}
	validated, err := client.ValidateBaseURL(trimmed, allowHTTP)
	if err != nil {
		return "", "", UsageError("--url: %v", err)
	}
	if strings.HasSuffix(validated, "/mcp") {
		return strings.TrimSuffix(validated, "/mcp"), validated, nil
	}
	return validated, validated + "/mcp", nil
}

func runMCPInit(args []string, deps Deps) error {
	fs := flag.NewFlagSet("mcp init", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	org := fs.String("org", "", "Optional organization ID sent via X-Aether-Org header")
	format := fs.String("format", "json", "Output format: json, toml, or http")
	rawURL := fs.String("url", defaultRemoteMCPEndpoint, "Remote Streamable HTTPS MCP endpoint URL")
	allowHTTP := fs.Bool("allow-insecure-http", false, "Allow plain HTTP for non-loopback dev endpoints")
	writePath := fs.String("write", "", "Write generated configuration atomically to a file (0600)")
	jsonOut := fs.Bool("json", false, "Wrap generated metadata and config as JSON")
	if _, err := parseFlagsInterleaved(fs, args); err != nil {
		return err
	}

	orgID := strings.TrimSpace(*org)
	if orgID != "" {
		if err := validateID("org", orgID); err != nil {
			return UsageError("%s", err)
		}
	}

	_, mcpURL, err := resolveRemoteMCPURLs(*rawURL, *allowHTTP)
	if err != nil {
		return err
	}

	fmtName := strings.ToLower(strings.TrimSpace(*format))
	var content string
	var filename string
	switch fmtName {
	case "json", "http":
		filename = ".mcp.json"
		if fmtName == "http" {
			filename = "mcp_config.json"
		}
		serverCfg := map[string]any{
			"url": mcpURL,
		}
		if orgID != "" {
			serverCfg["headers"] = map[string]string{
				"X-Aether-Org": orgID,
			}
		}
		doc := map[string]any{
			"mcpServers": map[string]any{
				"aether": serverCfg,
			},
		}
		raw, err := json.MarshalIndent(doc, "", "  ")
		if err != nil {
			return err
		}
		content = string(raw) + "\n"

	case "toml":
		filename = "config.toml"
		var b strings.Builder
		b.WriteString("[mcp_servers.aether]\n")
		b.WriteString(fmt.Sprintf("url = %q\n", mcpURL))
		if orgID != "" {
			b.WriteString(fmt.Sprintf("http_headers = { \"X-Aether-Org\" = %q }\n", orgID))
		}
		content = b.String()

	default:
		return UsageError("invalid --format %q (expected json, toml, or http)", *format)
	}

	target := strings.TrimSpace(*writePath)
	if target != "" {
		if err := writeFileAtomic(target, []byte(content), 0o600); err != nil {
			return err
		}
		if *jsonOut {
			return writeJSON(deps.Stdout, map[string]any{
				"format":    fmtName,
				"transport": "streamable-http",
				"url":       mcpURL,
				"filename":  filename,
				"written":   target,
				"org":       orgID,
				"config":    content,
			})
		}
		_, err := fmt.Fprintf(deps.Stdout, "Wrote remote %s MCP config to %s\n", fmtName, target)
		return err
	}

	if *jsonOut {
		return writeJSON(deps.Stdout, map[string]any{
			"format":    fmtName,
			"transport": "streamable-http",
			"url":       mcpURL,
			"filename":  filename,
			"org":       orgID,
			"config":    content,
		})
	}
	_, err = io.WriteString(deps.Stdout, content)
	return err
}

func runMCPURL(args []string, deps Deps) error {
	fs := flag.NewFlagSet("mcp url", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	rawURL := fs.String("url", defaultRemoteMCPEndpoint, "Remote Streamable HTTPS MCP endpoint URL")
	allowHTTP := fs.Bool("allow-insecure-http", false, "Allow plain HTTP for non-loopback dev endpoints")
	jsonOut := fs.Bool("json", false, "Output JSON")
	if _, err := parseFlagsInterleaved(fs, args); err != nil {
		return err
	}
	baseURL, mcpURL, err := resolveRemoteMCPURLs(*rawURL, *allowHTTP)
	if err != nil {
		return err
	}
	info := map[string]any{
		"transport":                   "streamable-http",
		"url":                         mcpURL,
		"health_url":                  baseURL + "/healthz",
		"protected_resource_metadata": baseURL + "/.well-known/oauth-protected-resource",
		"authorization_server":        baseURL + "/.well-known/oauth-authorization-server",
	}
	if *jsonOut {
		return writeJSON(deps.Stdout, info)
	}
	_, err = fmt.Fprintf(
		deps.Stdout,
		"MCP URL:   %s\nHealth:    %s\nResource:  %s\nAuth Meta: %s\n",
		mcpURL,
		info["health_url"],
		info["protected_resource_metadata"],
		info["authorization_server"],
	)
	return err
}

func fetchJSONMap(ctx context.Context, hc *http.Client, targetURL string) (map[string]any, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, resp.StatusCode, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	var doc map[string]any
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, resp.StatusCode, fmt.Errorf("invalid JSON: %w", err)
	}
	return doc, resp.StatusCode, nil
}

func runMCPDoctor(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("mcp doctor", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	org := fs.String("org", "", "Optional organization ID")
	rawURL := fs.String("url", defaultRemoteMCPEndpoint, "Remote Streamable HTTPS MCP endpoint URL")
	allowHTTP := fs.Bool("allow-insecure-http", false, "Allow plain HTTP for non-loopback dev endpoints")
	jsonOut := fs.Bool("json", false, "Output JSON")
	if _, err := parseFlagsInterleaved(fs, args); err != nil {
		return err
	}

	orgID := strings.TrimSpace(*org)
	if orgID != "" {
		if err := validateID("org", orgID); err != nil {
			return UsageError("%s", err)
		}
	}

	baseURL, mcpURL, err := resolveRemoteMCPURLs(*rawURL, *allowHTTP)
	if err != nil {
		return err
	}

	hc := deps.HTTPClient
	if hc == nil {
		hc = client.DefaultHTTPClient()
	}

	checks := make([]doctorCheck, 0, 3)
	ok := true
	var firstFail error
	recordFail := func(name, detail string) {
		ok = false
		checks = append(checks, doctorCheck{Name: name, Status: "fail", Detail: detail})
		if firstFail == nil {
			firstFail = &ExitError{Code: ExitServer, ErrorCode: "mcp_unreachable", Err: fmt.Errorf("%s: %s", name, detail)}
		}
	}

	if health, _, err := fetchJSONMap(ctx, hc, baseURL+"/healthz"); err != nil {
		recordFail("healthz", err.Error())
	} else {
		checks = append(checks, doctorCheck{
			Name:   "healthz",
			Status: "pass",
			Detail: fmt.Sprintf("transport=%s version=%s", formatVal(health["transport"]), formatVal(health["version"])),
		})
	}

	if prm, _, err := fetchJSONMap(ctx, hc, baseURL+"/.well-known/oauth-protected-resource"); err != nil {
		recordFail("oauth_protected_resource", err.Error())
	} else if res := formatVal(prm["resource"]); res == "-" {
		recordFail("oauth_protected_resource", "missing resource field")
	} else {
		checks = append(checks, doctorCheck{
			Name:   "oauth_protected_resource",
			Status: "pass",
			Detail: fmt.Sprintf("resource=%s", res),
		})
	}

	if asm, _, err := fetchJSONMap(ctx, hc, baseURL+"/.well-known/oauth-authorization-server"); err != nil {
		recordFail("oauth_authorization_server", err.Error())
	} else {
		regEP := formatVal(asm["registration_endpoint"])
		if regEP == "-" {
			recordFail("oauth_authorization_server", "missing registration_endpoint (RFC 7591 DCR)")
		} else {
			checks = append(checks, doctorCheck{
				Name:   "oauth_authorization_server",
				Status: "pass",
				Detail: fmt.Sprintf("registration_endpoint=%s", regEP),
			})
		}
	}

	report := map[string]any{
		"ok":        ok,
		"url":       mcpURL,
		"transport": "streamable-http",
		"org":       orgID,
		"checks":    checks,
	}

	if *jsonOut {
		if wErr := writeJSON(deps.Stdout, report); wErr != nil {
			return wErr
		}
		return firstFail
	}

	rows := make([][]string, 0, len(checks))
	for _, ch := range checks {
		rows = append(rows, []string{strings.ToUpper(ch.Status), ch.Name, ch.Detail})
	}
	if _, printErr := fmt.Fprintf(deps.Stdout, "MCP URL: %s\n\n", mcpURL); printErr != nil {
		return printErr
	}
	if printErr := writeTable(deps.Stdout, []string{"STATUS", "CHECK", "DETAIL"}, rows); printErr != nil {
		return printErr
	}
	return firstFail
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create directory %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".aether-mcp-*")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpName) }
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		cleanup()
		return fmt.Errorf("rename temp file to %s: %w", path, err)
	}
	return nil
}
