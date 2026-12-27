package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/aetherplatform/aether-cli/internal/client"
)

const gatewayAudience = "aether-gateway"

func gatewayClient(fs *flag.FlagSet, cf CommonFlags, deps Deps, scope string) (*client.Client, error) {
	c, _, err := buildPlatformClient(fs, cf, deps, "gateway", gatewayAudience, scope, false)
	return c, err
}

func runGateway(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(deps.Stdout, `Usage: aether gateway <command> [flags]

Commands:
  list           List API gateways
  get <id>       Get an API gateway
  create         Create an API gateway (--name ...)
  update <id>    Update an API gateway
  delete <id>    Delete an API gateway (requires custom domains detached)
  routes         list <gw-id>, create <gw-id>, update <route-id>, delete <route-id>
  policies       list <gw-id>, create <gw-id>, update <policy-id>, delete <policy-id>
  keys           list <gw-id>, create <gw-id>, rotate <key-id>, revoke <key-id>
  domains        list <gw-id>, create <gw-id> --hostname <host>, verify <domain-id>, delete <domain-id>
  audit-logs     list <gw-id> [--limit N]`)
		return nil
	}

	sub, rest := args[0], args[1:]
	switch sub {
	case "list", "get", "create", "update", "delete":
		return runGatewayResource(ctx, sub, rest, deps)
	case "routes":
		return runGatewayRoutes(ctx, rest, deps)
	case "policies":
		return runGatewayPolicies(ctx, rest, deps)
	case "keys":
		return runGatewayKeys(ctx, rest, deps)
	case "domains":
		return runGatewayDomains(ctx, rest, deps)
	case "audit-logs":
		return runGatewayAuditLogs(ctx, rest, deps)
	default:
		return fmt.Errorf("unknown gateway subcommand %q", sub)
	}
}

func runGatewayResource(ctx context.Context, sub string, args []string, deps Deps) error {
	fs := flag.NewFlagSet("gateway "+sub, flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)

	switch sub {
	case "list":
		if _, err := parseFlagsInterleaved(fs, args); err != nil {
			return err
		}
		c, err := gatewayClient(fs, cf, deps, "gateway:gateways/*:read")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodGet, "/v1/gateway/gateways", "", nil, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		rows := [][]string{}
		for _, item := range asSlice(resp["data"]) {
			m := asMap(item)
			rows = append(rows, []string{
				formatVal(m["id"]),
				formatVal(m["name"]),
				formatVal(m["status"]),
				formatVal(m["delinquency_suspended"]),
				formatVal(m["managed_hostname"]),
			})
		}
		return writeTable(deps.Stdout, []string{"ID", "NAME", "STATUS", "SUSPENDED", "HOSTNAME"}, rows)

	case "get":
		pos, err := parseFlagsInterleaved(fs, args)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return errors.New("usage: aether gateway get <gateway-id>")
		}
		if err := validateID("gateway-id", pos[0]); err != nil {
			return err
		}
		c, err := gatewayClient(fs, cf, deps, "gateway:gateways/"+pos[0]+":read")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodGet, "/v1/gateway/gateways/"+url.PathEscape(pos[0]), "", nil, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		return writeTable(deps.Stdout, []string{"FIELD", "VALUE"}, [][]string{
			{"id", formatVal(resp["id"])},
			{"name", formatVal(resp["name"])},
			{"status", formatVal(resp["status"])},
			{"delinquency_suspended", formatVal(resp["delinquency_suspended"])},
			{"managed_hostname", formatVal(resp["managed_hostname"])},
			{"api_key_header", formatVal(resp["api_key_header"])},
			{"strip_auth_header", formatVal(resp["strip_auth_header"])},
			{"default_policy_id", formatVal(resp["default_policy_id"])},
			{"revision_seq", formatVal(resp["revision_seq"])},
		})

	case "create":
		name := fs.String("name", "", "Gateway display name (required)")
		slug := fs.String("slug", "", "Optional hostname slug")
		apiKeyHeader := fs.String("api-key-header", "", "Custom API key header (default x-api-key)")
		stripAuth := fs.Bool("strip-auth-header", true, "Strip consumed credential header before forwarding")
		jwksURL := fs.String("jwks-url", "", "Optional custom OIDC JWKS URL")
		jwksIssuer := fs.String("jwks-issuer", "", "Optional JWT issuer")
		jwksAudience := fs.String("jwks-audience", "", "Optional JWT audience")
		if _, err := parseFlagsInterleaved(fs, args); err != nil {
			return err
		}
		if strings.TrimSpace(*name) == "" {
			return errors.New("--name is required")
		}
		body := map[string]any{
			"name":              strings.TrimSpace(*name),
			"strip_auth_header": *stripAuth,
		}
		if strings.TrimSpace(*slug) != "" {
			body["slug"] = strings.TrimSpace(*slug)
		}
		if strings.TrimSpace(*apiKeyHeader) != "" {
			body["api_key_header"] = strings.TrimSpace(*apiKeyHeader)
		}
		jwks := map[string]any{}
		if v := strings.TrimSpace(*jwksURL); v != "" {
			jwks["jwks_url"] = v
		}
		if v := strings.TrimSpace(*jwksIssuer); v != "" {
			jwks["issuer"] = v
		}
		if v := strings.TrimSpace(*jwksAudience); v != "" {
			jwks["audience"] = v
		}
		if len(jwks) > 0 {
			body["jwks_config_json"] = jwks
		}
		key, err := cf.idempotencyKey(deps, "gw-create")
		if err != nil {
			return err
		}
		c, err := gatewayClient(fs, cf, deps, "gateway:gateways/*:write")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPost, "/v1/gateway/gateways", key, body, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		fmt.Fprintf(deps.Stdout, "Created API gateway %s (%s)\n", formatVal(resp["id"]), formatVal(resp["managed_hostname"]))
		return nil

	case "update":
		name := fs.String("name", "", "Updated gateway name")
		status := fs.String("status", "", "Status: active or paused")
		apiKeyHeader := fs.String("api-key-header", "", "Custom API key header")
		stripAuth := fs.Bool("strip-auth-header", true, "Strip consumed credential header")
		defaultPolicyID := fs.String("default-policy-id", "", "Default policy ID (empty to clear)")
		pos, err := parseFlagsInterleaved(fs, args)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return errors.New("usage: aether gateway update <gateway-id> [flags]")
		}
		if err := validateID("gateway-id", pos[0]); err != nil {
			return err
		}
		body := map[string]any{}
		if cf.flagWasSet(fs, "name") {
			body["name"] = strings.TrimSpace(*name)
		}
		if cf.flagWasSet(fs, "status") {
			body["status"] = strings.TrimSpace(*status)
		}
		if cf.flagWasSet(fs, "api-key-header") {
			body["api_key_header"] = strings.TrimSpace(*apiKeyHeader)
		}
		if cf.flagWasSet(fs, "strip-auth-header") {
			body["strip_auth_header"] = *stripAuth
		}
		if cf.flagWasSet(fs, "default-policy-id") {
			if strings.TrimSpace(*defaultPolicyID) == "" {
				body["default_policy_id"] = nil
			} else {
				body["default_policy_id"] = strings.TrimSpace(*defaultPolicyID)
			}
		}
		c, err := gatewayClient(fs, cf, deps, "gateway:gateways/"+pos[0]+":write")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPatch, "/v1/gateway/gateways/"+url.PathEscape(pos[0]), "", body, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		fmt.Fprintf(deps.Stdout, "Updated API gateway %s (status=%s, rev=%s)\n", formatVal(resp["id"]), formatVal(resp["status"]), formatVal(resp["revision_seq"]))
		return nil

	case "delete":
		pos, err := parseFlagsInterleaved(fs, args)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return errors.New("usage: aether gateway delete <gateway-id>")
		}
		if err := validateID("gateway-id", pos[0]); err != nil {
			return err
		}
		c, err := gatewayClient(fs, cf, deps, "gateway:gateways/"+pos[0]+":delete")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodDelete, "/v1/gateway/gateways/"+url.PathEscape(pos[0]), "", nil, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		fmt.Fprintf(deps.Stdout, "Deleted API gateway %s\n", pos[0])
		return nil
	}
	return nil
}

func runGatewayRoutes(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 {
		return errors.New("usage: aether gateway routes <list|create|update|delete>")
	}
	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("gateway routes "+sub, flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)

	switch sub {
	case "list":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return errors.New("usage: aether gateway routes list <gateway-id>")
		}
		if err := validateID("gateway-id", pos[0]); err != nil {
			return err
		}
		c, err := gatewayClient(fs, cf, deps, "gateway:routes/*:read")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodGet, "/v1/gateway/gateways/"+url.PathEscape(pos[0])+"/routes", "", nil, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		rows := [][]string{}
		for _, item := range asSlice(resp["data"]) {
			m := asMap(item)
			rows = append(rows, []string{
				formatVal(m["id"]),
				formatVal(m["priority"]),
				formatVal(m["path_match_type"]),
				formatVal(m["path_pattern"]),
				formatVal(m["auth_mode"]),
				formatVal(m["upstream_kind"]) + ":" + formatVal(m["upstream_ref"]),
				formatVal(m["enabled"]),
			})
		}
		return writeTable(deps.Stdout, []string{"ID", "PRIORITY", "MATCH", "PATH", "AUTH", "UPSTREAM", "ENABLED"}, rows)

	case "create":
		name := fs.String("name", "", "Route name (required)")
		priority := fs.Int("priority", 100, "Route priority (1..1000)")
		methods := fs.String("methods", "", "Comma-separated HTTP methods (default all)")
		matchType := fs.String("match-type", "prefix", "exact or prefix")
		pathPat := fs.String("path", "", "Path pattern starting with / (required)")
		stripPrefix := fs.Bool("strip-prefix", false, "Strip matched prefix before forwarding")
		upstreamKind := fs.String("upstream-kind", "", "compute_service, lb_balancer, or external_origin")
		upstreamRef := fs.String("upstream-ref", "", "Target service ID, LB ID, or origin URL")
		hostOverride := fs.String("host-header-override", "", "Optional upstream Host header override")
		timeoutMs := fs.Int("timeout-ms", 30000, "Upstream timeout in ms (100..60000)")
		authMode := fs.String("auth-mode", "none", "none, api_key, jwt, or any_of")
		scopes := fs.String("scopes", "", "Comma-separated required scopes")
		policyID := fs.String("policy-id", "", "Optional traffic policy ID")
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 || strings.TrimSpace(*name) == "" || strings.TrimSpace(*pathPat) == "" || strings.TrimSpace(*upstreamKind) == "" || strings.TrimSpace(*upstreamRef) == "" {
			return errors.New("usage: aether gateway routes create <gateway-id> --name <n> --path <p> --upstream-kind <k> --upstream-ref <r> [flags]")
		}
		if err := validateID("gateway-id", pos[0]); err != nil {
			return err
		}
		body := map[string]any{
			"name":                strings.TrimSpace(*name),
			"priority":            *priority,
			"path_match_type":     strings.TrimSpace(*matchType),
			"path_pattern":        strings.TrimSpace(*pathPat),
			"strip_prefix":        *stripPrefix,
			"upstream_kind":       strings.TrimSpace(*upstreamKind),
			"upstream_ref":        strings.TrimSpace(*upstreamRef),
			"upstream_timeout_ms": *timeoutMs,
			"auth_mode":           strings.TrimSpace(*authMode),
		}
		if m := splitCSV(*methods); len(m) > 0 {
			body["methods"] = m
		}
		if s := splitCSV(*scopes); len(s) > 0 {
			body["required_scopes"] = s
		}
		if strings.TrimSpace(*hostOverride) != "" {
			body["host_header_override"] = strings.TrimSpace(*hostOverride)
		}
		if strings.TrimSpace(*policyID) != "" {
			body["policy_id"] = strings.TrimSpace(*policyID)
		}
		key, err := cf.idempotencyKey(deps, "gwr-create")
		if err != nil {
			return err
		}
		c, err := gatewayClient(fs, cf, deps, "gateway:routes/*:write")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPost, "/v1/gateway/gateways/"+url.PathEscape(pos[0])+"/routes", key, body, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		fmt.Fprintf(deps.Stdout, "Created route %s (priority=%s, %s)\n", formatVal(resp["id"]), formatVal(resp["priority"]), formatVal(resp["path_pattern"]))
		return nil

	case "update":
		name := fs.String("name", "", "Updated route name")
		priority := fs.Int("priority", 0, "Updated priority (1..1000)")
		authMode := fs.String("auth-mode", "", "Updated auth mode")
		policyID := fs.String("policy-id", "", "Policy ID (empty to clear)")
		enabled := fs.Bool("enabled", true, "Enable or disable route")
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return errors.New("usage: aether gateway routes update <route-id> [flags]")
		}
		if err := validateID("route-id", pos[0]); err != nil {
			return err
		}
		body := map[string]any{}
		if cf.flagWasSet(fs, "name") {
			body["name"] = strings.TrimSpace(*name)
		}
		if cf.flagWasSet(fs, "priority") {
			body["priority"] = *priority
		}
		if cf.flagWasSet(fs, "auth-mode") {
			body["auth_mode"] = strings.TrimSpace(*authMode)
		}
		if cf.flagWasSet(fs, "policy-id") {
			if strings.TrimSpace(*policyID) == "" {
				body["policy_id"] = nil
			} else {
				body["policy_id"] = strings.TrimSpace(*policyID)
			}
		}
		if cf.flagWasSet(fs, "enabled") {
			body["enabled"] = *enabled
		}
		c, err := gatewayClient(fs, cf, deps, "gateway:routes/"+pos[0]+":write")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPatch, "/v1/gateway/routes/"+url.PathEscape(pos[0]), "", body, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		fmt.Fprintf(deps.Stdout, "Updated route %s\n", formatVal(resp["id"]))
		return nil

	case "delete":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return errors.New("usage: aether gateway routes delete <route-id>")
		}
		if err := validateID("route-id", pos[0]); err != nil {
			return err
		}
		c, err := gatewayClient(fs, cf, deps, "gateway:routes/"+pos[0]+":delete")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodDelete, "/v1/gateway/routes/"+url.PathEscape(pos[0]), "", nil, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		fmt.Fprintf(deps.Stdout, "Deleted route %s\n", pos[0])
		return nil
	default:
		return fmt.Errorf("unknown gateway routes subcommand %q", sub)
	}
}

func runGatewayPolicies(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 {
		return errors.New("usage: aether gateway policies <list|create|update|delete>")
	}
	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("gateway policies "+sub, flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)

	switch sub {
	case "list":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return errors.New("usage: aether gateway policies list <gateway-id>")
		}
		if err := validateID("gateway-id", pos[0]); err != nil {
			return err
		}
		c, err := gatewayClient(fs, cf, deps, "gateway:policies/*:read")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodGet, "/v1/gateway/gateways/"+url.PathEscape(pos[0])+"/policies", "", nil, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		rows := [][]string{}
		for _, item := range asSlice(resp["data"]) {
			m := asMap(item)
			rl := "-"
			if m["rate_limit_requests"] != nil {
				rl = fmt.Sprintf("%s/%ss (%s)", formatVal(m["rate_limit_requests"]), formatVal(m["rate_limit_window_seconds"]), formatVal(m["rate_limit_key_by"]))
			}
			rows = append(rows, []string{
				formatVal(m["id"]),
				formatVal(m["name"]),
				rl,
				formatVal(m["fail_mode"]),
				formatVal(m["max_body_bytes"]),
			})
		}
		return writeTable(deps.Stdout, []string{"ID", "NAME", "RATE LIMIT", "FAIL MODE", "MAX BODY"}, rows)

	case "create":
		name := fs.String("name", "", "Policy name (required)")
		rlReqs := fs.Int("rate-limit-requests", 0, "Max requests per window")
		rlWin := fs.Int("rate-limit-window", 0, "Window size in seconds")
		rlKey := fs.String("rate-limit-key-by", "", "api_key, jwt_sub, client_ip, or global")
		failMode := fs.String("fail-mode", "local_fallback", "local_fallback, fail_open, or fail_closed")
		maxBody := fs.Int("max-body-bytes", 1048576, "Max body size in bytes (1..10485760)")
		ipAllow := fs.String("ip-allow", "", "Comma-separated allow CIDRs")
		ipDeny := fs.String("ip-deny", "", "Comma-separated deny CIDRs")
		corsRaw := fs.String("cors-json", "", "JSON object for cors_json")
		xformRaw := fs.String("header-transforms-json", "", "JSON object for header_transforms_json")
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 || strings.TrimSpace(*name) == "" {
			return errors.New("usage: aether gateway policies create <gateway-id> --name <n> [flags]")
		}
		if err := validateID("gateway-id", pos[0]); err != nil {
			return err
		}
		body := map[string]any{
			"name":           strings.TrimSpace(*name),
			"fail_mode":      strings.TrimSpace(*failMode),
			"max_body_bytes": *maxBody,
		}
		if cf.flagWasSet(fs, "rate-limit-requests") {
			body["rate_limit_requests"] = *rlReqs
		}
		if cf.flagWasSet(fs, "rate-limit-window") {
			body["rate_limit_window_seconds"] = *rlWin
		}
		if cf.flagWasSet(fs, "rate-limit-key-by") {
			body["rate_limit_key_by"] = strings.TrimSpace(*rlKey)
		}
		if a := splitCSV(*ipAllow); len(a) > 0 {
			body["ip_allow_cidrs"] = a
		}
		if d := splitCSV(*ipDeny); len(d) > 0 {
			body["ip_deny_cidrs"] = d
		}
		if strings.TrimSpace(*corsRaw) != "" {
			var parsed map[string]any
			if err := json.Unmarshal([]byte(*corsRaw), &parsed); err != nil {
				return fmt.Errorf("invalid --cors-json: %w", err)
			}
			body["cors_json"] = parsed
		}
		if strings.TrimSpace(*xformRaw) != "" {
			var parsed map[string]any
			if err := json.Unmarshal([]byte(*xformRaw), &parsed); err != nil {
				return fmt.Errorf("invalid --header-transforms-json: %w", err)
			}
			body["header_transforms_json"] = parsed
		}
		key, err := cf.idempotencyKey(deps, "gwp-create")
		if err != nil {
			return err
		}
		c, err := gatewayClient(fs, cf, deps, "gateway:policies/*:write")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPost, "/v1/gateway/gateways/"+url.PathEscape(pos[0])+"/policies", key, body, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		fmt.Fprintf(deps.Stdout, "Created policy %s (%s)\n", formatVal(resp["id"]), formatVal(resp["name"]))
		return nil

	case "update":
		name := fs.String("name", "", "Updated policy name")
		failMode := fs.String("fail-mode", "", "local_fallback, fail_open, or fail_closed")
		maxBody := fs.Int("max-body-bytes", 0, "Max body size in bytes")
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return errors.New("usage: aether gateway policies update <policy-id> [flags]")
		}
		if err := validateID("policy-id", pos[0]); err != nil {
			return err
		}
		body := map[string]any{}
		if cf.flagWasSet(fs, "name") {
			body["name"] = strings.TrimSpace(*name)
		}
		if cf.flagWasSet(fs, "fail-mode") {
			body["fail_mode"] = strings.TrimSpace(*failMode)
		}
		if cf.flagWasSet(fs, "max-body-bytes") {
			body["max_body_bytes"] = *maxBody
		}
		c, err := gatewayClient(fs, cf, deps, "gateway:policies/"+pos[0]+":write")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPatch, "/v1/gateway/policies/"+url.PathEscape(pos[0]), "", body, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		fmt.Fprintf(deps.Stdout, "Updated policy %s\n", formatVal(resp["id"]))
		return nil

	case "delete":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return errors.New("usage: aether gateway policies delete <policy-id>")
		}
		if err := validateID("policy-id", pos[0]); err != nil {
			return err
		}
		c, err := gatewayClient(fs, cf, deps, "gateway:policies/"+pos[0]+":delete")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodDelete, "/v1/gateway/policies/"+url.PathEscape(pos[0]), "", nil, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		fmt.Fprintf(deps.Stdout, "Deleted policy %s\n", pos[0])
		return nil
	default:
		return fmt.Errorf("unknown gateway policies subcommand %q", sub)
	}
}

func runGatewayKeys(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 {
		return errors.New("usage: aether gateway keys <list|create|rotate|revoke>")
	}
	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("gateway keys "+sub, flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)

	switch sub {
	case "list":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return errors.New("usage: aether gateway keys list <gateway-id>")
		}
		if err := validateID("gateway-id", pos[0]); err != nil {
			return err
		}
		c, err := gatewayClient(fs, cf, deps, "gateway:keys/*:read")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodGet, "/v1/gateway/gateways/"+url.PathEscape(pos[0])+"/keys", "", nil, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		rows := [][]string{}
		for _, item := range asSlice(resp["data"]) {
			m := asMap(item)
			rows = append(rows, []string{
				formatVal(m["id"]),
				formatVal(m["name"]),
				formatVal(m["key_prefix"]),
				formatVal(m["status"]),
				formatVal(m["last_used_at"]),
			})
		}
		return writeTable(deps.Stdout, []string{"ID", "NAME", "PREFIX", "STATUS", "LAST USED"}, rows)

	case "create":
		name := fs.String("name", "", "Key label (required)")
		scopes := fs.String("scopes", "", "Comma-separated scopes")
		overrideReqs := fs.Int("rate-limit-requests", 0, "Optional per-key override requests")
		overrideWin := fs.Int("rate-limit-window", 0, "Optional per-key override window seconds")
		expiresAt := fs.String("expires-at", "", "Optional ISO-8601 expiration timestamp")
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 || strings.TrimSpace(*name) == "" {
			return errors.New("usage: aether gateway keys create <gateway-id> --name <n> [flags]")
		}
		if err := validateID("gateway-id", pos[0]); err != nil {
			return err
		}
		body := map[string]any{"name": strings.TrimSpace(*name)}
		if s := splitCSV(*scopes); len(s) > 0 {
			body["scopes"] = s
		}
		if cf.flagWasSet(fs, "rate-limit-requests") {
			body["rate_limit_override_requests"] = *overrideReqs
		}
		if cf.flagWasSet(fs, "rate-limit-window") {
			body["rate_limit_override_window_seconds"] = *overrideWin
		}
		if strings.TrimSpace(*expiresAt) != "" {
			body["expires_at"] = strings.TrimSpace(*expiresAt)
		}
		c, err := gatewayClient(fs, cf, deps, "gateway:keys/*:write")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPost, "/v1/gateway/gateways/"+url.PathEscape(pos[0])+"/keys", "", body, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		k := asMap(resp["key"])
		fmt.Fprintf(deps.Stdout, "Created API key %s (prefix=%s)\n", formatVal(k["id"]), formatVal(k["key_prefix"]))
		fmt.Fprintf(deps.Stdout, "Secret (shown once — store securely now): %s\n", formatVal(resp["api_key"]))
		return nil

	case "rotate":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return errors.New("usage: aether gateway keys rotate <key-id>")
		}
		if err := validateID("key-id", pos[0]); err != nil {
			return err
		}
		c, err := gatewayClient(fs, cf, deps, "gateway:keys/"+pos[0]+":rotate")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPost, "/v1/gateway/keys/"+url.PathEscape(pos[0])+"/rotate", "", map[string]any{}, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		k := asMap(resp["key"])
		fmt.Fprintf(deps.Stdout, "Rotated API key %s (new prefix=%s, previous key valid until=%s)\n", formatVal(k["id"]), formatVal(k["key_prefix"]), formatVal(k["prev_expires_at"]))
		fmt.Fprintf(deps.Stdout, "New secret (shown once — store securely now): %s\n", formatVal(resp["api_key"]))
		return nil

	case "revoke":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return errors.New("usage: aether gateway keys revoke <key-id>")
		}
		if err := validateID("key-id", pos[0]); err != nil {
			return err
		}
		c, err := gatewayClient(fs, cf, deps, "gateway:keys/"+pos[0]+":delete")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodDelete, "/v1/gateway/keys/"+url.PathEscape(pos[0]), "", nil, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		fmt.Fprintf(deps.Stdout, "Revoked API key %s\n", formatVal(resp["id"]))
		return nil
	default:
		return fmt.Errorf("unknown gateway keys subcommand %q", sub)
	}
}

func runGatewayDomains(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 {
		return errors.New("usage: aether gateway domains <list|create|verify|delete>")
	}
	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("gateway domains "+sub, flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)

	switch sub {
	case "list":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return errors.New("usage: aether gateway domains list <gateway-id>")
		}
		if err := validateID("gateway-id", pos[0]); err != nil {
			return err
		}
		c, err := gatewayClient(fs, cf, deps, "gateway:domains/*:read")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodGet, "/v1/gateway/gateways/"+url.PathEscape(pos[0])+"/domains", "", nil, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		rows := [][]string{}
		for _, item := range asSlice(resp["data"]) {
			m := asMap(item)
			rows = append(rows, []string{
				formatVal(m["id"]),
				formatVal(m["hostname"]),
				formatVal(m["status"]),
				formatVal(m["verification_token"]),
			})
		}
		return writeTable(deps.Stdout, []string{"ID", "HOSTNAME", "STATUS", "VERIFICATION TOKEN"}, rows)

	case "create":
		hostname := fs.String("hostname", "", "Custom hostname (required)")
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 || strings.TrimSpace(*hostname) == "" {
			return errors.New("usage: aether gateway domains create <gateway-id> --hostname <host>")
		}
		if err := validateID("gateway-id", pos[0]); err != nil {
			return err
		}
		key, err := cf.idempotencyKey(deps, "gwd-create")
		if err != nil {
			return err
		}
		c, err := gatewayClient(fs, cf, deps, "gateway:domains/*:write")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPost, "/v1/gateway/gateways/"+url.PathEscape(pos[0])+"/domains", key, map[string]any{
			"hostname": strings.TrimSpace(*hostname),
		}, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		fmt.Fprintf(deps.Stdout, "Attached domain %s (%s, status=%s)\n", formatVal(resp["id"]), formatVal(resp["hostname"]), formatVal(resp["status"]))
		return nil

	case "verify":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return errors.New("usage: aether gateway domains verify <domain-id>")
		}
		if err := validateID("domain-id", pos[0]); err != nil {
			return err
		}
		c, err := gatewayClient(fs, cf, deps, "gateway:domains/"+pos[0]+":write")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPost, "/v1/gateway/domains/"+url.PathEscape(pos[0])+"/verify", "", map[string]any{}, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		fmt.Fprintf(deps.Stdout, "Domain %s verification status=%s\n", formatVal(resp["id"]), formatVal(resp["status"]))
		return nil

	case "delete":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return errors.New("usage: aether gateway domains delete <domain-id>")
		}
		if err := validateID("domain-id", pos[0]); err != nil {
			return err
		}
		c, err := gatewayClient(fs, cf, deps, "gateway:domains/"+pos[0]+":delete")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodDelete, "/v1/gateway/domains/"+url.PathEscape(pos[0]), "", nil, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		fmt.Fprintf(deps.Stdout, "Detached domain %s\n", pos[0])
		return nil
	default:
		return fmt.Errorf("unknown gateway domains subcommand %q", sub)
	}
}

func runGatewayAuditLogs(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 || args[0] != "list" {
		return errors.New("usage: aether gateway audit-logs list <gateway-id> [--limit N]")
	}
	fs := flag.NewFlagSet("gateway audit-logs list", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	limit := fs.Int("limit", 50, "Maximum number of audit records (1..200)")
	pos, err := parseFlagsInterleaved(fs, args[1:])
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: aether gateway audit-logs list <gateway-id> [--limit N]")
	}
	if err := validateID("gateway-id", pos[0]); err != nil {
		return err
	}
	c, err := gatewayClient(fs, cf, deps, "gateway:gateways/"+pos[0]+":read")
	if err != nil {
		return err
	}
	path := "/v1/gateway/gateways/" + url.PathEscape(pos[0]) + "/audit-logs?limit=" + strconv.Itoa(*limit)
	var resp map[string]any
	if err := c.DoJSON(ctx, http.MethodGet, path, "", nil, &resp); err != nil {
		return err
	}
	if *cf.JSON {
		return writeJSON(deps.Stdout, resp)
	}
	rows := [][]string{}
	for _, item := range asSlice(resp["data"]) {
		m := asMap(item)
		rows = append(rows, []string{
			formatVal(m["id"]),
			formatVal(m["action"]),
			formatVal(m["actor_type"]),
			formatVal(m["resource_id"]),
			formatVal(m["created_at"]),
		})
	}
	return writeTable(deps.Stdout, []string{"ID", "ACTION", "ACTOR", "RESOURCE", "CREATED AT"}, rows)
}
