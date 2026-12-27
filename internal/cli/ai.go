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

const aiGatewayAudience = "aether-ai-gateway"

func aiGatewayClient(fs *flag.FlagSet, cf CommonFlags, deps Deps, scope string) (*client.Client, error) {
	c, _, err := buildPlatformClient(fs, cf, deps, "ai_gateway", aiGatewayAudience, scope, false)
	return c, err
}

func runAI(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(deps.Stdout, `Usage: aether ai <command> [flags]

Commands:
  list                  List AI gateways
  get <id>              Get an AI gateway and recent hourly usage summary
  create                Create an AI gateway (--name ...)
  update <id>           Update an AI gateway
  delete <id>           Delete an AI gateway (requires custom domains detached)
  purge-cache <id>      Increment cache_epoch to invalidate cached responses in O(1)
  providers             create <gw-id>, list <gw-id>, update <provider-id>, rotate-key <provider-id>, delete <provider-id>
  routes                create <gw-id>, list <gw-id>, update <route-id>, delete <route-id>
  keys                  create <gw-id>, list <gw-id>, rotate <key-id>, revoke <key-id>
  domains               create <gw-id> --hostname <host>, list <gw-id>, verify <domain-id>, delete <domain-id>
  audit-logs            list <gw-id> [--limit N] (or audit-logs <gw-id>)`)
		return nil
	}

	sub, rest := args[0], args[1:]
	switch sub {
	case "list", "get", "create", "update", "delete", "purge-cache":
		return runAIResource(ctx, sub, rest, deps)
	case "providers":
		return runAIProviders(ctx, rest, deps)
	case "routes":
		return runAIRoutes(ctx, rest, deps)
	case "keys":
		return runAIKeys(ctx, rest, deps)
	case "domains":
		return runAIDomains(ctx, rest, deps)
	case "audit-logs":
		return runAIAuditLogs(ctx, rest, deps)
	default:
		return fmt.Errorf("unknown ai subcommand %q", sub)
	}
}

func parseNullableInt64(raw, flagName string) (any, error) {
	v := strings.TrimSpace(raw)
	if v == "" || strings.EqualFold(v, "null") || strings.EqualFold(v, "none") {
		return nil, nil
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < 1 {
		return nil, fmt.Errorf("invalid %s %q: expected positive integer or null", flagName, raw)
	}
	return n, nil
}

func parseNullableBool(raw, flagName string) (any, error) {
	v := strings.TrimSpace(raw)
	if v == "" || strings.EqualFold(v, "null") || strings.EqualFold(v, "none") {
		return nil, nil
	}
	switch strings.ToLower(v) {
	case "true", "1", "yes":
		return true, nil
	case "false", "0", "no":
		return false, nil
	default:
		return nil, fmt.Errorf("invalid %s %q: expected true, false, or null", flagName, raw)
	}
}

func parseJSONObject(raw, flagName string) (map[string]any, error) {
	var parsed map[string]any
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		return nil, fmt.Errorf("invalid %s: %w", flagName, err)
	}
	if parsed == nil {
		return nil, fmt.Errorf("invalid %s: expected JSON object", flagName)
	}
	return parsed, nil
}

func parseJSONStringMap(raw, flagName string) (map[string]string, error) {
	var parsed map[string]string
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		return nil, fmt.Errorf("invalid %s: %w", flagName, err)
	}
	if parsed == nil {
		return nil, fmt.Errorf("invalid %s: expected JSON object of string values", flagName)
	}
	return parsed, nil
}

func runAIResource(ctx context.Context, sub string, args []string, deps Deps) error {
	fs := flag.NewFlagSet("ai "+sub, flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)

	switch sub {
	case "list":
		if _, err := parseFlagsInterleaved(fs, args); err != nil {
			return err
		}
		c, err := aiGatewayClient(fs, cf, deps, "ai_gateway:gateways/*:read")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodGet, "/v1/ai-gateway/gateways", "", nil, &resp); err != nil {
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
				formatVal(m["cache_epoch"]),
				formatVal(m["managed_hostname"]),
			})
		}
		return writeTable(deps.Stdout, []string{"ID", "NAME", "STATUS", "SUSPENDED", "CACHE EPOCH", "HOSTNAME"}, rows)

	case "get":
		pos, err := parseFlagsInterleaved(fs, args)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return errors.New("usage: aether ai get <gateway-id>")
		}
		if err := validateID("gateway-id", pos[0]); err != nil {
			return err
		}
		c, err := aiGatewayClient(fs, cf, deps, "ai_gateway:gateways/"+pos[0]+":read")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodGet, "/v1/ai-gateway/gateways/"+url.PathEscape(pos[0]), "", nil, &resp); err != nil {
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
			{"cache_enabled", formatVal(resp["cache_enabled"])},
			{"cache_ttl_secs", formatVal(resp["cache_ttl_secs"])},
			{"cache_epoch", formatVal(resp["cache_epoch"])},
			{"stream_idle_timeout_secs", formatVal(resp["stream_idle_timeout_secs"])},
			{"inject_stream_usage_opt", formatVal(resp["inject_stream_usage_opt"])},
			{"rpm_limit", formatVal(resp["rpm_limit"])},
			{"tpm_limit", formatVal(resp["tpm_limit"])},
			{"budget_daily_micro_usd", formatVal(resp["budget_daily_micro_usd"])},
			{"budget_monthly_micro_usd", formatVal(resp["budget_monthly_micro_usd"])},
			{"fail_mode", formatVal(resp["fail_mode"])},
			{"revision_seq", formatVal(resp["revision_seq"])},
		})

	case "create":
		name := fs.String("name", "", "AI gateway display name (required)")
		cacheEnabled := fs.Bool("cache-enabled", false, "Enable deterministic response caching")
		cacheTTL := fs.Int("cache-ttl-secs", 300, "Default cache TTL in seconds (1..86400)")
		streamIdle := fs.Int("stream-idle-timeout-secs", 60, "SSE idle timeout in seconds (10..300)")
		injectUsage := fs.Bool("inject-stream-usage-opt", true, "Default stream usage injection for compatible targets")
		rpmLimit := fs.String("rpm-limit", "", "Optional requests-per-minute limit (integer or null)")
		tpmLimit := fs.String("tpm-limit", "", "Optional tokens-per-minute limit (integer or null)")
		budgetDaily := fs.String("budget-daily-micro-usd", "", "Optional daily UTC budget in micro-USD (integer or null)")
		budgetMonthly := fs.String("budget-monthly-micro-usd", "", "Optional monthly UTC budget in micro-USD (integer or null)")
		failMode := fs.String("fail-mode", "local_fallback", "local_fallback, fail_open, or fail_closed")
		if _, err := parseFlagsInterleaved(fs, args); err != nil {
			return err
		}
		if strings.TrimSpace(*name) == "" {
			return errors.New("--name is required")
		}
		body := map[string]any{
			"name":                     strings.TrimSpace(*name),
			"cache_enabled":            *cacheEnabled,
			"cache_ttl_secs":           *cacheTTL,
			"stream_idle_timeout_secs": *streamIdle,
			"inject_stream_usage_opt":  *injectUsage,
			"fail_mode":                strings.TrimSpace(*failMode),
		}
		if cf.flagWasSet(fs, "rpm-limit") {
			v, err := parseNullableInt64(*rpmLimit, "--rpm-limit")
			if err != nil {
				return err
			}
			body["rpm_limit"] = v
		}
		if cf.flagWasSet(fs, "tpm-limit") {
			v, err := parseNullableInt64(*tpmLimit, "--tpm-limit")
			if err != nil {
				return err
			}
			body["tpm_limit"] = v
		}
		if cf.flagWasSet(fs, "budget-daily-micro-usd") {
			v, err := parseNullableInt64(*budgetDaily, "--budget-daily-micro-usd")
			if err != nil {
				return err
			}
			body["budget_daily_micro_usd"] = v
		}
		if cf.flagWasSet(fs, "budget-monthly-micro-usd") {
			v, err := parseNullableInt64(*budgetMonthly, "--budget-monthly-micro-usd")
			if err != nil {
				return err
			}
			body["budget_monthly_micro_usd"] = v
		}
		key, err := cf.idempotencyKey(deps, "aig-create")
		if err != nil {
			return err
		}
		c, err := aiGatewayClient(fs, cf, deps, "ai_gateway:gateways/*:write")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPost, "/v1/ai-gateway/gateways", key, body, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		fmt.Fprintf(deps.Stdout, "Created AI gateway %s (%s)\n", formatVal(resp["id"]), formatVal(resp["managed_hostname"]))
		return nil

	case "update":
		name := fs.String("name", "", "Updated AI gateway name")
		status := fs.String("status", "", "Status: active or paused")
		cacheEnabled := fs.Bool("cache-enabled", false, "Enable or disable response caching")
		cacheTTL := fs.Int("cache-ttl-secs", 0, "Default cache TTL in seconds (1..86400)")
		streamIdle := fs.Int("stream-idle-timeout-secs", 0, "SSE idle timeout in seconds (10..300)")
		injectUsage := fs.Bool("inject-stream-usage-opt", true, "Default stream usage injection")
		rpmLimit := fs.String("rpm-limit", "", "Requests-per-minute limit (integer or null)")
		tpmLimit := fs.String("tpm-limit", "", "Tokens-per-minute limit (integer or null)")
		budgetDaily := fs.String("budget-daily-micro-usd", "", "Daily UTC budget in micro-USD (integer or null)")
		budgetMonthly := fs.String("budget-monthly-micro-usd", "", "Monthly UTC budget in micro-USD (integer or null)")
		failMode := fs.String("fail-mode", "", "local_fallback, fail_open, or fail_closed")
		pos, err := parseFlagsInterleaved(fs, args)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return errors.New("usage: aether ai update <gateway-id> [flags]")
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
		if cf.flagWasSet(fs, "cache-enabled") {
			body["cache_enabled"] = *cacheEnabled
		}
		if cf.flagWasSet(fs, "cache-ttl-secs") {
			body["cache_ttl_secs"] = *cacheTTL
		}
		if cf.flagWasSet(fs, "stream-idle-timeout-secs") {
			body["stream_idle_timeout_secs"] = *streamIdle
		}
		if cf.flagWasSet(fs, "inject-stream-usage-opt") {
			body["inject_stream_usage_opt"] = *injectUsage
		}
		if cf.flagWasSet(fs, "rpm-limit") {
			v, err := parseNullableInt64(*rpmLimit, "--rpm-limit")
			if err != nil {
				return err
			}
			body["rpm_limit"] = v
		}
		if cf.flagWasSet(fs, "tpm-limit") {
			v, err := parseNullableInt64(*tpmLimit, "--tpm-limit")
			if err != nil {
				return err
			}
			body["tpm_limit"] = v
		}
		if cf.flagWasSet(fs, "budget-daily-micro-usd") {
			v, err := parseNullableInt64(*budgetDaily, "--budget-daily-micro-usd")
			if err != nil {
				return err
			}
			body["budget_daily_micro_usd"] = v
		}
		if cf.flagWasSet(fs, "budget-monthly-micro-usd") {
			v, err := parseNullableInt64(*budgetMonthly, "--budget-monthly-micro-usd")
			if err != nil {
				return err
			}
			body["budget_monthly_micro_usd"] = v
		}
		if cf.flagWasSet(fs, "fail-mode") {
			body["fail_mode"] = strings.TrimSpace(*failMode)
		}
		c, err := aiGatewayClient(fs, cf, deps, "ai_gateway:gateways/"+pos[0]+":write")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPatch, "/v1/ai-gateway/gateways/"+url.PathEscape(pos[0]), "", body, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		fmt.Fprintf(deps.Stdout, "Updated AI gateway %s (status=%s, rev=%s)\n", formatVal(resp["id"]), formatVal(resp["status"]), formatVal(resp["revision_seq"]))
		return nil

	case "delete":
		pos, err := parseFlagsInterleaved(fs, args)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return errors.New("usage: aether ai delete <gateway-id>")
		}
		if err := validateID("gateway-id", pos[0]); err != nil {
			return err
		}
		c, err := aiGatewayClient(fs, cf, deps, "ai_gateway:gateways/"+pos[0]+":delete")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodDelete, "/v1/ai-gateway/gateways/"+url.PathEscape(pos[0]), "", nil, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		fmt.Fprintf(deps.Stdout, "Deleted AI gateway %s\n", pos[0])
		return nil

	case "purge-cache":
		pos, err := parseFlagsInterleaved(fs, args)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return errors.New("usage: aether ai purge-cache <gateway-id>")
		}
		if err := validateID("gateway-id", pos[0]); err != nil {
			return err
		}
		key, err := cf.idempotencyKey(deps, "aig-purge")
		if err != nil {
			return err
		}
		c, err := aiGatewayClient(fs, cf, deps, "ai_gateway:gateways/"+pos[0]+":purge")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPost, "/v1/ai-gateway/gateways/"+url.PathEscape(pos[0])+"/cache/purge", key, map[string]any{}, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		fmt.Fprintf(deps.Stdout, "Purged AI gateway %s cache (cache_epoch=%s)\n", formatVal(resp["gateway_id"]), formatVal(resp["cache_epoch"]))
		return nil
	}
	return nil
}

func runAIProviders(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 {
		return errors.New("usage: aether ai providers <create|list|update|rotate-key|delete>")
	}
	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("ai providers "+sub, flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)

	switch sub {
	case "list":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return errors.New("usage: aether ai providers list <gateway-id>")
		}
		if err := validateID("gateway-id", pos[0]); err != nil {
			return err
		}
		c, err := aiGatewayClient(fs, cf, deps, "ai_gateway:providers/*:read")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodGet, "/v1/ai-gateway/gateways/"+url.PathEscape(pos[0])+"/providers", "", nil, &resp); err != nil {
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
				formatVal(m["protocol"]),
				formatVal(m["base_url"]),
				formatVal(m["has_api_key"]),
				formatVal(m["key_version"]),
				formatVal(m["enabled"]),
			})
		}
		return writeTable(deps.Stdout, []string{"ID", "NAME", "PROTOCOL", "BASE URL", "HAS KEY", "KEY VER", "ENABLED"}, rows)

	case "create":
		name := fs.String("name", "", "Provider display name (required)")
		protocol := fs.String("protocol", "", "chat_completions_v1, messages_v1, or custom_http (required)")
		baseURL := fs.String("base-url", "", "Provider base URL (required)")
		apiKey := fs.String("api-key", "", "Optional BYOK provider API key")
		apiKeyStdin := fs.Bool("api-key-stdin", false, "Read BYOK provider API key from stdin")
		authHeaderName := fs.String("auth-header-name", "", "Optional auth header name (default authorization)")
		authHeaderPrefix := fs.String("auth-header-prefix", "", "Optional auth header prefix (default 'Bearer ')")
		injectUsage := fs.Bool("inject-stream-usage-opt", true, "Inject stream_options.include_usage when supported")
		defaultHeadersRaw := fs.String("default-headers", "", "JSON object of default upstream headers")
		pricingRaw := fs.String("pricing", "", "JSON object of model pricing metadata")
		enabled := fs.Bool("enabled", true, "Enable or disable provider")
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 || strings.TrimSpace(*name) == "" || strings.TrimSpace(*protocol) == "" || strings.TrimSpace(*baseURL) == "" {
			return errors.New("usage: aether ai providers create <gateway-id> --name <n> --protocol <p> --base-url <url> [flags]")
		}
		if err := validateID("gateway-id", pos[0]); err != nil {
			return err
		}
		if *apiKeyStdin && cf.flagWasSet(fs, "api-key") {
			return errors.New("cannot specify both --api-key and --api-key-stdin")
		}
		body := map[string]any{
			"name":                    strings.TrimSpace(*name),
			"protocol":                strings.TrimSpace(*protocol),
			"base_url":                strings.TrimSpace(*baseURL),
			"inject_stream_usage_opt": *injectUsage,
			"enabled":                 *enabled,
		}
		if *apiKeyStdin {
			secret, err := readSecretStdin(deps.Stdin, "--api-key-stdin")
			if err != nil {
				return err
			}
			body["api_key"] = secret
		} else if cf.flagWasSet(fs, "api-key") && strings.TrimSpace(*apiKey) != "" {
			body["api_key"] = strings.TrimSpace(*apiKey)
		}
		if cf.flagWasSet(fs, "auth-header-name") {
			body["auth_header_name"] = strings.TrimSpace(*authHeaderName)
		}
		if cf.flagWasSet(fs, "auth-header-prefix") {
			body["auth_header_prefix"] = *authHeaderPrefix
		}
		if strings.TrimSpace(*defaultHeadersRaw) != "" {
			parsed, err := parseJSONStringMap(*defaultHeadersRaw, "--default-headers")
			if err != nil {
				return err
			}
			body["default_headers_json"] = parsed
		}
		if strings.TrimSpace(*pricingRaw) != "" {
			parsed, err := parseJSONObject(*pricingRaw, "--pricing")
			if err != nil {
				return err
			}
			body["pricing_json"] = parsed
		}
		key, err := cf.idempotencyKey(deps, "aip-create")
		if err != nil {
			return err
		}
		c, err := aiGatewayClient(fs, cf, deps, "ai_gateway:providers/*:write")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPost, "/v1/ai-gateway/gateways/"+url.PathEscape(pos[0])+"/providers", key, body, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		fmt.Fprintf(deps.Stdout, "Created AI provider %s (%s, protocol=%s)\n", formatVal(resp["id"]), formatVal(resp["name"]), formatVal(resp["protocol"]))
		return nil

	case "update":
		name := fs.String("name", "", "Updated provider name")
		baseURL := fs.String("base-url", "", "Updated provider base URL")
		authHeaderName := fs.String("auth-header-name", "", "Updated auth header name")
		authHeaderPrefix := fs.String("auth-header-prefix", "", "Updated auth header prefix")
		injectUsage := fs.Bool("inject-stream-usage-opt", true, "Inject stream_options.include_usage when supported")
		defaultHeadersRaw := fs.String("default-headers", "", "JSON object of default upstream headers")
		pricingRaw := fs.String("pricing", "", "JSON object of model pricing metadata")
		enabled := fs.Bool("enabled", true, "Enable or disable provider")
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return errors.New("usage: aether ai providers update <provider-id> [flags]")
		}
		if err := validateID("provider-id", pos[0]); err != nil {
			return err
		}
		body := map[string]any{}
		if cf.flagWasSet(fs, "name") {
			body["name"] = strings.TrimSpace(*name)
		}
		if cf.flagWasSet(fs, "base-url") {
			body["base_url"] = strings.TrimSpace(*baseURL)
		}
		if cf.flagWasSet(fs, "auth-header-name") {
			body["auth_header_name"] = strings.TrimSpace(*authHeaderName)
		}
		if cf.flagWasSet(fs, "auth-header-prefix") {
			body["auth_header_prefix"] = *authHeaderPrefix
		}
		if cf.flagWasSet(fs, "inject-stream-usage-opt") {
			body["inject_stream_usage_opt"] = *injectUsage
		}
		if strings.TrimSpace(*defaultHeadersRaw) != "" {
			parsed, err := parseJSONStringMap(*defaultHeadersRaw, "--default-headers")
			if err != nil {
				return err
			}
			body["default_headers_json"] = parsed
		}
		if strings.TrimSpace(*pricingRaw) != "" {
			parsed, err := parseJSONObject(*pricingRaw, "--pricing")
			if err != nil {
				return err
			}
			body["pricing_json"] = parsed
		}
		if cf.flagWasSet(fs, "enabled") {
			body["enabled"] = *enabled
		}
		c, err := aiGatewayClient(fs, cf, deps, "ai_gateway:providers/"+pos[0]+":write")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPatch, "/v1/ai-gateway/providers/"+url.PathEscape(pos[0]), "", body, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		fmt.Fprintf(deps.Stdout, "Updated AI provider %s\n", formatVal(resp["id"]))
		return nil

	case "rotate-key":
		apiKey := fs.String("api-key", "", "New BYOK provider API key")
		apiKeyStdin := fs.Bool("api-key-stdin", false, "Read new BYOK provider API key from stdin")
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return errors.New("usage: aether ai providers rotate-key <provider-id> (--api-key <key> | --api-key-stdin)")
		}
		if err := validateID("provider-id", pos[0]); err != nil {
			return err
		}
		if *apiKeyStdin && cf.flagWasSet(fs, "api-key") {
			return errors.New("cannot specify both --api-key and --api-key-stdin")
		}
		secret := strings.TrimSpace(*apiKey)
		if *apiKeyStdin {
			var err error
			secret, err = readSecretStdin(deps.Stdin, "--api-key-stdin")
			if err != nil {
				return err
			}
		}
		if secret == "" {
			return errors.New("--api-key or --api-key-stdin is required")
		}
		c, err := aiGatewayClient(fs, cf, deps, "ai_gateway:providers/"+pos[0]+":rotate")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPost, "/v1/ai-gateway/providers/"+url.PathEscape(pos[0])+"/rotate-key", "", map[string]any{
			"api_key": secret,
		}, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		fmt.Fprintf(deps.Stdout, "Rotated key for AI provider %s (key_version=%s)\n", formatVal(resp["id"]), formatVal(resp["key_version"]))
		return nil

	case "delete":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return errors.New("usage: aether ai providers delete <provider-id>")
		}
		if err := validateID("provider-id", pos[0]); err != nil {
			return err
		}
		c, err := aiGatewayClient(fs, cf, deps, "ai_gateway:providers/"+pos[0]+":delete")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodDelete, "/v1/ai-gateway/providers/"+url.PathEscape(pos[0]), "", nil, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		fmt.Fprintf(deps.Stdout, "Deleted AI provider %s\n", pos[0])
		return nil
	default:
		return fmt.Errorf("unknown ai providers subcommand %q", sub)
	}
}

func runAIRoutes(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 {
		return errors.New("usage: aether ai routes <create|list|update|delete>")
	}
	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("ai routes "+sub, flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)

	switch sub {
	case "list":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return errors.New("usage: aether ai routes list <gateway-id>")
		}
		if err := validateID("gateway-id", pos[0]); err != nil {
			return err
		}
		c, err := aiGatewayClient(fs, cf, deps, "ai_gateway:routes/*:read")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodGet, "/v1/ai-gateway/gateways/"+url.PathEscape(pos[0])+"/routes", "", nil, &resp); err != nil {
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
				formatVal(m["endpoint_kind"]),
				formatVal(m["model_pattern"]),
				formatVal(m["primary_provider_id"]),
				strconv.Itoa(len(asSlice(m["targets"]))),
				formatVal(m["enabled"]),
			})
		}
		return writeTable(deps.Stdout, []string{"ID", "PRIORITY", "ENDPOINT", "MODEL", "PRIMARY PROVIDER", "TARGETS", "ENABLED"}, rows)

	case "create":
		name := fs.String("name", "", "Route display name (required)")
		priority := fs.Int("priority", 100, "Route priority (1..1000)")
		endpointKind := fs.String("endpoint-kind", "any", "chat_completions, embeddings, messages, or any")
		modelPattern := fs.String("model-pattern", "", "Model name or prefix pattern (required)")
		targetsRaw := fs.String("targets", "", "JSON array of route targets ([{provider_id,upstream_model,timeout_ms}])")
		providerID := fs.String("provider-id", "", "Single-target shorthand provider ID")
		upstreamModel := fs.String("upstream-model", "", "Single-target shorthand upstream model rewrite")
		timeoutMs := fs.Int("timeout-ms", 60000, "Single-target shorthand connect/TTFB timeout in ms (500..120000)")
		cacheEnabled := fs.String("cache-enabled", "", "Override gateway cache_enabled (true, false, or null)")
		cacheTTL := fs.String("cache-ttl-secs", "", "Override gateway cache_ttl_secs (integer or null)")
		cacheNonDet := fs.Bool("cache-non-deterministic", false, "Allow caching non-zero or omitted temperature requests")
		injectUsage := fs.String("inject-stream-usage-opt", "", "Override stream usage injection (true, false, or null)")
		enabled := fs.Bool("enabled", true, "Enable or disable route")
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 || strings.TrimSpace(*name) == "" || strings.TrimSpace(*modelPattern) == "" {
			return errors.New("usage: aether ai routes create <gateway-id> --name <n> --model-pattern <m> (--targets <json> | --provider-id <id>) [flags]")
		}
		if err := validateID("gateway-id", pos[0]); err != nil {
			return err
		}
		var targets []map[string]any
		if strings.TrimSpace(*targetsRaw) != "" {
			if err := json.Unmarshal([]byte(*targetsRaw), &targets); err != nil {
				return fmt.Errorf("invalid --targets JSON array: %w", err)
			}
		} else if strings.TrimSpace(*providerID) != "" {
			t := map[string]any{
				"provider_id": strings.TrimSpace(*providerID),
				"timeout_ms":  *timeoutMs,
			}
			if strings.TrimSpace(*upstreamModel) != "" {
				t["upstream_model"] = strings.TrimSpace(*upstreamModel)
			}
			targets = []map[string]any{t}
		} else {
			return errors.New("either --targets or --provider-id is required")
		}
		body := map[string]any{
			"name":                    strings.TrimSpace(*name),
			"priority":                *priority,
			"endpoint_kind":           strings.TrimSpace(*endpointKind),
			"model_pattern":           strings.TrimSpace(*modelPattern),
			"targets":                 targets,
			"cache_non_deterministic": *cacheNonDet,
			"enabled":                 *enabled,
		}
		if cf.flagWasSet(fs, "cache-enabled") {
			v, err := parseNullableBool(*cacheEnabled, "--cache-enabled")
			if err != nil {
				return err
			}
			body["cache_enabled"] = v
		}
		if cf.flagWasSet(fs, "cache-ttl-secs") {
			v, err := parseNullableInt64(*cacheTTL, "--cache-ttl-secs")
			if err != nil {
				return err
			}
			body["cache_ttl_secs"] = v
		}
		if cf.flagWasSet(fs, "inject-stream-usage-opt") {
			v, err := parseNullableBool(*injectUsage, "--inject-stream-usage-opt")
			if err != nil {
				return err
			}
			body["inject_stream_usage_opt"] = v
		}
		key, err := cf.idempotencyKey(deps, "air-create")
		if err != nil {
			return err
		}
		c, err := aiGatewayClient(fs, cf, deps, "ai_gateway:routes/*:write")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPost, "/v1/ai-gateway/gateways/"+url.PathEscape(pos[0])+"/routes", key, body, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		fmt.Fprintf(deps.Stdout, "Created AI route %s (priority=%s, model=%s)\n", formatVal(resp["id"]), formatVal(resp["priority"]), formatVal(resp["model_pattern"]))
		return nil

	case "update":
		name := fs.String("name", "", "Updated route name")
		priority := fs.Int("priority", 0, "Updated priority (1..1000)")
		endpointKind := fs.String("endpoint-kind", "", "Updated endpoint kind")
		modelPattern := fs.String("model-pattern", "", "Updated model pattern")
		targetsRaw := fs.String("targets", "", "Updated JSON array of route targets")
		cacheEnabled := fs.String("cache-enabled", "", "Override cache_enabled (true, false, or null)")
		cacheTTL := fs.String("cache-ttl-secs", "", "Override cache_ttl_secs (integer or null)")
		cacheNonDet := fs.Bool("cache-non-deterministic", false, "Allow caching non-zero or omitted temperature requests")
		injectUsage := fs.String("inject-stream-usage-opt", "", "Override stream usage injection (true, false, or null)")
		enabled := fs.Bool("enabled", true, "Enable or disable route")
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return errors.New("usage: aether ai routes update <route-id> [flags]")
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
		if cf.flagWasSet(fs, "endpoint-kind") {
			body["endpoint_kind"] = strings.TrimSpace(*endpointKind)
		}
		if cf.flagWasSet(fs, "model-pattern") {
			body["model_pattern"] = strings.TrimSpace(*modelPattern)
		}
		if strings.TrimSpace(*targetsRaw) != "" {
			var targets []map[string]any
			if err := json.Unmarshal([]byte(*targetsRaw), &targets); err != nil {
				return fmt.Errorf("invalid --targets JSON array: %w", err)
			}
			body["targets"] = targets
		}
		if cf.flagWasSet(fs, "cache-enabled") {
			v, err := parseNullableBool(*cacheEnabled, "--cache-enabled")
			if err != nil {
				return err
			}
			body["cache_enabled"] = v
		}
		if cf.flagWasSet(fs, "cache-ttl-secs") {
			v, err := parseNullableInt64(*cacheTTL, "--cache-ttl-secs")
			if err != nil {
				return err
			}
			body["cache_ttl_secs"] = v
		}
		if cf.flagWasSet(fs, "cache-non-deterministic") {
			body["cache_non_deterministic"] = *cacheNonDet
		}
		if cf.flagWasSet(fs, "inject-stream-usage-opt") {
			v, err := parseNullableBool(*injectUsage, "--inject-stream-usage-opt")
			if err != nil {
				return err
			}
			body["inject_stream_usage_opt"] = v
		}
		if cf.flagWasSet(fs, "enabled") {
			body["enabled"] = *enabled
		}
		c, err := aiGatewayClient(fs, cf, deps, "ai_gateway:routes/"+pos[0]+":write")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPatch, "/v1/ai-gateway/routes/"+url.PathEscape(pos[0]), "", body, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		fmt.Fprintf(deps.Stdout, "Updated AI route %s\n", formatVal(resp["id"]))
		return nil

	case "delete":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return errors.New("usage: aether ai routes delete <route-id>")
		}
		if err := validateID("route-id", pos[0]); err != nil {
			return err
		}
		c, err := aiGatewayClient(fs, cf, deps, "ai_gateway:routes/"+pos[0]+":delete")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodDelete, "/v1/ai-gateway/routes/"+url.PathEscape(pos[0]), "", nil, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		fmt.Fprintf(deps.Stdout, "Deleted AI route %s\n", pos[0])
		return nil
	default:
		return fmt.Errorf("unknown ai routes subcommand %q", sub)
	}
}

func runAIKeys(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 {
		return errors.New("usage: aether ai keys <create|list|rotate|revoke>")
	}
	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("ai keys "+sub, flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)

	switch sub {
	case "list":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return errors.New("usage: aether ai keys list <gateway-id>")
		}
		if err := validateID("gateway-id", pos[0]); err != nil {
			return err
		}
		c, err := aiGatewayClient(fs, cf, deps, "ai_gateway:keys/*:read")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodGet, "/v1/ai-gateway/gateways/"+url.PathEscape(pos[0])+"/keys", "", nil, &resp); err != nil {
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
		name := fs.String("name", "", "Virtual key label (required)")
		allowedModels := fs.String("allowed-models", "", "Comma-separated allowed model patterns")
		rpmOverride := fs.String("rpm-limit-override", "", "Optional RPM override (integer or null)")
		tpmOverride := fs.String("tpm-limit-override", "", "Optional TPM override (integer or null)")
		budgetDaily := fs.String("budget-daily-micro-usd-override", "", "Optional daily budget override in micro-USD")
		budgetMonthly := fs.String("budget-monthly-micro-usd-override", "", "Optional monthly budget override in micro-USD")
		expiresAt := fs.String("expires-at", "", "Optional ISO-8601 expiration timestamp")
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 || strings.TrimSpace(*name) == "" {
			return errors.New("usage: aether ai keys create <gateway-id> --name <n> [flags]")
		}
		if err := validateID("gateway-id", pos[0]); err != nil {
			return err
		}
		body := map[string]any{"name": strings.TrimSpace(*name)}
		if m := splitCSV(*allowedModels); len(m) > 0 {
			body["allowed_models"] = m
		}
		if cf.flagWasSet(fs, "rpm-limit-override") {
			v, err := parseNullableInt64(*rpmOverride, "--rpm-limit-override")
			if err != nil {
				return err
			}
			body["rpm_limit_override"] = v
		}
		if cf.flagWasSet(fs, "tpm-limit-override") {
			v, err := parseNullableInt64(*tpmOverride, "--tpm-limit-override")
			if err != nil {
				return err
			}
			body["tpm_limit_override"] = v
		}
		if cf.flagWasSet(fs, "budget-daily-micro-usd-override") {
			v, err := parseNullableInt64(*budgetDaily, "--budget-daily-micro-usd-override")
			if err != nil {
				return err
			}
			body["budget_daily_micro_usd_override"] = v
		}
		if cf.flagWasSet(fs, "budget-monthly-micro-usd-override") {
			v, err := parseNullableInt64(*budgetMonthly, "--budget-monthly-micro-usd-override")
			if err != nil {
				return err
			}
			body["budget_monthly_micro_usd_override"] = v
		}
		if strings.TrimSpace(*expiresAt) != "" {
			body["expires_at"] = strings.TrimSpace(*expiresAt)
		}
		key, err := cf.idempotencyKey(deps, "aik-create")
		if err != nil {
			return err
		}
		c, err := aiGatewayClient(fs, cf, deps, "ai_gateway:keys/*:write")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPost, "/v1/ai-gateway/gateways/"+url.PathEscape(pos[0])+"/keys", key, body, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		k := asMap(resp["key"])
		fmt.Fprintf(deps.Stdout, "Created virtual key %s (prefix=%s)\n", formatVal(k["id"]), formatVal(k["key_prefix"]))
		fmt.Fprintf(deps.Stdout, "Secret (shown once — store securely now): %s\n", formatVal(resp["api_key"]))
		return nil

	case "rotate":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return errors.New("usage: aether ai keys rotate <key-id>")
		}
		if err := validateID("key-id", pos[0]); err != nil {
			return err
		}
		c, err := aiGatewayClient(fs, cf, deps, "ai_gateway:keys/"+pos[0]+":rotate")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPost, "/v1/ai-gateway/keys/"+url.PathEscape(pos[0])+"/rotate", "", map[string]any{}, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		k := asMap(resp["key"])
		fmt.Fprintf(deps.Stdout, "Rotated virtual key %s (new prefix=%s, previous key valid until=%s)\n", formatVal(k["id"]), formatVal(k["key_prefix"]), formatVal(k["prev_expires_at"]))
		fmt.Fprintf(deps.Stdout, "New secret (shown once — store securely now): %s\n", formatVal(resp["api_key"]))
		return nil

	case "revoke":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return errors.New("usage: aether ai keys revoke <key-id>")
		}
		if err := validateID("key-id", pos[0]); err != nil {
			return err
		}
		c, err := aiGatewayClient(fs, cf, deps, "ai_gateway:keys/"+pos[0]+":delete")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodDelete, "/v1/ai-gateway/keys/"+url.PathEscape(pos[0]), "", nil, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		fmt.Fprintf(deps.Stdout, "Revoked virtual key %s\n", formatVal(resp["id"]))
		return nil
	default:
		return fmt.Errorf("unknown ai keys subcommand %q", sub)
	}
}

func runAIDomains(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 {
		return errors.New("usage: aether ai domains <create|list|verify|delete>")
	}
	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("ai domains "+sub, flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)

	switch sub {
	case "list":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return errors.New("usage: aether ai domains list <gateway-id>")
		}
		if err := validateID("gateway-id", pos[0]); err != nil {
			return err
		}
		c, err := aiGatewayClient(fs, cf, deps, "ai_gateway:domains/*:read")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodGet, "/v1/ai-gateway/gateways/"+url.PathEscape(pos[0])+"/domains", "", nil, &resp); err != nil {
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
			return errors.New("usage: aether ai domains create <gateway-id> --hostname <host>")
		}
		if err := validateID("gateway-id", pos[0]); err != nil {
			return err
		}
		key, err := cf.idempotencyKey(deps, "aid-create")
		if err != nil {
			return err
		}
		c, err := aiGatewayClient(fs, cf, deps, "ai_gateway:domains/*:write")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPost, "/v1/ai-gateway/gateways/"+url.PathEscape(pos[0])+"/domains", key, map[string]any{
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
			return errors.New("usage: aether ai domains verify <domain-id>")
		}
		if err := validateID("domain-id", pos[0]); err != nil {
			return err
		}
		c, err := aiGatewayClient(fs, cf, deps, "ai_gateway:domains/"+pos[0]+":write")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPost, "/v1/ai-gateway/domains/"+url.PathEscape(pos[0])+"/verify", "", map[string]any{}, &resp); err != nil {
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
			return errors.New("usage: aether ai domains delete <domain-id>")
		}
		if err := validateID("domain-id", pos[0]); err != nil {
			return err
		}
		c, err := aiGatewayClient(fs, cf, deps, "ai_gateway:domains/"+pos[0]+":delete")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodDelete, "/v1/ai-gateway/domains/"+url.PathEscape(pos[0]), "", nil, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		fmt.Fprintf(deps.Stdout, "Detached domain %s\n", pos[0])
		return nil
	default:
		return fmt.Errorf("unknown ai domains subcommand %q", sub)
	}
}

func runAIAuditLogs(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 {
		return errors.New("usage: aether ai audit-logs [list] <gateway-id> [--limit N]")
	}
	rest := args
	if args[0] == "list" {
		rest = args[1:]
	}
	fs := flag.NewFlagSet("ai audit-logs", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	limit := fs.Int("limit", 50, "Maximum number of audit records (1..200)")
	pos, err := parseFlagsInterleaved(fs, rest)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: aether ai audit-logs [list] <gateway-id> [--limit N]")
	}
	if err := validateID("gateway-id", pos[0]); err != nil {
		return err
	}
	c, err := aiGatewayClient(fs, cf, deps, "ai_gateway:gateways/"+pos[0]+":read")
	if err != nil {
		return err
	}
	path := "/v1/ai-gateway/gateways/" + url.PathEscape(pos[0]) + "/audit-logs?limit=" + strconv.Itoa(*limit)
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
