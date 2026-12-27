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

const lbAudience = "aether-lb"

func lbClient(fs *flag.FlagSet, cf CommonFlags, deps Deps, scope string) (*client.Client, error) {
	c, _, err := buildPlatformClient(fs, cf, deps, "lb", lbAudience, scope, false)
	return c, err
}

func runLB(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(deps.Stdout, `Usage: aether lb <command> [flags]

Commands:
  balancers      list, get <id>, create, update <id>, delete <id>
  traffic-split  <lb-id> --split <pool_id=weight_bps>[,...]
  pools          list <lb-id>, get <pool-id>, create <lb-id>, update <pool-id>, delete <pool-id>
  targets        list <pool-id>, add <pool-id>, update <target-id>, delete <target-id>
  health         get <pool-id>, set-check <pool-id>
  rules          list <lb-id>, create <lb-id>, update <rule-id>, delete <rule-id>
  domains        list <lb-id>, add <lb-id> --hostname <host>, verify <domain-id>, delete <lb-id> <domain-id>`)
		return nil
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "balancers":
		return runLBBalancers(ctx, rest, deps)
	case "traffic-split":
		return runLBTrafficSplit(ctx, rest, deps)
	case "pools":
		return runLBPools(ctx, rest, deps)
	case "targets":
		return runLBTargets(ctx, rest, deps)
	case "health":
		return runLBHealth(ctx, rest, deps)
	case "rules":
		return runLBRules(ctx, rest, deps)
	case "domains":
		return runLBDomains(ctx, rest, deps)
	default:
		return fmt.Errorf("unknown lb subcommand %q", sub)
	}
}

func runLBBalancers(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 {
		return errors.New("usage: aether lb balancers <list|get|create|update|delete>")
	}
	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("lb balancers "+sub, flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)

	switch sub {
	case "list":
		if _, err := parseFlagsInterleaved(fs, rest); err != nil {
			return err
		}
		c, err := lbClient(fs, cf, deps, "lb:balancers/*:read")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodGet, "/v1/lb/balancers", "", nil, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		rows := [][]string{}
		for _, item := range asSlice(resp["data"]) {
			m := asMap(item)
			hostname := formatVal(m["managed_hostname"])
			if hostname == "" || hostname == "<nil>" || hostname == "-" {
				hostname = formatVal(m["default_hostname"])
			}
			rows = append(rows, []string{
				formatVal(m["id"]),
				formatVal(m["name"]),
				formatVal(m["mode"]),
				formatVal(m["status"]),
				hostname,
			})
		}
		return writeTable(deps.Stdout, []string{"ID", "NAME", "MODE", "STATUS", "HOSTNAME"}, rows)

	case "get":
		return runSingleGet(ctx, fs, cf, rest, deps, "lb", lbAudience, "lb:balancers/*:read", "lb-id", "/v1/lb/balancers/")

	case "create":
		name := fs.String("name", "", "Load balancer name")
		mode := fs.String("mode", "l7_http", "Mode (l7_http or l4_sni)")
		httpToHTTPS := fs.Bool("http-to-https", true, "Redirect HTTP to HTTPS (L7)")
		if _, err := parseFlagsInterleaved(fs, rest); err != nil {
			return err
		}
		if strings.TrimSpace(*name) == "" {
			return errors.New("lb balancers create requires --name")
		}
		key, err := cf.idempotencyKey(deps, "lb-create")
		if err != nil {
			return err
		}
		c, err := lbClient(fs, cf, deps, "lb:balancers/*:create")
		if err != nil {
			return err
		}
		body := map[string]any{
			"name":                   strings.TrimSpace(*name),
			"mode":                   strings.TrimSpace(*mode),
			"http_to_https_redirect": *httpToHTTPS,
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPost, "/v1/lb/balancers", key, body, &resp); err != nil {
			return err
		}
		return writeJSON(deps.Stdout, resp)

	case "update":
		name := fs.String("name", "", "New load balancer name")
		httpToHTTPS := fs.Bool("http-to-https", true, "Redirect HTTP to HTTPS")
		headerTransformsJSON := fs.String("header-transforms-json", "", "JSON array of header transforms")
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 || validateID("lb-id", pos[0]) != nil {
			return errors.New("lb balancers update requires <lb-id>")
		}
		body := map[string]any{}
		if cf.flagWasSet(fs, "name") {
			body["name"] = strings.TrimSpace(*name)
		}
		if cf.flagWasSet(fs, "http-to-https") {
			body["http_to_https_redirect"] = *httpToHTTPS
		}
		if strings.TrimSpace(*headerTransformsJSON) != "" {
			var transforms any
			if err := json.Unmarshal([]byte(*headerTransformsJSON), &transforms); err != nil {
				return fmt.Errorf("invalid --header-transforms-json: %w", err)
			}
			body["header_transforms"] = transforms
		}
		key, err := cf.idempotencyKey(deps, "lb-upd")
		if err != nil {
			return err
		}
		c, err := lbClient(fs, cf, deps, "lb:balancers/"+pos[0]+":update")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPatch, "/v1/lb/balancers/"+url.PathEscape(pos[0]), key, body, &resp); err != nil {
			return err
		}
		return writeJSON(deps.Stdout, resp)

	case "delete":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 || validateID("lb-id", pos[0]) != nil {
			return errors.New("lb balancers delete requires <lb-id>")
		}
		c, err := lbClient(fs, cf, deps, "lb:balancers/"+pos[0]+":delete")
		if err != nil {
			return err
		}
		if err := c.DoJSON(ctx, http.MethodDelete, "/v1/lb/balancers/"+url.PathEscape(pos[0]), "", nil, nil); err != nil {
			return err
		}
		_, err = fmt.Fprintf(deps.Stdout, "Deleted load balancer %s\n", pos[0])
		return err

	default:
		return fmt.Errorf("unknown lb balancers subcommand %q", sub)
	}
}

func parsePoolSplits(raw string, splitsJSON string) ([]map[string]any, error) {
	if strings.TrimSpace(splitsJSON) != "" {
		var parsed []map[string]any
		if err := json.Unmarshal([]byte(splitsJSON), &parsed); err != nil {
			return nil, fmt.Errorf("invalid --splits-json: %w", err)
		}
		total := 0
		for _, item := range parsed {
			w, ok := item["weight_bps"].(float64)
			if !ok || w < 0 || w > 10000 || w != float64(int(w)) {
				return nil, fmt.Errorf("each split must have integer weight_bps in 0..10000")
			}
			total += int(w)
		}
		if len(parsed) == 0 || total != 10000 {
			return nil, fmt.Errorf("traffic splits must sum to 10000 bps (got %d)", total)
		}
		return parsed, nil
	}

	parts := splitCSV(raw)
	if len(parts) == 0 {
		return nil, errors.New("at least one --split <pool_id=weight_bps> is required")
	}
	splits := make([]map[string]any, 0, len(parts))
	total := 0
	for _, part := range parts {
		poolID, weightStr, ok := strings.Cut(part, "=")
		poolID = strings.TrimSpace(poolID)
		weightStr = strings.TrimSpace(weightStr)
		if !ok || validateID("pool-id", poolID) != nil {
			return nil, fmt.Errorf("invalid --split entry %q (expected pool_id=weight_bps)", part)
		}
		w, err := strconv.Atoi(weightStr)
		if err != nil || w < 0 || w > 10000 {
			return nil, fmt.Errorf("invalid weight_bps %q for pool %s (expected 0..10000)", weightStr, poolID)
		}
		total += w
		splits = append(splits, map[string]any{
			"pool_id":    poolID,
			"weight_bps": w,
		})
	}
	if total != 10000 {
		return nil, fmt.Errorf("traffic splits must sum to 10000 bps (got %d)", total)
	}
	return splits, nil
}

func runLBTrafficSplit(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("lb traffic-split", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	splitArg := fs.String("split", "", "Comma-separated pool_id=weight_bps entries summing to 10000")
	splitsJSON := fs.String("splits-json", "", "JSON array of {pool_id, weight_bps} summing to 10000")
	pos, err := parseFlagsInterleaved(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 || validateID("lb-id", pos[0]) != nil {
		return errors.New("usage: aether lb traffic-split <lb-id> --split <pool_id=weight_bps>[,...]")
	}
	splits, err := parsePoolSplits(*splitArg, *splitsJSON)
	if err != nil {
		return err
	}
	key, err := cf.idempotencyKey(deps, "lb-split")
	if err != nil {
		return err
	}
	c, err := lbClient(fs, cf, deps, "lb:balancers/"+pos[0]+":update")
	if err != nil {
		return err
	}
	var resp map[string]any
	if err := c.DoJSON(ctx, http.MethodPut, "/v1/lb/balancers/"+url.PathEscape(pos[0])+"/traffic-split", key, map[string]any{
		"splits": splits,
	}, &resp); err != nil {
		return err
	}
	return writeJSON(deps.Stdout, resp)
}

func runLBPools(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 {
		return errors.New("usage: aether lb pools <list|get|create|update|delete>")
	}
	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("lb pools "+sub, flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)

	switch sub {
	case "list":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 || validateID("lb-id", pos[0]) != nil {
			return errors.New("lb pools list requires <lb-id>")
		}
		c, err := lbClient(fs, cf, deps, "lb:pools/*:read")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodGet, "/v1/lb/balancers/"+url.PathEscape(pos[0])+"/pools", "", nil, &resp); err != nil {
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
				formatVal(m["algorithm"]),
				formatVal(m["affinity"]),
				formatVal(m["proxy_protocol_v2"]),
			})
		}
		return writeTable(deps.Stdout, []string{"ID", "NAME", "ALGORITHM", "AFFINITY", "PROXY_V2"}, rows)

	case "get":
		return runSingleGet(ctx, fs, cf, rest, deps, "lb", lbAudience, "lb:pools/*:read", "pool-id", "/v1/lb/pools/")

	case "create", "update":
		name := fs.String("name", "", "Pool name")
		algorithm := fs.String("algorithm", "weighted_round_robin", "Balancing algorithm")
		affinity := fs.String("affinity", "none", "Session affinity (none|cookie|header|client_ip)")
		affinityHeader := fs.String("affinity-header", "", "Header name for header affinity")
		cookieTTL := fs.Int("cookie-ttl", 0, "Affinity cookie TTL seconds (60..604800)")
		streamIdle := fs.Int("stream-idle-timeout", 0, "Stream idle timeout seconds")
		proxyV2 := fs.Bool("proxy-protocol-v2", false, "Emit PROXY protocol v2 on L4-SNI connections")
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		idLabel := "lb-id"
		if sub == "update" {
			idLabel = "pool-id"
		}
		if len(pos) != 1 || validateID(idLabel, pos[0]) != nil {
			return fmt.Errorf("lb pools %s requires <%s>", sub, idLabel)
		}
		body := map[string]any{}
		if sub == "create" {
			if strings.TrimSpace(*name) == "" {
				return errors.New("lb pools create requires --name")
			}
			body["name"] = strings.TrimSpace(*name)
			body["algorithm"] = strings.TrimSpace(*algorithm)
			body["affinity"] = strings.TrimSpace(*affinity)
		} else {
			if cf.flagWasSet(fs, "name") {
				body["name"] = strings.TrimSpace(*name)
			}
			if cf.flagWasSet(fs, "algorithm") {
				body["algorithm"] = strings.TrimSpace(*algorithm)
			}
			if cf.flagWasSet(fs, "affinity") {
				body["affinity"] = strings.TrimSpace(*affinity)
			}
		}
		if cf.flagWasSet(fs, "affinity-header") {
			body["affinity_header"] = strings.TrimSpace(*affinityHeader)
		}
		if cf.flagWasSet(fs, "cookie-ttl") {
			body["affinity_cookie_ttl_secs"] = *cookieTTL
		}
		if cf.flagWasSet(fs, "stream-idle-timeout") {
			body["stream_idle_timeout_secs"] = *streamIdle
		}
		if cf.flagWasSet(fs, "proxy-protocol-v2") {
			body["proxy_protocol_v2"] = *proxyV2
		}
		key, err := cf.idempotencyKey(deps, "lb-pool")
		if err != nil {
			return err
		}
		method := http.MethodPost
		path := "/v1/lb/balancers/" + url.PathEscape(pos[0]) + "/pools"
		scope := "lb:pools/*:create"
		if sub == "update" {
			method = http.MethodPatch
			path = "/v1/lb/pools/" + url.PathEscape(pos[0])
			scope = "lb:pools/" + pos[0] + ":update"
		}
		c, err := lbClient(fs, cf, deps, scope)
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, method, path, key, body, &resp); err != nil {
			return err
		}
		return writeJSON(deps.Stdout, resp)

	case "delete":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 || validateID("pool-id", pos[0]) != nil {
			return errors.New("lb pools delete requires <pool-id>")
		}
		c, err := lbClient(fs, cf, deps, "lb:pools/"+pos[0]+":delete")
		if err != nil {
			return err
		}
		if err := c.DoJSON(ctx, http.MethodDelete, "/v1/lb/pools/"+url.PathEscape(pos[0]), "", nil, nil); err != nil {
			return err
		}
		_, err = fmt.Fprintf(deps.Stdout, "Deleted pool %s\n", pos[0])
		return err

	default:
		return fmt.Errorf("unknown lb pools subcommand %q", sub)
	}
}

func runLBTargets(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 {
		return errors.New("usage: aether lb targets <list|add|update|delete>")
	}
	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("lb targets "+sub, flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)

	switch sub {
	case "list":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 || validateID("pool-id", pos[0]) != nil {
			return errors.New("lb targets list requires <pool-id>")
		}
		c, err := lbClient(fs, cf, deps, "lb:targets/*:read")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodGet, "/v1/lb/pools/"+url.PathEscape(pos[0])+"/targets", "", nil, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		rows := [][]string{}
		for _, item := range asSlice(resp["data"]) {
			m := asMap(item)
			dest := formatVal(m["service_id"])
			if formatVal(m["target_kind"]) == "external_origin" {
				dest = fmt.Sprintf("%s://%s:%s", formatVal(m["origin_scheme"]), formatVal(m["origin_host"]), formatVal(m["origin_port"]))
			}
			rows = append(rows, []string{
				formatVal(m["id"]),
				formatVal(m["target_kind"]),
				dest,
				formatVal(m["weight_bps"]),
				formatVal(m["priority"]),
				formatVal(m["enabled"]),
			})
		}
		return writeTable(deps.Stdout, []string{"ID", "KIND", "DESTINATION", "WEIGHT_BPS", "PRIORITY", "ENABLED"}, rows)

	case "add", "update":
		kind := fs.String("kind", "", "Target kind (compute_service or external_origin)")
		serviceID := fs.String("service-id", "", "Compute service ID (cmp_svc_...)")
		scheme := fs.String("scheme", "https", "Origin scheme (http or https)")
		host := fs.String("host", "", "External origin hostname or IP")
		port := fs.Int("port", 443, "External origin port")
		hostHeaderMode := fs.String("host-header-mode", "", "origin_host|preserve_client_host|custom")
		hostHeaderOverride := fs.String("host-header-override", "", "Custom Host header value")
		sniOverride := fs.String("sni-override", "", "Custom TLS SNI hostname")
		tlsVerify := fs.Bool("tls-verify", true, "Verify external origin TLS certificate")
		pathPrefixRewrite := fs.String("path-prefix-rewrite", "", "Prefix prepended to upstream path")
		weightBPS := fs.Int("weight-bps", 10000, "Target weight in basis points (0..10000)")
		priority := fs.String("priority", "primary", "Target priority (primary or backup)")
		enabled := fs.Bool("enabled", true, "Enable or disable target")
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		idLabel := "pool-id"
		if sub == "update" {
			idLabel = "target-id"
		}
		if len(pos) != 1 || validateID(idLabel, pos[0]) != nil {
			return fmt.Errorf("lb targets %s requires <%s>", sub, idLabel)
		}
		body := map[string]any{}
		if sub == "add" {
			k := strings.TrimSpace(*kind)
			if k != "compute_service" && k != "external_origin" {
				return errors.New("lb targets add requires --kind compute_service or external_origin")
			}
			body["target_kind"] = k
			body["weight_bps"] = *weightBPS
			body["priority"] = strings.TrimSpace(*priority)
			body["enabled"] = *enabled
			if k == "compute_service" {
				if strings.TrimSpace(*serviceID) == "" {
					return errors.New("compute_service target requires --service-id")
				}
				body["service_id"] = strings.TrimSpace(*serviceID)
			} else {
				if strings.TrimSpace(*host) == "" {
					return errors.New("external_origin target requires --host")
				}
				body["origin_scheme"] = strings.TrimSpace(*scheme)
				body["origin_host"] = strings.TrimSpace(*host)
				body["origin_port"] = *port
				body["tls_verify"] = *tlsVerify
			}
		} else {
			if cf.flagWasSet(fs, "weight-bps") {
				body["weight_bps"] = *weightBPS
			}
			if cf.flagWasSet(fs, "priority") {
				body["priority"] = strings.TrimSpace(*priority)
			}
			if cf.flagWasSet(fs, "enabled") {
				body["enabled"] = *enabled
			}
			if cf.flagWasSet(fs, "tls-verify") {
				body["tls_verify"] = *tlsVerify
			}
		}
		if cf.flagWasSet(fs, "host-header-mode") {
			body["host_header_mode"] = strings.TrimSpace(*hostHeaderMode)
		}
		if cf.flagWasSet(fs, "host-header-override") {
			body["host_header_override"] = strings.TrimSpace(*hostHeaderOverride)
		}
		if cf.flagWasSet(fs, "sni-override") {
			body["sni_override"] = strings.TrimSpace(*sniOverride)
		}
		if cf.flagWasSet(fs, "path-prefix-rewrite") {
			body["path_prefix_rewrite"] = strings.TrimSpace(*pathPrefixRewrite)
		}
		key, err := cf.idempotencyKey(deps, "lb-tgt")
		if err != nil {
			return err
		}
		method := http.MethodPost
		path := "/v1/lb/pools/" + url.PathEscape(pos[0]) + "/targets"
		scope := "lb:targets/*:create"
		if sub == "update" {
			method = http.MethodPatch
			path = "/v1/lb/targets/" + url.PathEscape(pos[0])
			scope = "lb:targets/" + pos[0] + ":update"
		}
		c, err := lbClient(fs, cf, deps, scope)
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, method, path, key, body, &resp); err != nil {
			return err
		}
		return writeJSON(deps.Stdout, resp)

	case "delete":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 || validateID("target-id", pos[0]) != nil {
			return errors.New("lb targets delete requires <target-id>")
		}
		c, err := lbClient(fs, cf, deps, "lb:targets/"+pos[0]+":delete")
		if err != nil {
			return err
		}
		if err := c.DoJSON(ctx, http.MethodDelete, "/v1/lb/targets/"+url.PathEscape(pos[0]), "", nil, nil); err != nil {
			return err
		}
		_, err = fmt.Fprintf(deps.Stdout, "Deleted target %s\n", pos[0])
		return err

	default:
		return fmt.Errorf("unknown lb targets subcommand %q", sub)
	}
}

func runLBHealth(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 {
		return errors.New("usage: aether lb health <get|set-check> <pool-id>")
	}
	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("lb health "+sub, flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)

	switch sub {
	case "get":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 || validateID("pool-id", pos[0]) != nil {
			return errors.New("lb health get requires <pool-id>")
		}
		c, err := lbClient(fs, cf, deps, "lb:pools/"+pos[0]+":read")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodGet, "/v1/lb/pools/"+url.PathEscape(pos[0])+"/health", "", nil, &resp); err != nil {
			return err
		}
		return writeJSON(deps.Stdout, resp)

	case "set-check":
		protocol := fs.String("protocol", "http", "Probe protocol (http|https|tcp)")
		probePath := fs.String("path", "/healthz", "Probe HTTP path")
		interval := fs.Int("interval", 15, "Probe interval seconds")
		timeout := fs.Int("timeout", 5, "Probe timeout seconds")
		healthyThreshold := fs.Int("healthy-threshold", 2, "Consecutive successes to mark healthy")
		unhealthyThreshold := fs.Int("unhealthy-threshold", 3, "Consecutive failures to mark unhealthy")
		expectedStatuses := fs.String("expected-statuses", "200", "Comma-separated HTTP status codes")
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 || validateID("pool-id", pos[0]) != nil {
			return errors.New("lb health set-check requires <pool-id>")
		}
		statuses := []int{}
		for _, s := range splitCSV(*expectedStatuses) {
			code, err := strconv.Atoi(s)
			if err != nil {
				return fmt.Errorf("invalid --expected-statuses entry %q", s)
			}
			statuses = append(statuses, code)
		}
		key, err := cf.idempotencyKey(deps, "lb-hc")
		if err != nil {
			return err
		}
		c, err := lbClient(fs, cf, deps, "lb:pools/"+pos[0]+":manage")
		if err != nil {
			return err
		}
		body := map[string]any{
			"protocol":            strings.TrimSpace(*protocol),
			"path":                strings.TrimSpace(*probePath),
			"interval_secs":       *interval,
			"timeout_secs":        *timeout,
			"healthy_threshold":   *healthyThreshold,
			"unhealthy_threshold": *unhealthyThreshold,
			"expected_statuses":   statuses,
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPut, "/v1/lb/pools/"+url.PathEscape(pos[0])+"/health-check", key, body, &resp); err != nil {
			return err
		}
		return writeJSON(deps.Stdout, resp)

	default:
		return fmt.Errorf("unknown lb health subcommand %q", sub)
	}
}

func runLBRules(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 {
		return errors.New("usage: aether lb rules <list|create|update|delete>")
	}
	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("lb rules "+sub, flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)

	switch sub {
	case "list":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 || validateID("lb-id", pos[0]) != nil {
			return errors.New("lb rules list requires <lb-id>")
		}
		c, err := lbClient(fs, cf, deps, "lb:rules/*:read")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodGet, "/v1/lb/balancers/"+url.PathEscape(pos[0])+"/rules", "", nil, &resp); err != nil {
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
				formatVal(m["action_kind"]),
				formatVal(m["match"]),
			})
		}
		return writeTable(deps.Stdout, []string{"ID", "PRIORITY", "ACTION", "MATCH"}, rows)

	case "create", "update":
		priority := fs.Int("priority", 100, "Rule priority (0..100000, lower wins)")
		action := fs.String("action", "forward", "Action kind (forward|redirect|fixed_response)")
		matchHost := fs.String("match-host", "", "Exact or single-label wildcard host match")
		matchPath := fs.String("path", "", "Path to match")
		pathType := fs.String("path-type", "prefix", "Path match type (exact or prefix)")
		methods := fs.String("methods", "", "Comma-separated HTTP methods")
		splitArg := fs.String("split", "", "Comma-separated pool_id=weight_bps entries")
		splitsJSON := fs.String("splits-json", "", "JSON array of {pool_id, weight_bps}")
		splitSticky := fs.Bool("split-sticky", false, "Pin clients across canary split pools")
		redirectURL := fs.String("redirect-url", "", "Redirect target URL")
		redirectStatus := fs.Int("redirect-status", 302, "Redirect status (301|302|307|308)")
		status := fs.Int("status", 200, "Fixed response status")
		contentType := fs.String("content-type", "text/plain; charset=utf-8", "Fixed response content type")
		respBody := fs.String("body", "", "Fixed response body (<= 4096 bytes)")
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		idLabel := "lb-id"
		if sub == "update" {
			idLabel = "rule-id"
		}
		if len(pos) != 1 || validateID(idLabel, pos[0]) != nil {
			return fmt.Errorf("lb rules %s requires <%s>", sub, idLabel)
		}
		matchMap := map[string]any{}
		if strings.TrimSpace(*matchHost) != "" {
			matchMap["host"] = strings.TrimSpace(*matchHost)
		}
		if strings.TrimSpace(*matchPath) != "" {
			matchMap["path"] = strings.TrimSpace(*matchPath)
			matchMap["path_type"] = strings.TrimSpace(*pathType)
		}
		if mList := splitCSV(*methods); len(mList) > 0 {
			upper := make([]string, len(mList))
			for i, m := range mList {
				upper[i] = strings.ToUpper(m)
			}
			matchMap["methods"] = upper
		}
		actionMap := map[string]any{}
		act := strings.TrimSpace(*action)
		switch act {
		case "forward":
			if strings.TrimSpace(*splitArg) != "" || strings.TrimSpace(*splitsJSON) != "" {
				splits, err := parsePoolSplits(*splitArg, *splitsJSON)
				if err != nil {
					return err
				}
				actionMap["pool_splits"] = splits
			}
			if cf.flagWasSet(fs, "split-sticky") {
				actionMap["split_sticky"] = *splitSticky
			}
		case "redirect":
			if strings.TrimSpace(*redirectURL) != "" {
				actionMap["redirect_url"] = strings.TrimSpace(*redirectURL)
			}
			actionMap["redirect_status"] = *redirectStatus
		case "fixed_response":
			actionMap["status"] = *status
			actionMap["content_type"] = strings.TrimSpace(*contentType)
			actionMap["body"] = *respBody
		default:
			return fmt.Errorf("invalid --action %q (expected forward|redirect|fixed_response)", act)
		}
		body := map[string]any{
			"priority":    *priority,
			"match":       matchMap,
			"action_kind": act,
			"action":      actionMap,
		}
		key, err := cf.idempotencyKey(deps, "lb-rule")
		if err != nil {
			return err
		}
		method := http.MethodPost
		path := "/v1/lb/balancers/" + url.PathEscape(pos[0]) + "/rules"
		scope := "lb:rules/*:create"
		if sub == "update" {
			method = http.MethodPatch
			path = "/v1/lb/rules/" + url.PathEscape(pos[0])
			scope = "lb:rules/" + pos[0] + ":update"
		}
		c, err := lbClient(fs, cf, deps, scope)
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, method, path, key, body, &resp); err != nil {
			return err
		}
		return writeJSON(deps.Stdout, resp)

	case "delete":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 || validateID("rule-id", pos[0]) != nil {
			return errors.New("lb rules delete requires <rule-id>")
		}
		c, err := lbClient(fs, cf, deps, "lb:rules/"+pos[0]+":delete")
		if err != nil {
			return err
		}
		if err := c.DoJSON(ctx, http.MethodDelete, "/v1/lb/rules/"+url.PathEscape(pos[0]), "", nil, nil); err != nil {
			return err
		}
		_, err = fmt.Fprintf(deps.Stdout, "Deleted rule %s\n", pos[0])
		return err

	default:
		return fmt.Errorf("unknown lb rules subcommand %q", sub)
	}
}

func runLBDomains(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 {
		return errors.New("usage: aether lb domains <list|add|verify|delete>")
	}
	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("lb domains "+sub, flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)

	switch sub {
	case "list":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 || validateID("lb-id", pos[0]) != nil {
			return errors.New("lb domains list requires <lb-id>")
		}
		c, err := lbClient(fs, cf, deps, "lb:domains/*:read")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodGet, "/v1/lb/balancers/"+url.PathEscape(pos[0])+"/domains", "", nil, &resp); err != nil {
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
				formatVal(m["verification_status"]),
			})
		}
		return writeTable(deps.Stdout, []string{"ID", "HOSTNAME", "STATUS"}, rows)

	case "add":
		hostname := fs.String("hostname", "", "Custom domain hostname (e.g. api.example.com or *.example.com)")
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 || validateID("lb-id", pos[0]) != nil || strings.TrimSpace(*hostname) == "" {
			return errors.New("lb domains add requires <lb-id> --hostname <host>")
		}
		key, err := cf.idempotencyKey(deps, "lb-dom")
		if err != nil {
			return err
		}
		c, err := lbClient(fs, cf, deps, "lb:domains/*:create")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPost, "/v1/lb/balancers/"+url.PathEscape(pos[0])+"/domains", key, map[string]any{
			"hostname": strings.TrimSpace(*hostname),
		}, &resp); err != nil {
			return err
		}
		return writeJSON(deps.Stdout, resp)

	case "verify":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 || validateID("domain-id", pos[0]) != nil {
			return errors.New("lb domains verify requires <domain-id>")
		}
		key, err := cf.idempotencyKey(deps, "lb-dom-ver")
		if err != nil {
			return err
		}
		c, err := lbClient(fs, cf, deps, "lb:domains/"+pos[0]+":manage")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPost, "/v1/lb/domains/"+url.PathEscape(pos[0])+"/verify", key, map[string]any{}, &resp); err != nil {
			return err
		}
		return writeJSON(deps.Stdout, resp)

	case "delete":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 2 || validateID("lb-id", pos[0]) != nil || validateID("domain-id", pos[1]) != nil {
			return errors.New("lb domains delete requires <lb-id> <domain-id>")
		}
		c, err := lbClient(fs, cf, deps, "lb:domains/"+pos[1]+":delete")
		if err != nil {
			return err
		}
		path := "/v1/lb/balancers/" + url.PathEscape(pos[0]) + "/domains/" + url.PathEscape(pos[1])
		if err := c.DoJSON(ctx, http.MethodDelete, path, "", nil, nil); err != nil {
			return err
		}
		_, err = fmt.Fprintf(deps.Stdout, "Deleted domain %s\n", pos[1])
		return err

	default:
		return fmt.Errorf("unknown lb domains subcommand %q", sub)
	}
}
