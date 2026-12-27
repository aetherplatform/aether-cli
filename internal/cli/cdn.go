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

const cdnAudience = "aether-lb"

func cdnClient(fs *flag.FlagSet, cf CommonFlags, deps Deps, scope string) (*client.Client, error) {
	c, _, err := buildPlatformClient(fs, cf, deps, "cdn", cdnAudience, scope, false)
	return c, err
}

func runCDN(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(deps.Stdout, `Usage: aether cdn <command> [flags]

Commands:
  distributions  list, get <id>, create, update <id>, delete <id>
  domains        list <dist-id>, add <dist-id> --hostname <host>, verify <domain-id>, delete <dist-id> <domain-id>
  rules          list <dist-id>, create <dist-id>, update <rule-id>, delete <rule-id>
  keys           list <dist-id>, create <dist-id> [--expires-at <iso>], delete <dist-id> <key-id>
  purges         list <dist-id>, create <dist-id> --scope <all|prefix|tag> [--targets a,b]
  media          get <dist-id>, set <dist-id> [flags]`)
		return nil
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "distributions":
		return runCDNDistributions(ctx, rest, deps)
	case "domains":
		return runCDNDomains(ctx, rest, deps)
	case "rules":
		return runCDNRules(ctx, rest, deps)
	case "keys":
		return runCDNKeys(ctx, rest, deps)
	case "purges":
		return runCDNPurges(ctx, rest, deps)
	case "media":
		return runCDNMedia(ctx, rest, deps)
	default:
		return fmt.Errorf("unknown cdn subcommand %q", sub)
	}
}

func runCDNDistributions(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 {
		return errors.New("usage: aether cdn distributions <list|get|create|update|delete>")
	}
	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("cdn distributions "+sub, flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)

	switch sub {
	case "list":
		if _, err := parseFlagsInterleaved(fs, rest); err != nil {
			return err
		}
		c, err := cdnClient(fs, cf, deps, "cdn:distributions/*:read")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodGet, "/v1/cdn/distributions", "", nil, &resp); err != nil {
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
				formatVal(m["origin_kind"]),
				formatVal(m["status"]),
				formatVal(m["purge_epoch"]),
				formatVal(m["managed_hostname"]),
			})
		}
		return writeTable(deps.Stdout, []string{"ID", "NAME", "ORIGIN", "STATUS", "EPOCH", "HOSTNAME"}, rows)

	case "get":
		return runSingleGet(ctx, fs, cf, rest, deps, "cdn", cdnAudience, "cdn:distributions/*:read", "dist-id", "/v1/cdn/distributions/")

	case "create":
		name := fs.String("name", "", "Distribution name")
		originKind := fs.String("origin-kind", "storage_namespace", "Origin kind (storage_namespace or external_origin)")
		namespaceID := fs.String("namespace-id", "", "Storage namespace ID")
		bucketPrefix := fs.String("bucket-prefix", "", "Storage bucket prefix")
		visibility := fs.String("visibility", "public", "Storage visibility (public or private)")
		requireScanClean := fs.Bool("require-scan-clean", true, "Require ClamAV scan verdict clean")
		scheme := fs.String("scheme", "https", "External origin scheme (https or http)")
		host := fs.String("host", "", "External origin hostname")
		port := fs.Int("port", 443, "External origin port")
		hostHeaderMode := fs.String("host-header-mode", "origin_host", "Host header mode (origin_host|preserve_client_host|custom)")
		hostHeaderOverride := fs.String("host-header-override", "", "Custom Host header override")
		tlsVerify := fs.Bool("tls-verify", true, "Verify external origin TLS certificate")
		pathPrefixRewrite := fs.String("path-prefix-rewrite", "", "Optional origin path prefix rewrite")
		if _, err := parseFlagsInterleaved(fs, rest); err != nil {
			return err
		}
		if strings.TrimSpace(*name) == "" {
			return errors.New("cdn distributions create requires --name")
		}
		var originConfig map[string]any
		switch *originKind {
		case "storage_namespace":
			if strings.TrimSpace(*namespaceID) == "" || strings.TrimSpace(*bucketPrefix) == "" {
				return errors.New("storage_namespace origin requires --namespace-id and --bucket-prefix")
			}
			originConfig = map[string]any{
				"namespace_id":       *namespaceID,
				"bucket_prefix":      *bucketPrefix,
				"visibility":         *visibility,
				"require_scan_clean": *requireScanClean,
			}
		case "external_origin":
			if strings.TrimSpace(*host) == "" {
				return errors.New("external_origin requires --host")
			}
			originConfig = map[string]any{
				"scheme":           *scheme,
				"host":             *host,
				"port":             *port,
				"host_header_mode": *hostHeaderMode,
				"tls_verify":       *tlsVerify,
			}
			if *hostHeaderOverride != "" {
				originConfig["host_header_override"] = *hostHeaderOverride
			}
			if *pathPrefixRewrite != "" {
				originConfig["path_prefix_rewrite"] = *pathPrefixRewrite
			}
		default:
			return fmt.Errorf("invalid --origin-kind %q (expected storage_namespace or external_origin)", *originKind)
		}
		key, err := cf.idempotencyKey(deps, "cdn-create")
		if err != nil {
			return err
		}
		c, err := cdnClient(fs, cf, deps, "cdn:distributions/*:create")
		if err != nil {
			return err
		}
		body := map[string]any{
			"name":          *name,
			"origin_kind":   *originKind,
			"origin_config": originConfig,
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPost, "/v1/cdn/distributions", key, body, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		m := asMap(resp["data"])
		_, err = fmt.Fprintf(deps.Stdout, "Created distribution %s (%s) -> %s\n", formatVal(m["id"]), formatVal(m["name"]), formatVal(m["managed_hostname"]))
		return err

	case "update":
		name := fs.String("name", "", "Updated distribution name")
		status := fs.String("status", "", "Updated status (active|suspended)")
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return errors.New("usage: aether cdn distributions update <dist-id> [flags]")
		}
		if err := validateID("dist-id", pos[0]); err != nil {
			return err
		}
		body := map[string]any{}
		if cf.flagWasSet(fs, "name") {
			body["name"] = *name
		}
		if cf.flagWasSet(fs, "status") {
			body["status"] = *status
		}
		c, err := cdnClient(fs, cf, deps, "cdn:distributions/"+pos[0]+":update")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPatch, "/v1/cdn/distributions/"+url.PathEscape(pos[0]), "", body, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		m := asMap(resp["data"])
		_, err = fmt.Fprintf(deps.Stdout, "Updated distribution %s (status=%s)\n", formatVal(m["id"]), formatVal(m["status"]))
		return err

	case "delete":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return errors.New("usage: aether cdn distributions delete <dist-id>")
		}
		if err := validateID("dist-id", pos[0]); err != nil {
			return err
		}
		c, err := cdnClient(fs, cf, deps, "cdn:distributions/"+pos[0]+":delete")
		if err != nil {
			return err
		}
		if err := c.DoJSON(ctx, http.MethodDelete, "/v1/cdn/distributions/"+url.PathEscape(pos[0]), "", nil, nil); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, map[string]any{"deleted": true, "id": pos[0]})
		}
		_, err = fmt.Fprintf(deps.Stdout, "Deleted distribution %s\n", pos[0])
		return err

	default:
		return fmt.Errorf("unknown cdn distributions subcommand %q", sub)
	}
}

func runCDNDomains(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 {
		return errors.New("usage: aether cdn domains <list|add|verify|delete>")
	}
	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("cdn domains "+sub, flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)

	switch sub {
	case "list":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return errors.New("usage: aether cdn domains list <dist-id>")
		}
		if err := validateID("dist-id", pos[0]); err != nil {
			return err
		}
		c, err := cdnClient(fs, cf, deps, "cdn:domains/*:read")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodGet, "/v1/cdn/distributions/"+url.PathEscape(pos[0])+"/domains", "", nil, &resp); err != nil {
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
				formatVal(m["domain_kind"]),
				formatVal(m["verification_status"]),
			})
		}
		return writeTable(deps.Stdout, []string{"ID", "HOSTNAME", "KIND", "STATUS"}, rows)

	case "add":
		hostname := fs.String("hostname", "", "Custom domain hostname")
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 || strings.TrimSpace(*hostname) == "" {
			return errors.New("usage: aether cdn domains add <dist-id> --hostname <host>")
		}
		if err := validateID("dist-id", pos[0]); err != nil {
			return err
		}
		key, err := cf.idempotencyKey(deps, "cdn-domain-add")
		if err != nil {
			return err
		}
		c, err := cdnClient(fs, cf, deps, "cdn:domains/*:create")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPost, "/v1/cdn/distributions/"+url.PathEscape(pos[0])+"/domains", key, map[string]any{"hostname": *hostname}, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		m := asMap(resp["data"])
		_, err = fmt.Fprintf(deps.Stdout, "Added domain %s (%s) status=%s\n", formatVal(m["id"]), formatVal(m["hostname"]), formatVal(m["verification_status"]))
		return err

	case "verify":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return errors.New("usage: aether cdn domains verify <domain-id>")
		}
		if err := validateID("domain-id", pos[0]); err != nil {
			return err
		}
		c, err := cdnClient(fs, cf, deps, "cdn:domains/"+pos[0]+":manage")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPost, "/v1/cdn/domains/"+url.PathEscape(pos[0])+"/verify", "", map[string]any{}, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		m := asMap(resp["data"])
		_, err = fmt.Fprintf(deps.Stdout, "Domain %s verification status: %s\n", formatVal(m["hostname"]), formatVal(m["verification_status"]))
		return err

	case "delete":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 2 {
			return errors.New("usage: aether cdn domains delete <dist-id> <domain-id>")
		}
		if err := validateID("dist-id", pos[0]); err != nil {
			return err
		}
		if err := validateID("domain-id", pos[1]); err != nil {
			return err
		}
		c, err := cdnClient(fs, cf, deps, "cdn:domains/"+pos[1]+":delete")
		if err != nil {
			return err
		}
		if err := c.DoJSON(ctx, http.MethodDelete, "/v1/cdn/distributions/"+url.PathEscape(pos[0])+"/domains/"+url.PathEscape(pos[1]), "", nil, nil); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, map[string]any{"deleted": true, "id": pos[1]})
		}
		_, err = fmt.Fprintf(deps.Stdout, "Deleted domain %s\n", pos[1])
		return err

	default:
		return fmt.Errorf("unknown cdn domains subcommand %q", sub)
	}
}

type stringListFlag []string

func (s *stringListFlag) String() string { return strings.Join(*s, ",") }
func (s *stringListFlag) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func runCDNRules(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 {
		return errors.New("usage: aether cdn rules <list|create|update|delete>")
	}
	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("cdn rules "+sub, flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)

	switch sub {
	case "list":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return errors.New("usage: aether cdn rules list <dist-id>")
		}
		if err := validateID("dist-id", pos[0]); err != nil {
			return err
		}
		c, err := cdnClient(fs, cf, deps, "cdn:rules/*:read")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodGet, "/v1/cdn/distributions/"+url.PathEscape(pos[0])+"/rules", "", nil, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		rows := [][]string{}
		for _, item := range asSlice(resp["data"]) {
			m := asMap(item)
			pol := asMap(m["policy"])
			rows = append(rows, []string{
				formatVal(m["id"]),
				formatVal(m["priority"]),
				formatVal(pol["browser_ttl_secs"]),
				formatVal(pol["edge_ttl_secs"]),
				formatVal(pol["cache_bypass"]),
			})
		}
		return writeTable(deps.Stdout, []string{"ID", "PRIORITY", "BROWSER_TTL", "EDGE_TTL", "BYPASS"}, rows)

	case "create", "update":
		priority := fs.Int("priority", 10, "Rule priority (lower matches first)")
		path := fs.String("path", "", "Path match value")
		pathType := fs.String("path-type", "prefix", "Path match type (exact|prefix)")
		extensions := fs.String("extensions", "", "Comma-separated file extensions (e.g. jpg,png,webp)")
		browserTTL := fs.Int("browser-ttl", 300, "Browser cache TTL in seconds")
		edgeTTL := fs.Int("edge-ttl", 3600, "Edge cache TTL in seconds")
		swr := fs.Int("swr", 0, "stale-while-revalidate seconds")
		bypass := fs.Bool("cache-bypass", false, "Bypass cache")
		var headerFlags stringListFlag
		fs.Var(&headerFlags, "header", "Response header override as Name:Value (repeatable)")
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return fmt.Errorf("usage: aether cdn rules %s <id> [flags]", sub)
		}
		if err := validateID("id", pos[0]); err != nil {
			return err
		}
		match := map[string]any{}
		if *path != "" {
			match["path"] = *path
			match["path_type"] = *pathType
		}
		if exts := splitCSV(*extensions); len(exts) > 0 {
			match["extensions"] = exts
		}
		policy := map[string]any{
			"browser_ttl_secs":            *browserTTL,
			"edge_ttl_secs":               *edgeTTL,
			"stale_while_revalidate_secs": *swr,
			"cache_bypass":                *bypass,
		}
		if len(headerFlags) > 0 {
			hdrs := map[string]string{}
			for _, raw := range headerFlags {
				k, v, ok := strings.Cut(raw, ":")
				if !ok || strings.TrimSpace(k) == "" {
					return fmt.Errorf("invalid --header %q (expected Name:Value)", raw)
				}
				hdrs[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
			}
			policy["response_headers"] = hdrs
		}
		body := map[string]any{
			"priority": *priority,
			"match":    match,
			"policy":   policy,
		}
		var resp map[string]any
		if sub == "create" {
			key, err := cf.idempotencyKey(deps, "cdn-rule-create")
			if err != nil {
				return err
			}
			c, err := cdnClient(fs, cf, deps, "cdn:rules/*:create")
			if err != nil {
				return err
			}
			if err := c.DoJSON(ctx, http.MethodPost, "/v1/cdn/distributions/"+url.PathEscape(pos[0])+"/rules", key, body, &resp); err != nil {
				return err
			}
		} else {
			c, err := cdnClient(fs, cf, deps, "cdn:rules/"+pos[0]+":update")
			if err != nil {
				return err
			}
			if err := c.DoJSON(ctx, http.MethodPatch, "/v1/cdn/rules/"+url.PathEscape(pos[0]), "", body, &resp); err != nil {
				return err
			}
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		m := asMap(resp["data"])
		_, err = fmt.Fprintf(deps.Stdout, "%sd cache rule %s (priority=%s)\n", strings.ToUpper(sub[:1])+sub[1:], formatVal(m["id"]), formatVal(m["priority"]))
		return err

	case "delete":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return errors.New("usage: aether cdn rules delete <rule-id>")
		}
		if err := validateID("rule-id", pos[0]); err != nil {
			return err
		}
		c, err := cdnClient(fs, cf, deps, "cdn:rules/"+pos[0]+":delete")
		if err != nil {
			return err
		}
		if err := c.DoJSON(ctx, http.MethodDelete, "/v1/cdn/rules/"+url.PathEscape(pos[0]), "", nil, nil); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, map[string]any{"deleted": true, "id": pos[0]})
		}
		_, err = fmt.Fprintf(deps.Stdout, "Deleted cache rule %s\n", pos[0])
		return err

	default:
		return fmt.Errorf("unknown cdn rules subcommand %q", sub)
	}
}

func runCDNKeys(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 {
		return errors.New("usage: aether cdn keys <list|create|delete>")
	}
	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("cdn keys "+sub, flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)

	switch sub {
	case "list":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return errors.New("usage: aether cdn keys list <dist-id>")
		}
		if err := validateID("dist-id", pos[0]); err != nil {
			return err
		}
		c, err := cdnClient(fs, cf, deps, "cdn:keys/*:read")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodGet, "/v1/cdn/distributions/"+url.PathEscape(pos[0])+"/signing-keys", "", nil, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		rows := [][]string{}
		for _, item := range asSlice(resp["data"]) {
			m := asMap(item)
			rows = append(rows, []string{
				formatVal(m["key_id"]),
				formatVal(m["status"]),
				formatVal(m["expires_at"]),
				formatVal(m["created_at"]),
			})
		}
		return writeTable(deps.Stdout, []string{"KEY_ID", "STATUS", "EXPIRES_AT", "CREATED_AT"}, rows)

	case "create":
		expiresAt := fs.String("expires-at", "", "Optional ISO-8601 expiration timestamp")
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return errors.New("usage: aether cdn keys create <dist-id> [--expires-at <iso>]")
		}
		if err := validateID("dist-id", pos[0]); err != nil {
			return err
		}
		body := map[string]any{}
		if strings.TrimSpace(*expiresAt) != "" {
			body["expires_at"] = strings.TrimSpace(*expiresAt)
		}
		key, err := cf.idempotencyKey(deps, "cdn-key-create")
		if err != nil {
			return err
		}
		c, err := cdnClient(fs, cf, deps, "cdn:keys/*:create")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPost, "/v1/cdn/distributions/"+url.PathEscape(pos[0])+"/signing-keys", key, body, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		m := asMap(resp["data"])
		_, err = fmt.Fprintf(deps.Stdout, "Created signing key %s (status=%s)\nSigning secret (shown once): %s\n", formatVal(m["key_id"]), formatVal(m["status"]), formatVal(m["signing_secret"]))
		return err

	case "delete":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 2 {
			return errors.New("usage: aether cdn keys delete <dist-id> <key-id>")
		}
		if err := validateID("dist-id", pos[0]); err != nil {
			return err
		}
		if err := validateID("key-id", pos[1]); err != nil {
			return err
		}
		c, err := cdnClient(fs, cf, deps, "cdn:keys/"+pos[1]+":delete")
		if err != nil {
			return err
		}
		if err := c.DoJSON(ctx, http.MethodDelete, "/v1/cdn/distributions/"+url.PathEscape(pos[0])+"/signing-keys/"+url.PathEscape(pos[1]), "", nil, nil); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, map[string]any{"deleted": true, "id": pos[1]})
		}
		_, err = fmt.Fprintf(deps.Stdout, "Revoked signing key %s\n", pos[1])
		return err

	default:
		return fmt.Errorf("unknown cdn keys subcommand %q", sub)
	}
}

func runCDNPurges(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 {
		return errors.New("usage: aether cdn purges <list|create>")
	}
	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("cdn purges "+sub, flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)

	switch sub {
	case "list":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return errors.New("usage: aether cdn purges list <dist-id>")
		}
		if err := validateID("dist-id", pos[0]); err != nil {
			return err
		}
		c, err := cdnClient(fs, cf, deps, "cdn:purges/*:read")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodGet, "/v1/cdn/distributions/"+url.PathEscape(pos[0])+"/purges", "", nil, &resp); err != nil {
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
				formatVal(m["scope"]),
				formatVal(m["resulting_epoch"]),
				formatVal(m["status"]),
				formatVal(m["created_at"]),
			})
		}
		return writeTable(deps.Stdout, []string{"ID", "SCOPE", "EPOCH", "STATUS", "CREATED_AT"}, rows)

	case "create":
		scope := fs.String("scope", "all", "Purge scope (all|prefix|tag)")
		targets := fs.String("targets", "", "Comma-separated prefixes or surrogate tags")
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return errors.New("usage: aether cdn purges create <dist-id> --scope <all|prefix|tag> [--targets a,b]")
		}
		if err := validateID("dist-id", pos[0]); err != nil {
			return err
		}
		targetList := splitCSV(*targets)
		if (*scope == "prefix" || *scope == "tag") && len(targetList) == 0 {
			return fmt.Errorf("purge scope %q requires --targets", *scope)
		}
		key, err := cf.idempotencyKey(deps, "cdn-purge")
		if err != nil {
			return err
		}
		c, err := cdnClient(fs, cf, deps, "cdn:purges/*:create")
		if err != nil {
			return err
		}
		body := map[string]any{
			"scope":   *scope,
			"targets": targetList,
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPost, "/v1/cdn/distributions/"+url.PathEscape(pos[0])+"/purges", key, body, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		m := asMap(resp["data"])
		_, err = fmt.Fprintf(deps.Stdout, "Purge %s projected (scope=%s, epoch=%s)\n", formatVal(m["id"]), formatVal(m["scope"]), formatVal(m["resulting_epoch"]))
		return err

	default:
		return fmt.Errorf("unknown cdn purges subcommand %q", sub)
	}
}

func runCDNMedia(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 {
		return errors.New("usage: aether cdn media <get|set>")
	}
	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("cdn media "+sub, flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)

	switch sub {
	case "get":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return errors.New("usage: aether cdn media get <dist-id>")
		}
		if err := validateID("dist-id", pos[0]); err != nil {
			return err
		}
		c, err := cdnClient(fs, cf, deps, "cdn:media/*:read")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodGet, "/v1/cdn/distributions/"+url.PathEscape(pos[0])+"/media-policy", "", nil, &resp); err != nil {
			return err
		}
		return writeJSON(deps.Stdout, resp)

	case "set":
		enabled := fs.Bool("enabled", true, "Enable on-the-fly image transforms")
		requireSigned := fs.Bool("require-signed-transforms", false, "Require HMAC-signed transform URLs")
		allowedWidths := fs.String("allowed-widths", "160,320,480,640,800,1024,1280,1600,1920,2560", "Comma-separated quantized width allowlist")
		defaultQuality := fs.Int("default-quality", 80, "Default encoder quality (30..95)")
		defaultFormat := fs.String("default-format", "auto", "Default output format (auto|avif|webp|jpeg|png)")
		presetsJSON := fs.String("presets-json", "", "JSON object of named media presets")
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return errors.New("usage: aether cdn media set <dist-id> [flags]")
		}
		if err := validateID("dist-id", pos[0]); err != nil {
			return err
		}
		widths := []int{}
		for _, tok := range splitCSV(*allowedWidths) {
			w, err := strconv.Atoi(tok)
			if err != nil {
				return fmt.Errorf("invalid width %q in --allowed-widths", tok)
			}
			widths = append(widths, w)
		}
		body := map[string]any{
			"enabled":                   *enabled,
			"require_signed_transforms": *requireSigned,
			"allowed_widths":            widths,
			"default_quality":           *defaultQuality,
			"default_format":            *defaultFormat,
		}
		if strings.TrimSpace(*presetsJSON) != "" {
			var presets map[string]any
			if err := json.Unmarshal([]byte(*presetsJSON), &presets); err != nil {
				return fmt.Errorf("invalid --presets-json: %w", err)
			}
			body["presets"] = presets
		}
		c, err := cdnClient(fs, cf, deps, "cdn:media/*:manage")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPut, "/v1/cdn/distributions/"+url.PathEscape(pos[0])+"/media-policy", "", body, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		m := asMap(resp["data"])
		_, err = fmt.Fprintf(deps.Stdout, "Updated media policy (enabled=%s, signed=%s, format=%s)\n", formatVal(m["enabled"]), formatVal(m["require_signed_transforms"]), formatVal(m["default_format"]))
		return err

	default:
		return fmt.Errorf("unknown cdn media subcommand %q", sub)
	}
}
