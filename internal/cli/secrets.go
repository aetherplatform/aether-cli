package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"

	"github.com/aetherplatform/aether-cli/internal/client"
)

const secretsAudience = "aether-secrets"

var forbiddenEnvExact = map[string]struct{}{
	"PATH":                {},
	"IFS":                 {},
	"HOME":                {},
	"SHELL":               {},
	"USER":                {},
	"NODE_OPTIONS":        {},
	"NODE_EXTRA_CA_CERTS": {},
	"PYTHONSTARTUP":       {},
	"PYTHONPATH":          {},
	"RUBYOPT":             {},
	"PERL5OPT":            {},
	"BASH_ENV":            {},
	"ENV":                 {},
	"ZDOTDIR":             {},
	"GCONV_PATH":          {},
	"HOSTALIASES":         {},
}

func isForbiddenEnvKey(key string) bool {
	upper := strings.ToUpper(strings.TrimSpace(key))
	if _, bad := forbiddenEnvExact[upper]; bad {
		return true
	}
	return strings.HasPrefix(upper, "LD_") || strings.HasPrefix(upper, "DYLD_")
}

func validateExportedEnvKeys(values map[string]string) error {
	var bad []string
	for k := range values {
		if isForbiddenEnvKey(k) {
			bad = append(bad, k)
		}
	}
	if len(bad) > 0 {
		return fmt.Errorf("secrets_forbidden_env_key: refusing to inject dangerous environment variable(s): %s", strings.Join(bad, ", "))
	}
	return nil
}

func secretsClient(fs *flag.FlagSet, cf CommonFlags, deps Deps, scope string) (*client.Client, error) {
	c, _, err := buildPlatformClient(fs, cf, deps, "secrets", secretsAudience, scope, false)
	return c, err
}

func secretsDo(ctx context.Context, c *client.Client, method, path, idem string, body any) ([]byte, error) {
	var out json.RawMessage
	if err := c.DoJSON(ctx, method, path, idem, body, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func runSecrets(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(deps.Stdout, `Usage: aether secrets <command> [flags]

Commands:
  vaults    list, get <id>, create, update <id>, delete <id>, rotate-dek <id>
  items     list <vault-id>, get <item-id>, create <vault-id>, update <item-id>, delete <item-id>
  versions  list <item-id>, create <item-id>, rollback <item-id>, revoke <item-id> <ver>, destroy <item-id> <ver>
  reveal    <item-id> [--version N] [--include-previous] [--no-resolve]
  export    --vault <id> [--context runtime|preview|build]
  config    get --vault <id>
  flags     evaluate --vault <id> --subject <id> [--attr k=v]
  audit     --vault <id> [--limit N]
  run       --vault <id> [--context runtime|preview|build] -- <command> [args...]`)
		return nil
	}

	sub, rest := args[0], args[1:]
	switch sub {
	case "vaults":
		return runSecretsVaults(ctx, rest, deps)
	case "items":
		return runSecretsItems(ctx, rest, deps)
	case "versions":
		return runSecretsVersions(ctx, rest, deps)
	case "reveal":
		return runSecretsReveal(ctx, rest, deps)
	case "export":
		return runSecretsExport(ctx, rest, deps)
	case "config":
		return runSecretsConfig(ctx, rest, deps)
	case "flags":
		return runSecretsFlags(ctx, rest, deps)
	case "audit":
		return runSecretsAudit(ctx, rest, deps)
	case "run":
		return runSecretsExec(ctx, rest, deps)
	default:
		return fmt.Errorf("unknown secrets subcommand %q", sub)
	}
}

func runSecretsVaults(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 {
		return errors.New("usage: aether secrets vaults <list|get|create|update|delete|rotate-dek>")
	}
	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("secrets vaults "+sub, flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)

	switch sub {
	case "list":
		if err := fs.Parse(rest); err != nil {
			return err
		}
		c, err := secretsClient(fs, cf, deps, "secrets:vaults/*:read")
		if err != nil {
			return err
		}
		raw, err := secretsDo(ctx, c, http.MethodGet, "/v1/secrets/vaults", "", nil)
		if err != nil {
			return err
		}
		if *cf.JSON {
			return writeRawJSON(deps.Stdout, raw)
		}
		return printSimpleRows(deps.Stdout, raw, []string{"ID", "SLUG", "NAME", "STATUS", "DEK_GEN"}, func(m map[string]any) []string {
			return []string{strField(m, "id"), strField(m, "slug"), strField(m, "name"), strField(m, "status"), strField(m, "active_dek_generation")}
		})

	case "get":
		if err := fs.Parse(rest); err != nil {
			return err
		}
		id, err := requireArg(fs.Args(), 0, "vault-id")
		if err != nil {
			return err
		}
		c, err := secretsClient(fs, cf, deps, "secrets:vaults/"+id+":read")
		if err != nil {
			return err
		}
		raw, err := secretsDo(ctx, c, http.MethodGet, "/v1/secrets/vaults/"+url.PathEscape(id), "", nil)
		if err != nil {
			return err
		}
		return writeRawJSON(deps.Stdout, raw)

	case "create":
		name := fs.String("name", "", "Vault display name")
		slug := fs.String("slug", "", "Vault slug")
		desc := fs.String("description", "", "Optional vault description")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if *name == "" || *slug == "" {
			return errors.New("--name and --slug are required")
		}
		body := map[string]any{"name": *name, "slug": *slug}
		if *desc != "" {
			body["description"] = *desc
		}
		idem, err := cf.idempotencyKey(deps, "sec_vlt")
		if err != nil {
			return err
		}
		c, err := secretsClient(fs, cf, deps, "secrets:vaults/*:create")
		if err != nil {
			return err
		}
		raw, err := secretsDo(ctx, c, http.MethodPost, "/v1/secrets/vaults", idem, body)
		if err != nil {
			return err
		}
		return writeRawJSON(deps.Stdout, raw)

	case "update":
		name := fs.String("name", "", "Updated vault name")
		desc := fs.String("description", "", "Updated description")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		id, err := requireArg(fs.Args(), 0, "vault-id")
		if err != nil {
			return err
		}
		body := map[string]any{}
		if *name != "" {
			body["name"] = *name
		}
		if *desc != "" {
			body["description"] = *desc
		}
		c, err := secretsClient(fs, cf, deps, "secrets:vaults/"+id+":update")
		if err != nil {
			return err
		}
		raw, err := secretsDo(ctx, c, http.MethodPatch, "/v1/secrets/vaults/"+url.PathEscape(id), "", body)
		if err != nil {
			return err
		}
		return writeRawJSON(deps.Stdout, raw)

	case "delete":
		if err := fs.Parse(rest); err != nil {
			return err
		}
		id, err := requireArg(fs.Args(), 0, "vault-id")
		if err != nil {
			return err
		}
		c, err := secretsClient(fs, cf, deps, "secrets:vaults/"+id+":delete")
		if err != nil {
			return err
		}
		raw, err := secretsDo(ctx, c, http.MethodDelete, "/v1/secrets/vaults/"+url.PathEscape(id), "", nil)
		if err != nil {
			return err
		}
		return writeRawJSON(deps.Stdout, raw)

	case "rotate-dek":
		if err := fs.Parse(rest); err != nil {
			return err
		}
		id, err := requireArg(fs.Args(), 0, "vault-id")
		if err != nil {
			return err
		}
		idem, err := cf.idempotencyKey(deps, "sec_rot")
		if err != nil {
			return err
		}
		c, err := secretsClient(fs, cf, deps, "secrets:keys/"+id+":rotate")
		if err != nil {
			return err
		}
		raw, err := secretsDo(ctx, c, http.MethodPost, "/v1/secrets/vaults/"+url.PathEscape(id)+"/rotate-dek", idem, map[string]any{})
		if err != nil {
			return err
		}
		return writeRawJSON(deps.Stdout, raw)

	default:
		return fmt.Errorf("unknown secrets vaults subcommand %q", sub)
	}
}

func runSecretsItems(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 {
		return errors.New("usage: aether secrets items <list|get|create|update|delete>")
	}
	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("secrets items "+sub, flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)

	switch sub {
	case "list":
		kind := fs.String("kind", "", "Filter by kind (secret|config|flag)")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		vaultID, err := requireArg(fs.Args(), 0, "vault-id")
		if err != nil {
			return err
		}
		p := "/v1/secrets/vaults/" + url.PathEscape(vaultID) + "/items"
		if *kind != "" {
			p += "?kind=" + url.QueryEscape(*kind)
		}
		c, err := secretsClient(fs, cf, deps, "secrets:items/*:read")
		if err != nil {
			return err
		}
		raw, err := secretsDo(ctx, c, http.MethodGet, p, "", nil)
		if err != nil {
			return err
		}
		if *cf.JSON {
			return writeRawJSON(deps.Stdout, raw)
		}
		return printSimpleRows(deps.Stdout, raw, []string{"ID", "KEY", "KIND", "VERSION", "EXPIRED"}, func(m map[string]any) []string {
			return []string{strField(m, "id"), strField(m, "key"), strField(m, "kind"), strField(m, "active_version"), strField(m, "is_expired")}
		})

	case "get":
		if err := fs.Parse(rest); err != nil {
			return err
		}
		itemID, err := requireArg(fs.Args(), 0, "item-id")
		if err != nil {
			return err
		}
		c, err := secretsClient(fs, cf, deps, "secrets:items/"+itemID+":read")
		if err != nil {
			return err
		}
		raw, err := secretsDo(ctx, c, http.MethodGet, "/v1/secrets/items/"+url.PathEscape(itemID), "", nil)
		if err != nil {
			return err
		}
		return writeRawJSON(deps.Stdout, raw)

	case "create":
		key := fs.String("key", "", "Item key")
		kind := fs.String("kind", "secret", "Item kind (secret|config|flag)")
		val := fs.String("value", "", "Item value (JSON string for json/flag)")
		valType := fs.String("value-type", "", "Optional value type (string|integer|boolean|json)")
		desc := fs.String("description", "", "Optional description")
		previews := fs.Bool("available-in-previews", false, "Expose in preview environments")
		build := fs.Bool("available-at-build", false, "Expose at build time")
		expiresAt := fs.String("expires-at", "", "Optional RFC 3339 expiration timestamp")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		vaultID, err := requireArg(fs.Args(), 0, "vault-id")
		if err != nil {
			return err
		}
		if *key == "" {
			return errors.New("--key is required")
		}
		parsedVal := parseTypedFlagValue(*kind, *valType, *val)
		body := map[string]any{
			"key":                   *key,
			"kind":                  *kind,
			"value":                 parsedVal,
			"available_in_previews": *previews,
			"available_at_build":    *build,
		}
		if *valType != "" {
			body["value_type"] = *valType
		}
		if *desc != "" {
			body["description"] = *desc
		}
		if *expiresAt != "" {
			body["expires_at"] = *expiresAt
		}
		idem, err := cf.idempotencyKey(deps, "sec_itm")
		if err != nil {
			return err
		}
		c, err := secretsClient(fs, cf, deps, "secrets:items/*:create")
		if err != nil {
			return err
		}
		raw, err := secretsDo(ctx, c, http.MethodPost, "/v1/secrets/vaults/"+url.PathEscape(vaultID)+"/items", idem, body)
		if err != nil {
			return err
		}
		return writeRawJSON(deps.Stdout, raw)

	case "update":
		desc := fs.String("description", "", "Optional description")
		previews := fs.Bool("available-in-previews", false, "Expose in preview environments")
		build := fs.Bool("available-at-build", false, "Expose at build time")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		itemID, err := requireArg(fs.Args(), 0, "item-id")
		if err != nil {
			return err
		}
		body := map[string]any{}
		if cf.flagWasSet(fs, "description") {
			body["description"] = *desc
		}
		if cf.flagWasSet(fs, "available-in-previews") {
			body["available_in_previews"] = *previews
		}
		if cf.flagWasSet(fs, "available-at-build") {
			body["available_at_build"] = *build
		}
		c, err := secretsClient(fs, cf, deps, "secrets:items/"+itemID+":update")
		if err != nil {
			return err
		}
		raw, err := secretsDo(ctx, c, http.MethodPatch, "/v1/secrets/items/"+url.PathEscape(itemID), "", body)
		if err != nil {
			return err
		}
		return writeRawJSON(deps.Stdout, raw)

	case "delete":
		if err := fs.Parse(rest); err != nil {
			return err
		}
		itemID, err := requireArg(fs.Args(), 0, "item-id")
		if err != nil {
			return err
		}
		c, err := secretsClient(fs, cf, deps, "secrets:items/"+itemID+":delete")
		if err != nil {
			return err
		}
		raw, err := secretsDo(ctx, c, http.MethodDelete, "/v1/secrets/items/"+url.PathEscape(itemID), "", nil)
		if err != nil {
			return err
		}
		return writeRawJSON(deps.Stdout, raw)

	default:
		return fmt.Errorf("unknown secrets items subcommand %q", sub)
	}
}

func runSecretsVersions(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 {
		return errors.New("usage: aether secrets versions <list|create|rollback|revoke|destroy>")
	}
	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("secrets versions "+sub, flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)

	switch sub {
	case "list":
		if err := fs.Parse(rest); err != nil {
			return err
		}
		itemID, err := requireArg(fs.Args(), 0, "item-id")
		if err != nil {
			return err
		}
		c, err := secretsClient(fs, cf, deps, "secrets:items/"+itemID+":read")
		if err != nil {
			return err
		}
		raw, err := secretsDo(ctx, c, http.MethodGet, "/v1/secrets/items/"+url.PathEscape(itemID)+"/versions", "", nil)
		if err != nil {
			return err
		}
		return writeRawJSON(deps.Stdout, raw)

	case "create":
		val := fs.String("value", "", "New version value")
		expiresAt := fs.String("expires-at", "", "Optional RFC 3339 expiration timestamp")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		itemID, err := requireArg(fs.Args(), 0, "item-id")
		if err != nil {
			return err
		}
		body := map[string]any{"value": *val}
		if *expiresAt != "" {
			body["expires_at"] = *expiresAt
		}
		idem, err := cf.idempotencyKey(deps, "sec_ver")
		if err != nil {
			return err
		}
		c, err := secretsClient(fs, cf, deps, "secrets:items/"+itemID+":update")
		if err != nil {
			return err
		}
		raw, err := secretsDo(ctx, c, http.MethodPost, "/v1/secrets/items/"+url.PathEscape(itemID)+"/versions", idem, body)
		if err != nil {
			return err
		}
		return writeRawJSON(deps.Stdout, raw)

	case "rollback":
		target := fs.Int("target-version", 0, "Historical version to copy into a new active version")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		itemID, err := requireArg(fs.Args(), 0, "item-id")
		if err != nil {
			return err
		}
		if *target <= 0 {
			return errors.New("--target-version must be >= 1")
		}
		idem, err := cf.idempotencyKey(deps, "sec_rbk")
		if err != nil {
			return err
		}
		c, err := secretsClient(fs, cf, deps, "secrets:items/"+itemID+":update")
		if err != nil {
			return err
		}
		raw, err := secretsDo(ctx, c, http.MethodPost, "/v1/secrets/items/"+url.PathEscape(itemID)+"/rollback", idem, map[string]any{"target_version": *target})
		if err != nil {
			return err
		}
		return writeRawJSON(deps.Stdout, raw)

	case "revoke":
		if err := fs.Parse(rest); err != nil {
			return err
		}
		itemID, err := requireArg(fs.Args(), 0, "item-id")
		if err != nil {
			return err
		}
		ver, err := requireArg(fs.Args(), 1, "version")
		if err != nil {
			return err
		}
		c, err := secretsClient(fs, cf, deps, "secrets:items/"+itemID+":update")
		if err != nil {
			return err
		}
		raw, err := secretsDo(ctx, c, http.MethodPost, "/v1/secrets/items/"+url.PathEscape(itemID)+"/versions/"+url.PathEscape(ver)+"/revoke", "", map[string]any{})
		if err != nil {
			return err
		}
		return writeRawJSON(deps.Stdout, raw)

	case "destroy":
		if err := fs.Parse(rest); err != nil {
			return err
		}
		itemID, err := requireArg(fs.Args(), 0, "item-id")
		if err != nil {
			return err
		}
		ver, err := requireArg(fs.Args(), 1, "version")
		if err != nil {
			return err
		}
		c, err := secretsClient(fs, cf, deps, "secrets:items/"+itemID+":delete")
		if err != nil {
			return err
		}
		raw, err := secretsDo(ctx, c, http.MethodDelete, "/v1/secrets/items/"+url.PathEscape(itemID)+"/versions/"+url.PathEscape(ver), "", nil)
		if err != nil {
			return err
		}
		return writeRawJSON(deps.Stdout, raw)

	default:
		return fmt.Errorf("unknown secrets versions subcommand %q", sub)
	}
}

func runSecretsReveal(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("secrets reveal", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	version := fs.Int("version", 0, "Optional specific version number")
	includePrev := fs.Bool("include-previous", false, "Include non-expired previous version")
	noResolve := fs.Bool("no-resolve", false, "Skip reference interpolation")
	if err := fs.Parse(args); err != nil {
		return err
	}
	itemID, err := requireArg(fs.Args(), 0, "item-id")
	if err != nil {
		return err
	}
	body := map[string]any{
		"include_previous":   *includePrev,
		"resolve_references": !*noResolve,
	}
	if *version > 0 {
		body["version"] = *version
	}
	c, err := secretsClient(fs, cf, deps, "secrets:values/"+itemID+":reveal")
	if err != nil {
		return err
	}
	raw, err := secretsDo(ctx, c, http.MethodPost, "/v1/secrets/items/"+url.PathEscape(itemID)+"/reveal", "", body)
	if err != nil {
		return err
	}
	return writeRawJSON(deps.Stdout, raw)
}

func runSecretsExport(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("secrets export", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	vaultID := fs.String("vault", "", "Vault ID")
	ctxMode := fs.String("context", "runtime", "Resolution context (runtime|preview|build)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *vaultID == "" {
		return errors.New("--vault is required")
	}
	c, err := secretsClient(fs, cf, deps, "secrets:values/"+*vaultID+":reveal")
	if err != nil {
		return err
	}
	p := "/v1/secrets/vaults/" + url.PathEscape(*vaultID) + "/export?format=json"
	raw, err := secretsDo(ctx, c, http.MethodPost, p, "", map[string]any{"context": *ctxMode})
	if err != nil {
		return err
	}
	return writeRawJSON(deps.Stdout, raw)
}

func runSecretsConfig(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 || args[0] != "get" {
		return errors.New("usage: aether secrets config get --vault <vault-id>")
	}
	fs := flag.NewFlagSet("secrets config get", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	vaultID := fs.String("vault", "", "Vault ID")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *vaultID == "" {
		return errors.New("--vault is required")
	}
	c, err := secretsClient(fs, cf, deps, "secrets:flags/"+*vaultID+":read")
	if err != nil {
		return err
	}
	raw, err := secretsDo(ctx, c, http.MethodGet, "/v1/secrets/vaults/"+url.PathEscape(*vaultID)+"/config", "", nil)
	if err != nil {
		return err
	}
	return writeRawJSON(deps.Stdout, raw)
}

func runSecretsFlags(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 || args[0] != "evaluate" {
		return errors.New("usage: aether secrets flags evaluate --vault <vault-id> --subject <id> [--attr k=v]")
	}
	fs := flag.NewFlagSet("secrets flags evaluate", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	vaultID := fs.String("vault", "", "Vault ID")
	subject := fs.String("subject", "", "Subject ID for deterministic bucketing")
	var attrs stringSliceFlag
	fs.Var(&attrs, "attr", "Subject attribute k=v (repeatable)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *vaultID == "" || *subject == "" {
		return errors.New("--vault and --subject are required")
	}
	attrMap := map[string]string{}
	for _, kv := range attrs {
		parts := strings.SplitN(kv, "=", 2)
		if len(parts) == 2 && parts[0] != "" {
			attrMap[parts[0]] = parts[1]
		}
	}
	c, err := secretsClient(fs, cf, deps, "secrets:flags/"+*vaultID+":read")
	if err != nil {
		return err
	}
	raw, err := secretsDo(ctx, c, http.MethodPost, "/v1/secrets/vaults/"+url.PathEscape(*vaultID)+"/flags/evaluate", "", map[string]any{
		"subject_id": *subject,
		"attributes": attrMap,
	})
	if err != nil {
		return err
	}
	return writeRawJSON(deps.Stdout, raw)
}

func runSecretsAudit(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("secrets audit", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	vaultID := fs.String("vault", "", "Vault ID")
	limit := fs.Int("limit", 50, "Maximum entries to fetch")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *vaultID == "" {
		return errors.New("--vault is required")
	}
	p := "/v1/secrets/vaults/" + url.PathEscape(*vaultID) + "/audit?limit=" + strconv.Itoa(*limit)
	c, err := secretsClient(fs, cf, deps, "secrets:audit/"+*vaultID+":read")
	if err != nil {
		return err
	}
	raw, err := secretsDo(ctx, c, http.MethodGet, p, "", nil)
	if err != nil {
		return err
	}
	return writeRawJSON(deps.Stdout, raw)
}

// runSecretsExec implements memory-only local dev secret injection (`aether secrets run`).
// It never writes any file to disk, never prints secret values to stdout/stderr,
// and blocks dangerous loader/shell environment variables client-side.
func runSecretsExec(ctx context.Context, args []string, deps Deps) error {
	dashIdx := -1
	for i, a := range args {
		if a == "--" {
			dashIdx = i
			break
		}
	}
	if dashIdx < 0 || dashIdx+1 >= len(args) {
		return errors.New("usage: aether secrets run --vault <vault-id> [--context runtime|preview|build] -- <command> [args...]")
	}
	flagArgs := args[:dashIdx]
	cmdArgs := args[dashIdx+1:]

	fs := flag.NewFlagSet("secrets run", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	vaultID := fs.String("vault", "", "Vault ID")
	ctxMode := fs.String("context", "runtime", "Resolution context (runtime|preview|build)")
	if err := fs.Parse(flagArgs); err != nil {
		return err
	}
	if *vaultID == "" {
		return errors.New("--vault is required")
	}

	c, err := secretsClient(fs, cf, deps, "secrets:values/"+*vaultID+":reveal")
	if err != nil {
		return err
	}
	p := "/v1/secrets/vaults/" + url.PathEscape(*vaultID) + "/export?format=json"
	raw, err := secretsDo(ctx, c, http.MethodPost, p, "", map[string]any{"context": *ctxMode})
	if err != nil {
		return err
	}

	var envelope struct {
		Data struct {
			Values map[string]string `json:"values"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return fmt.Errorf("parse export response: %w", err)
	}
	if err := validateExportedEnvKeys(envelope.Data.Values); err != nil {
		return err
	}

	mergedEnv := mergeEnv(os.Environ(), envelope.Data.Values)
	cmd := exec.CommandContext(ctx, cmdArgs[0], cmdArgs[1:]...)
	cmd.Env = mergedEnv
	cmd.Stdin = deps.Stdin
	cmd.Stdout = deps.Stdout
	cmd.Stderr = deps.Stderr
	return cmd.Run()
}

func mergeEnv(base []string, overrides map[string]string) []string {
	out := make([]string, 0, len(base)+len(overrides))
	for _, entry := range base {
		k, _, ok := strings.Cut(entry, "=")
		if ok {
			if _, replace := overrides[k]; replace {
				continue
			}
		}
		out = append(out, entry)
	}
	for k, v := range overrides {
		out = append(out, k+"="+v)
	}
	return out
}

func parseTypedFlagValue(kind, valType, raw string) any {
	if kind == "flag" || valType == "json" {
		var parsed any
		if err := json.Unmarshal([]byte(raw), &parsed); err == nil {
			return parsed
		}
	}
	if valType == "integer" {
		if n, err := strconv.ParseInt(raw, 10, 64); err == nil {
			return n
		}
	}
	if valType == "boolean" {
		if b, err := strconv.ParseBool(raw); err == nil {
			return b
		}
	}
	return raw
}

func requireArg(args []string, idx int, label string) (string, error) {
	if idx >= len(args) || strings.TrimSpace(args[idx]) == "" {
		return "", fmt.Errorf("missing required argument <%s>", label)
	}
	return args[idx], nil
}

func writeRawJSON(out interface{ Write([]byte) (int, error) }, raw []byte) error {
	var parsed any
	if err := json.Unmarshal(raw, &parsed); err == nil {
		pretty, err := json.MarshalIndent(parsed, "", "  ")
		if err == nil {
			_, err = fmt.Fprintln(out, string(pretty))
			return err
		}
	}
	_, err := fmt.Fprintln(out, string(raw))
	return err
}

func printSimpleRows(out interface{ Write([]byte) (int, error) }, raw []byte, headers []string, rowFn func(map[string]any) []string) error {
	var envelope struct {
		Data []map[string]any `json:"data"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return writeRawJSON(out, raw)
	}
	var b strings.Builder
	b.WriteString(strings.Join(headers, "\t"))
	b.WriteByte('\n')
	for _, item := range envelope.Data {
		b.WriteString(strings.Join(rowFn(item), "\t"))
		b.WriteByte('\n')
	}
	_, err := out.Write([]byte(b.String()))
	return err
}

func strField(m map[string]any, key string) string {
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	return fmt.Sprint(v)
}

type stringSliceFlag []string

func (s *stringSliceFlag) String() string { return strings.Join(*s, ",") }
func (s *stringSliceFlag) Set(v string) error {
	*s = append(*s, v)
	return nil
}
