package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/aetherplatform/aether-cli/internal/client"
)

const maxBlueprintManifestBytes = 256 * 1024

var (
	blueprintNameRegex        = regexp.MustCompile(`^[a-z][a-z0-9-]{1,62}$`)
	bpSecretPrivateKeyRegex   = regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`)
	bpSecretBearerRegex       = regexp.MustCompile(`\bBearer\s+[A-Za-z0-9\-_.~+/]+=*\b`)
	bpSecretURICredsRegex     = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://[^:\s/]+:[^@\s/]+@`)
	bpSecretTokenPrefixRegex  = regexp.MustCompile(`\b(aek_|agw_|rt_tok_|sk_live_|sk_test_)[A-Za-z0-9_-]{8,}`)
	bpAnchorOrAliasTokenRegex = regexp.MustCompile(`(^|[\s,\[\]{}:])([&*][A-Za-z_][A-Za-z0-9_-]*|<<\s*:)`)
)

type blueprintFromEnvDecl struct {
	VaultSlug string
	Key       string
	EnvVar    string
}

type blueprintLintResult struct {
	APIVersion string
	Name       string
	FromEnv    []blueprintFromEnvDecl
}

func runBlueprint(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(deps.Stdout, `Usage: aether blueprint <command> [flags]

Commands:
  validate [--file aether.yaml] [--offline] [--env <env>] [--mode <mode>]
  list     [--limit N]
  create   --name <name> [--source-kind cli|repository] [--repo <id>] [--branch <b>] [--manifest-path <p>] [--auto-sync] [--scopes s1,s2]
  plan     <blueprint-id> [--file aether.yaml] [--prune] [--allow-destructive] [--commit-sha <sha>]
  apply    <blueprint-id> [--file aether.yaml] [--plan-id <id> --plan-hash <hash>] [--prune] [--allow-destructive] [--commit-sha <sha>] [--resolve-env] [--vault-id <id>] [--wait]
  diff     <blueprint-id>
  status   <blueprint-id> [--sync <sync-id>]
  destroy  <blueprint-id> [--destroy-resources] [--allow-destructive] [--wait]`)
		return nil
	}

	sub, rest := args[0], args[1:]
	switch sub {
	case "validate":
		return runBlueprintValidate(ctx, rest, deps)
	case "list":
		return runBlueprintList(ctx, rest, deps)
	case "create":
		return runBlueprintCreate(ctx, rest, deps)
	case "plan":
		return runBlueprintPlan(ctx, rest, deps)
	case "apply":
		return runBlueprintApply(ctx, rest, deps)
	case "diff":
		return runBlueprintDiff(ctx, rest, deps)
	case "status":
		return runBlueprintStatus(ctx, rest, deps)
	case "destroy":
		return runBlueprintDestroy(ctx, rest, deps)
	default:
		return fmt.Errorf("unknown blueprint subcommand %q", sub)
	}
}

func stripYAMLComment(line string) string {
	inSingle := false
	inDouble := false
	escaped := false
	for i := 0; i < len(line); i++ {
		ch := line[i]
		if escaped {
			escaped = false
			continue
		}
		if inDouble && ch == '\\' {
			escaped = true
			continue
		}
		if !inSingle && ch == '"' {
			inDouble = !inDouble
			continue
		}
		if !inDouble && ch == '\'' {
			inSingle = !inSingle
			continue
		}
		if !inSingle && !inDouble && ch == '#' {
			return line[:i]
		}
	}
	return line
}

func stripQuotedYAMLContent(line string) string {
	var b strings.Builder
	inSingle := false
	inDouble := false
	escaped := false
	for i := 0; i < len(line); i++ {
		ch := line[i]
		if escaped {
			escaped = false
			continue
		}
		if inDouble && ch == '\\' {
			escaped = true
			continue
		}
		if !inSingle && ch == '"' {
			inDouble = !inDouble
			b.WriteByte(' ')
			continue
		}
		if !inDouble && ch == '\'' {
			inSingle = !inSingle
			b.WriteByte(' ')
			continue
		}
		if inSingle || inDouble {
			b.WriteByte(' ')
		} else {
			b.WriteByte(ch)
		}
	}
	return b.String()
}

func unquoteYAMLScalar(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		return s[1 : len(s)-1], true
	}
	return s, false
}

// lintBlueprintManifestYAML performs offline safety, size, anchor, secret, and from_env checks.
func lintBlueprintManifestYAML(raw string) (blueprintLintResult, error) {
	var res blueprintLintResult
	if len(raw) == 0 {
		return res, errors.New("manifest YAML must not be empty")
	}
	if len(raw) > maxBlueprintManifestBytes {
		return res, fmt.Errorf("manifest_too_large: manifest is %d bytes (max %d bytes)", len(raw), maxBlueprintManifestBytes)
	}

	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	topSection := ""
	vaultName := ""
	vaultIndent := -1
	inItems := false
	itemsIndent := -1
	itemKey := ""
	itemKeyIndent := -1

	for idx, origLine := range lines {
		lineNo := idx + 1
		uncommented := stripYAMLComment(origLine)
		if strings.TrimSpace(uncommented) == "" {
			continue
		}

		// Reject YAML anchors, aliases, and merge keys outside quoted strings and comments.
		unquoted := stripQuotedYAMLContent(uncommented)
		if bpAnchorOrAliasTokenRegex.MatchString(unquoted) {
			return res, fmt.Errorf("blueprint_yaml_anchors_forbidden: YAML anchor, alias, or merge key on line %d", lineNo)
		}

		// Reject obvious plaintext secret material anywhere in the manifest.
		if bpSecretPrivateKeyRegex.MatchString(uncommented) ||
			bpSecretBearerRegex.MatchString(uncommented) ||
			bpSecretURICredsRegex.MatchString(uncommented) ||
			bpSecretTokenPrefixRegex.MatchString(uncommented) {
			return res, fmt.Errorf("blueprint_plaintext_secret_detected: suspected plaintext credential on line %d", lineNo)
		}

		trimmed := strings.TrimSpace(uncommented)
		indent := len(uncommented) - len(strings.TrimLeft(uncommented, " \t"))

		// Track top-level YAML mapping keys.
		if indent == 0 {
			topSection = ""
			vaultName = ""
			vaultIndent = -1
			inItems = false
			itemsIndent = -1
			itemKey = ""
			itemKeyIndent = -1

			if k, v, ok := strings.Cut(trimmed, ":"); ok {
				key := strings.TrimSpace(k)
				val, _ := unquoteYAMLScalar(v)
				topSection = key
				switch key {
				case "apiVersion":
					res.APIVersion = val
				case "name":
					res.Name = val
				}
			}
			continue
		}

		if topSection != "secrets" {
			continue
		}

		if vaultIndent >= 0 && indent <= vaultIndent {
			vaultName = ""
			vaultIndent = -1
			inItems = false
			itemsIndent = -1
			itemKey = ""
			itemKeyIndent = -1
		}
		if itemsIndent >= 0 && indent <= itemsIndent {
			inItems = false
			itemsIndent = -1
			itemKey = ""
			itemKeyIndent = -1
		}
		if itemKeyIndent >= 0 && indent <= itemKeyIndent {
			itemKey = ""
			itemKeyIndent = -1
		}

		k, v, hasColon := strings.Cut(trimmed, ":")
		if !hasColon {
			continue
		}
		key := strings.TrimSpace(k)
		rawVal := strings.TrimSpace(v)

		switch {
		case vaultName == "":
			vaultName = key
			vaultIndent = indent
		case !inItems && key == "items" && rawVal == "":
			inItems = true
			itemsIndent = indent
		case inItems && itemKey == "":
			// Inline map check: KEY: { from_env: VAR }
			if strings.HasPrefix(rawVal, "{") && strings.HasSuffix(rawVal, "}") {
				inner := strings.TrimSpace(rawVal[1 : len(rawVal)-1])
				if ik, iv, ok := strings.Cut(inner, ":"); ok && strings.TrimSpace(ik) == "from_env" {
					envVar, _ := unquoteYAMLScalar(iv)
					if envVar != "" {
						res.FromEnv = append(res.FromEnv, blueprintFromEnvDecl{
							VaultSlug: vaultName,
							Key:       key,
							EnvVar:    envVar,
						})
					}
				}
			} else if rawVal != "" {
				// Reject bare string/scalar values directly under secrets.<vault>.items.<KEY>.
				return res, fmt.Errorf("blueprint_plaintext_secret_detected: secrets.%s.items.%s on line %d must be a declaration object (sync: false, generate: true, from_vault, or from_env)", vaultName, key, lineNo)
			} else {
				itemKey = key
				itemKeyIndent = indent
			}
		case inItems && itemKey != "" && key == "from_env":
			envVar, _ := unquoteYAMLScalar(rawVal)
			if envVar != "" {
				res.FromEnv = append(res.FromEnv, blueprintFromEnvDecl{
					VaultSlug: vaultName,
					Key:       itemKey,
					EnvVar:    envVar,
				})
			}
		}
	}

	if res.APIVersion != "aether.dev/v1" {
		return res, fmt.Errorf("blueprint_schema_invalid: apiVersion must be 'aether.dev/v1' (got %q)", res.APIVersion)
	}
	if !blueprintNameRegex.MatchString(res.Name) {
		return res, fmt.Errorf("blueprint_schema_invalid: name %q must match ^[a-z][a-z0-9-]{1,62}$", res.Name)
	}
	return res, nil
}

func readBlueprintManifestFile(path string) (string, blueprintLintResult, error) {
	if strings.TrimSpace(path) == "" {
		path = "aether.yaml"
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", blueprintLintResult{}, fmt.Errorf("read manifest %q: %w", path, err)
	}
	raw := string(data)
	lint, err := lintBlueprintManifestYAML(raw)
	if err != nil {
		return "", blueprintLintResult{}, err
	}
	return raw, lint, nil
}

func runBlueprintValidate(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("blueprint validate", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	file := fs.String("file", "aether.yaml", "Path to aether.yaml manifest")
	offline := fs.Bool("offline", false, "Run local safety/schema preflight without contacting the API")
	env := fs.String("env", "", "Optional target deployment_environment override")
	mode := fs.String("mode", "", "Optional target account_mode override")

	pos, err := parseFlagsInterleaved(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return errors.New("usage: aether blueprint validate [--file aether.yaml] [--offline] [--env <env>] [--mode <mode>]")
	}

	raw, lint, err := readBlueprintManifestFile(*file)
	if err != nil {
		return err
	}

	if *offline {
		if *cf.JSON {
			return writeJSON(deps.Stdout, map[string]any{
				"valid":           true,
				"offline":         true,
				"name":            lint.Name,
				"api_version":     lint.APIVersion,
				"from_env_count":  len(lint.FromEnv),
				"manifest_bytes":  len(raw),
			})
		}
		_, err := fmt.Fprintf(deps.Stdout, "Valid (offline): %s (%s, %d bytes, %d from_env declaration(s))\n",
			lint.Name, lint.APIVersion, len(raw), len(lint.FromEnv))
		return err
	}

	body := map[string]any{"manifest_yaml": raw}
	if v := strings.TrimSpace(*env); v != "" {
		body["deployment_environment"] = v
	}
	if v := strings.TrimSpace(*mode); v != "" {
		body["account_mode"] = v
	}

	c, err := computeClient(fs, cf, deps, "compute:blueprints/*:read")
	if err != nil {
		return err
	}
	var resp map[string]any
	if err := c.DoJSON(ctx, http.MethodPost, "/v1/compute/blueprints/validate", "", body, &resp); err != nil {
		return err
	}
	if *cf.JSON {
		return writeJSON(deps.Stdout, resp)
	}
	waves := asSlice(resp["waves"])
	_, err = fmt.Fprintf(deps.Stdout, "Valid: %s resource(s), %d DAG wave(s), hash %s\n",
		formatVal(resp["resource_count"]), len(waves), formatVal(resp["manifest_hash"]))
	return err
}

func runBlueprintList(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("blueprint list", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	limit := fs.Int("limit", 50, "Maximum blueprints to return")

	pos, err := parseFlagsInterleaved(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return errors.New("usage: aether blueprint list [--limit N]")
	}

	c, err := computeClient(fs, cf, deps, "compute:blueprints/*:read")
	if err != nil {
		return err
	}
	path := "/v1/compute/blueprints"
	if *limit > 0 {
		path += "?limit=" + strconv.Itoa(*limit)
	}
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
			formatVal(m["name"]),
			formatVal(m["source_kind"]),
			formatVal(m["auto_sync"]),
			formatVal(m["last_applied_revision"]),
			formatVal(m["status"]),
		})
	}
	return writeTable(deps.Stdout, []string{"ID", "NAME", "SOURCE", "AUTO SYNC", "REV", "STATUS"}, rows)
}

func runBlueprintCreate(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("blueprint create", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	name := fs.String("name", "", "Blueprint name")
	sourceKind := fs.String("source-kind", "cli", "Source kind (cli|repository)")
	repo := fs.String("repo", "", "Repository identifier for repository source_kind")
	branch := fs.String("branch", "", "Branch name for repository source_kind")
	manifestPath := fs.String("manifest-path", "aether.yaml", "Manifest path inside repository")
	autoSync := fs.Bool("auto-sync", false, "Enable non-destructive auto_sync on repository push")
	scopes := fs.String("scopes", "", "Comma-separated granted_scopes")

	pos, err := parseFlagsInterleaved(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return errors.New("usage: aether blueprint create --name <name> [flags]")
	}
	if strings.TrimSpace(*name) == "" {
		return errors.New("--name is required")
	}

	body := map[string]any{
		"name":          strings.TrimSpace(*name),
		"source_kind":   strings.TrimSpace(*sourceKind),
		"manifest_path": strings.TrimSpace(*manifestPath),
		"auto_sync":     *autoSync,
	}
	if v := strings.TrimSpace(*repo); v != "" {
		body["repository_id"] = v
	}
	if v := strings.TrimSpace(*branch); v != "" {
		body["branch"] = v
	}
	if v := strings.TrimSpace(*scopes); v != "" {
		parts := []string{}
		for _, p := range strings.Split(v, ",") {
			if s := strings.TrimSpace(p); s != "" {
				parts = append(parts, s)
			}
		}
		body["granted_scopes"] = parts
	}

	idem, err := cf.idempotencyKey(deps, "bp_crt")
	if err != nil {
		return err
	}
	c, err := computeClient(fs, cf, deps, "compute:blueprints/*:write")
	if err != nil {
		return err
	}
	var resp map[string]any
	if err := c.DoJSON(ctx, http.MethodPost, "/v1/compute/blueprints", idem, body, &resp); err != nil {
		return err
	}
	if *cf.JSON {
		return writeJSON(deps.Stdout, resp)
	}
	d := asMap(resp["data"])
	_, err = fmt.Fprintf(deps.Stdout, "Created blueprint %s (%s, %s)\n", formatVal(d["id"]), formatVal(d["name"]), formatVal(d["source_kind"]))
	return err
}

func runBlueprintPlan(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("blueprint plan", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	file := fs.String("file", "aether.yaml", "Path to aether.yaml manifest")
	prune := fs.Bool("prune", false, "Plan deletions for removed resources")
	allowDestructive := fs.Bool("allow-destructive", false, "Confirm stateful deletions when pruning")
	commitSHA := fs.String("commit-sha", "", "Optional source commit SHA")

	pos, err := parseFlagsInterleaved(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: aether blueprint plan <blueprint-id> [--file aether.yaml] [--prune] [--allow-destructive] [--commit-sha <sha>]")
	}
	bpID := pos[0]
	if err := validateID("blueprint-id", bpID); err != nil {
		return err
	}

	raw, _, err := readBlueprintManifestFile(*file)
	if err != nil {
		return err
	}

	body := map[string]any{
		"manifest_yaml":     raw,
		"prune":             *prune,
		"allow_destructive": *allowDestructive,
	}
	if v := strings.TrimSpace(*commitSHA); v != "" {
		body["commit_sha"] = v
	}

	idem, err := cf.idempotencyKey(deps, "bp_pln")
	if err != nil {
		return err
	}
	c, err := computeClient(fs, cf, deps, "compute:blueprints/*:write")
	if err != nil {
		return err
	}
	var resp map[string]any
	if err := c.DoJSON(ctx, http.MethodPost, "/v1/compute/blueprints/"+url.PathEscape(bpID)+"/plans", idem, body, &resp); err != nil {
		return err
	}
	if *cf.JSON {
		return writeJSON(deps.Stdout, resp)
	}
	return printBlueprintPlan(deps, asMap(resp["data"]))
}

func printBlueprintPlan(deps Deps, data map[string]any) error {
	rows := [][]string{}
	for _, item := range asSlice(data["steps"]) {
		s := asMap(item)
		changed := "-"
		chSlice := asSlice(s["changed_fields"])
		if len(chSlice) > 0 {
			parts := make([]string, 0, len(chSlice))
			for _, f := range chSlice {
				parts = append(parts, formatVal(f))
			}
			changed = strings.Join(parts, ",")
		}
		rows = append(rows, []string{
			formatVal(s["wave"]),
			formatVal(s["layer"]),
			formatVal(s["action"]),
			formatVal(s["resource_key"]),
			formatVal(s["kind"]),
			changed,
		})
	}
	if err := writeTable(deps.Stdout, []string{"WAVE", "LAYER", "ACTION", "RESOURCE KEY", "KIND", "CHANGED"}, rows); err != nil {
		return err
	}
	_, err := fmt.Fprintf(deps.Stdout, "Plan ID: %s\nPlan Hash: %s\nExpires At: %s\n",
		formatVal(data["id"]), formatVal(data["plan_hash"]), formatVal(data["expires_at"]))
	if err != nil {
		return err
	}
	if summary := asMap(data["summary"]); asFloat(summary["recreate_blocked"]) > 0 {
		_, err = fmt.Fprintf(deps.Stderr, "Warning: plan contains %s recreate_blocked step(s); apply will fail closed.\n", formatVal(summary["recreate_blocked"]))
	}
	return err
}

func runBlueprintApply(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("blueprint apply", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	file := fs.String("file", "aether.yaml", "Path to aether.yaml manifest")
	planID := fs.String("plan-id", "", "Approved plan sync ID")
	planHash := fs.String("plan-hash", "", "Approved plan hash")
	prune := fs.Bool("prune", false, "Plan deletions for removed resources (when auto-planning)")
	allowDestructive := fs.Bool("allow-destructive", false, "Confirm stateful deletions when pruning")
	commitSHA := fs.String("commit-sha", "", "Optional source commit SHA (when auto-planning)")
	resolveEnv := fs.Bool("resolve-env", false, "Resolve from_env secret declarations locally and write directly to Aether Secrets")
	vaultID := fs.String("vault-id", "", "Explicit target Secrets vault ID for --resolve-env")
	wait := fs.Bool("wait", false, "Poll sync status until completion")

	pos, err := parseFlagsInterleaved(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: aether blueprint apply <blueprint-id> [flags]")
	}
	bpID := pos[0]
	if err := validateID("blueprint-id", bpID); err != nil {
		return err
	}

	pID := strings.TrimSpace(*planID)
	pHash := strings.TrimSpace(*planHash)
	if (pID != "") != (pHash != "") {
		return errors.New("both --plan-id and --plan-hash must be supplied together")
	}

	var lint blueprintLintResult
	var raw string
	needManifest := pID == "" || *resolveEnv
	if needManifest {
		raw, lint, err = readBlueprintManifestFile(*file)
		if err != nil {
			return err
		}
	}

	if *resolveEnv && len(lint.FromEnv) > 0 {
		if err := resolveBlueprintEnvSecrets(ctx, fs, cf, deps, lint.FromEnv, strings.TrimSpace(*vaultID)); err != nil {
			return err
		}
	}

	c, err := computeClient(fs, cf, deps, "compute:blueprints/*:sync")
	if err != nil {
		return err
	}

	if pID == "" {
		planBody := map[string]any{
			"manifest_yaml":     raw,
			"prune":             *prune,
			"allow_destructive": *allowDestructive,
		}
		if v := strings.TrimSpace(*commitSHA); v != "" {
			planBody["commit_sha"] = v
		}
		planIdem, err := cf.idempotencyKey(deps, "bp_pln")
		if err != nil {
			return err
		}
		var planResp map[string]any
		if err := c.DoJSON(ctx, http.MethodPost, "/v1/compute/blueprints/"+url.PathEscape(bpID)+"/plans", planIdem, planBody, &planResp); err != nil {
			return err
		}
		pdata := asMap(planResp["data"])
		if summary := asMap(pdata["summary"]); asFloat(summary["recreate_blocked"]) > 0 {
			return fmt.Errorf("blueprint_recreate_blocked: plan contains %s immutable change(s) requiring manual recreation", formatVal(summary["recreate_blocked"]))
		}
		pID = formatVal(pdata["id"])
		pHash = formatVal(pdata["plan_hash"])
	}

	idem, err := cf.idempotencyKey(deps, "bp_app")
	if err != nil {
		return err
	}
	var resp map[string]any
	if err := c.DoJSON(ctx, http.MethodPost, "/v1/compute/blueprints/"+url.PathEscape(bpID)+"/apply", idem, map[string]any{
		"plan_id":   pID,
		"plan_hash": pHash,
	}, &resp); err != nil {
		return err
	}

	syncData := asMap(resp["data"])
	if *wait {
		syncID := formatVal(syncData["id"])
		polled, err := pollBlueprintSync(ctx, c, bpID, syncID, deps.PollInterval, false)
		if err != nil {
			return err
		}
		resp = map[string]any{"data": polled}
		syncData = polled
	}

	if *cf.JSON {
		return writeJSON(deps.Stdout, resp)
	}
	_, err = fmt.Fprintf(deps.Stdout, "Apply sync %s: %s (blueprint %s)\n", formatVal(syncData["id"]), formatVal(syncData["status"]), bpID)
	return err
}

func resolveBlueprintEnvSecrets(ctx context.Context, fs *flag.FlagSet, cf CommonFlags, deps Deps, decls []blueprintFromEnvDecl, explicitVaultID string) error {
	getenv := deps.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}

	// Read and validate all required env vars before making any network calls.
	resolved := make([]struct {
		decl blueprintFromEnvDecl
		val  string
	}, 0, len(decls))
	for _, d := range decls {
		if isForbiddenEnvKey(d.EnvVar) {
			return fmt.Errorf("blueprint_forbidden_env_var: refusing to read forbidden env var %q", d.EnvVar)
		}
		val := getenv(d.EnvVar)
		if val == "" {
			return fmt.Errorf("blueprint_missing_env_var: environment variable %q for secrets.%s.items.%s is unset or empty", d.EnvVar, d.VaultSlug, d.Key)
		}
		resolved = append(resolved, struct {
			decl blueprintFromEnvDecl
			val  string
		}{decl: d, val: val})
	}

	sc, err := secretsClient(fs, cf, deps, "secrets:items/*:write")
	if err != nil {
		return err
	}

	vaultCache := map[string]string{}
	lookupVault := func(slug string) (string, error) {
		if explicitVaultID != "" {
			return explicitVaultID, nil
		}
		if id, ok := vaultCache[slug]; ok {
			return id, nil
		}
		var resp map[string]any
		if err := sc.DoJSON(ctx, http.MethodGet, "/v1/secrets/vaults", "", nil, &resp); err != nil {
			return "", err
		}
		for _, raw := range asSlice(resp["data"]) {
			m := asMap(raw)
			if formatVal(m["slug"]) == slug || formatVal(m["name"]) == slug {
				id := formatVal(m["id"])
				if id != "" && id != "-" {
					vaultCache[slug] = id
					return id, nil
				}
			}
		}
		return "", fmt.Errorf("secrets vault %q not found (pass --vault-id to override)", slug)
	}

	for _, entry := range resolved {
		vID, err := lookupVault(entry.decl.VaultSlug)
		if err != nil {
			return err
		}
		createIdem, err := depsNewKey(deps, "bp_sec")
		if err != nil {
			return err
		}
		createBody := map[string]any{
			"key":   entry.decl.Key,
			"kind":  "secret",
			"value": entry.val,
		}
		var out map[string]any
		err = sc.DoJSON(ctx, http.MethodPost, "/v1/secrets/vaults/"+url.PathEscape(vID)+"/items", createIdem, createBody, &out)
		if err == nil {
			continue
		}
		var apiErr *client.APIError
		if !errors.As(err, &apiErr) || apiErr.Status != http.StatusConflict {
			return fmt.Errorf("write secret %s: %w", entry.decl.Key, err)
		}

		// Item already exists: look up item ID and append a new version directly.
		var itemsResp map[string]any
		if err := sc.DoJSON(ctx, http.MethodGet, "/v1/secrets/vaults/"+url.PathEscape(vID)+"/items", "", nil, &itemsResp); err != nil {
			return fmt.Errorf("lookup secret item %s: %w", entry.decl.Key, err)
		}
		itemID := ""
		for _, raw := range asSlice(itemsResp["data"]) {
			m := asMap(raw)
			if formatVal(m["key"]) == entry.decl.Key {
				itemID = formatVal(m["id"])
				break
			}
		}
		if itemID == "" {
			return fmt.Errorf("secret item %q conflicted but could not be found in vault %s", entry.decl.Key, vID)
		}
		verIdem, err := depsNewKey(deps, "bp_secv")
		if err != nil {
			return err
		}
		if err := sc.DoJSON(ctx, http.MethodPost, "/v1/secrets/items/"+url.PathEscape(itemID)+"/versions", verIdem, map[string]any{"value": entry.val}, &out); err != nil {
			return fmt.Errorf("update secret version %s: %w", entry.decl.Key, err)
		}
	}

	return nil
}

func depsNewKey(deps Deps, prefix string) (string, error) {
	if deps.NewKey != nil {
		return deps.NewKey()
	}
	return client.AutoIdempotencyKey(prefix), nil
}

func pollBlueprintSync(ctx context.Context, c *client.Client, bpID, syncID string, interval time.Duration, allowNotFound bool) (map[string]any, error) {
	if interval <= 0 {
		interval = 500 * time.Millisecond
	}
	path := "/v1/compute/blueprints/" + url.PathEscape(bpID) + "/syncs/" + url.PathEscape(syncID)
	for {
		var resp map[string]any
		err := c.DoJSON(ctx, http.MethodGet, path, "", nil, &resp)
		if err != nil {
			var apiErr *client.APIError
			if allowNotFound && errors.As(err, &apiErr) && apiErr.Status == http.StatusNotFound {
				return map[string]any{"id": syncID, "status": "succeeded", "deleted": true}, nil
			}
			return nil, err
		}
		data := asMap(resp["data"])
		status := formatVal(data["status"])
		switch status {
		case "succeeded":
			return data, nil
		case "failed", "cancelled", "expired":
			return data, fmt.Errorf("blueprint sync %s ended with status %s (%s: %s)",
				syncID, status, formatVal(data["error_code"]), formatVal(data["error_message"]))
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(interval):
		}
	}
}

func runBlueprintDiff(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("blueprint diff", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)

	pos, err := parseFlagsInterleaved(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: aether blueprint diff <blueprint-id>")
	}
	bpID := pos[0]
	if err := validateID("blueprint-id", bpID); err != nil {
		return err
	}

	c, err := computeClient(fs, cf, deps, "compute:blueprints/*:read")
	if err != nil {
		return err
	}
	var resp map[string]any
	if err := c.DoJSON(ctx, http.MethodPost, "/v1/compute/blueprints/"+url.PathEscape(bpID)+"/drift", "", map[string]any{}, &resp); err != nil {
		return err
	}
	if *cf.JSON {
		return writeJSON(deps.Stdout, resp)
	}
	rows := [][]string{}
	for _, raw := range asSlice(resp["items"]) {
		item := asMap(raw)
		changed := "-"
		if ch := asSlice(item["changed_fields"]); len(ch) > 0 {
			parts := make([]string, 0, len(ch))
			for _, f := range ch {
				parts = append(parts, formatVal(f))
			}
			changed = strings.Join(parts, ",")
		}
		rows = append(rows, []string{
			formatVal(item["resource_key"]),
			formatVal(item["target_platform"]),
			formatVal(item["target_resource_id"]),
			formatVal(item["sync_state"]),
			changed,
		})
	}
	if _, err := fmt.Fprintf(deps.Stdout, "Drifted resources: %s\n", formatVal(resp["drifted_count"])); err != nil {
		return err
	}
	return writeTable(deps.Stdout, []string{"RESOURCE KEY", "PLATFORM", "TARGET ID", "STATE", "CHANGED FIELDS"}, rows)
}

func runBlueprintStatus(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("blueprint status", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	syncID := fs.String("sync", "", "Inspect a specific sync ID")

	pos, err := parseFlagsInterleaved(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: aether blueprint status <blueprint-id> [--sync <sync-id>]")
	}
	bpID := pos[0]
	if err := validateID("blueprint-id", bpID); err != nil {
		return err
	}

	c, err := computeClient(fs, cf, deps, "compute:blueprints/*:read")
	if err != nil {
		return err
	}

	var bpResp, resResp, syncResp map[string]any
	if err := c.DoJSON(ctx, http.MethodGet, "/v1/compute/blueprints/"+url.PathEscape(bpID), "", nil, &bpResp); err != nil {
		return err
	}
	if err := c.DoJSON(ctx, http.MethodGet, "/v1/compute/blueprints/"+url.PathEscape(bpID)+"/resources", "", nil, &resResp); err != nil {
		return err
	}
	if sID := strings.TrimSpace(*syncID); sID != "" {
		if err := validateID("sync-id", sID); err != nil {
			return err
		}
		if err := c.DoJSON(ctx, http.MethodGet, "/v1/compute/blueprints/"+url.PathEscape(bpID)+"/syncs/"+url.PathEscape(sID), "", nil, &syncResp); err != nil {
			return err
		}
	} else {
		if err := c.DoJSON(ctx, http.MethodGet, "/v1/compute/blueprints/"+url.PathEscape(bpID)+"/syncs?limit=5", "", nil, &syncResp); err != nil {
			return err
		}
	}

	if *cf.JSON {
		return writeJSON(deps.Stdout, map[string]any{
			"blueprint": bpResp["data"],
			"resources": resResp["data"],
			"syncs":     syncResp["data"],
		})
	}

	bp := asMap(bpResp["data"])
	if _, err := fmt.Fprintf(deps.Stdout, "Blueprint: %s (%s)\nStatus: %s | Revision: %s | Source: %s | Auto-sync: %s\n\n",
		formatVal(bp["name"]), formatVal(bp["id"]), formatVal(bp["status"]),
		formatVal(bp["last_applied_revision"]), formatVal(bp["source_kind"]), formatVal(bp["auto_sync"])); err != nil {
		return err
	}

	resRows := [][]string{}
	for _, raw := range asSlice(resResp["data"]) {
		m := asMap(raw)
		resRows = append(resRows, []string{
			formatVal(m["resource_key"]),
			formatVal(m["target_platform"]),
			formatVal(m["target_resource_id"]),
			formatVal(m["sync_state"]),
		})
	}
	if err := writeTable(deps.Stdout, []string{"RESOURCE KEY", "PLATFORM", "TARGET ID", "STATE"}, resRows); err != nil {
		return err
	}

	syncRows := [][]string{}
	if strings.TrimSpace(*syncID) != "" {
		m := asMap(syncResp["data"])
		syncRows = append(syncRows, []string{
			formatVal(m["id"]),
			formatVal(m["operation"]),
			formatVal(m["trigger_source"]),
			formatVal(m["status"]),
		})
	} else {
		for _, raw := range asSlice(syncResp["data"]) {
			m := asMap(raw)
			syncRows = append(syncRows, []string{
				formatVal(m["id"]),
				formatVal(m["operation"]),
				formatVal(m["trigger_source"]),
				formatVal(m["status"]),
			})
		}
	}
	fmt.Fprintln(deps.Stdout)
	return writeTable(deps.Stdout, []string{"SYNC ID", "OPERATION", "TRIGGER", "STATUS"}, syncRows)
}

func runBlueprintDestroy(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("blueprint destroy", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	destroyResources := fs.Bool("destroy-resources", false, "Trigger reverse-DAG teardown of managed resources")
	allowDestructive := fs.Bool("allow-destructive", false, "Confirm destructive teardown of stateful resources")
	wait := fs.Bool("wait", false, "Wait for reverse-DAG destroy sync to finish")

	pos, err := parseFlagsInterleaved(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: aether blueprint destroy <blueprint-id> [--destroy-resources] [--allow-destructive] [--wait]")
	}
	bpID := pos[0]
	if err := validateID("blueprint-id", bpID); err != nil {
		return err
	}

	q := url.Values{}
	if *destroyResources {
		q.Set("destroy_resources", "true")
	}
	if *allowDestructive {
		q.Set("allow_destructive", "true")
	}
	path := "/v1/compute/blueprints/" + url.PathEscape(bpID)
	if encoded := q.Encode(); encoded != "" {
		path += "?" + encoded
	}

	idem, err := cf.idempotencyKey(deps, "bp_del")
	if err != nil {
		return err
	}
	c, err := computeClient(fs, cf, deps, "compute:blueprints/*:delete")
	if err != nil {
		return err
	}
	var resp map[string]any
	if err := c.DoJSON(ctx, http.MethodDelete, path, idem, nil, &resp); err != nil {
		return err
	}

	if *destroyResources && *wait {
		syncID := formatVal(asMap(resp["data"])["id"])
		if syncID != "" && syncID != "-" {
			polled, err := pollBlueprintSync(ctx, c, bpID, syncID, deps.PollInterval, true)
			if err != nil {
				return err
			}
			resp = map[string]any{"data": polled, "deleted": true, "resources_destroyed": true}
		}
	}

	if *cf.JSON {
		return writeJSON(deps.Stdout, resp)
	}
	if *destroyResources {
		_, err = fmt.Fprintf(deps.Stdout, "Destroy triggered for blueprint %s\n", bpID)
		return err
	}
	_, err = fmt.Fprintf(deps.Stdout, "Detached blueprint %s (managed resources preserved)\n", bpID)
	return err
}

func asFloat(v any) float64 {
	switch n := v.(type) {
	case float64:
		return n
	case int:
		return float64(n)
	case int64:
		return float64(n)
	default:
		return 0
	}
}
