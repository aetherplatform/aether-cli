package cli

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/aetherplatform/aether-cli/internal/client"
)

const sandboxesAudience = "aether-sandboxes"

func sandboxesClient(fs *flag.FlagSet, cf CommonFlags, deps Deps, scope string) (*client.Client, error) {
	c, _, err := buildPlatformClient(fs, cf, deps, "sandboxes", sandboxesAudience, scope, false)
	return c, err
}

func sandboxesIdemKey(cf CommonFlags) string {
	if k := idemKey(cf); k != "" {
		return k
	}
	buf := make([]byte, 8)
	_, _ = rand.Read(buf)
	return "cli_sbx_" + hex.EncodeToString(buf)
}

func sandboxesDo(ctx context.Context, c *client.Client, method, path, idem string, body any) ([]byte, error) {
	var out json.RawMessage
	if err := c.DoJSON(ctx, method, path, idem, body, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func splitDashDash(args []string) ([]string, []string) {
	for i, a := range args {
		if a == "--" {
			return args[:i], args[i+1:]
		}
	}
	return args, nil
}

func runSandboxes(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(deps.Stdout, `Usage: aether sandboxes <command> [flags]

Commands:
  templates    list | get <id> | create --slug S --image-ref REF [--description D] [--cpu N] [--memory N] [--disk N] [--isolation-tier gvisor|microvm] | delete <id>
  create       --template T [--cpu N] [--memory N] [--disk N] [--network-policy none|egress_allowlist|internet] [--egress-allowlist H]... [--ttl S] [--idle-timeout S] [--isolation-tier gvisor|microvm] [--env K=V]...
  list         [--status S] [--limit N]
  get          <sandbox-id>
  delete       <sandbox-id>
  extend       <sandbox-id> --seconds N
  pause        <sandbox-id>
  resume       <sandbox-id>
  exec         <sandbox-id> [--cwd /workspace] [--timeout-ms MS] [--env K=V]... -- <argv...>
  files        list <sandbox-id> [--path /workspace] | read <sandbox-id> --path P | write <sandbox-id> --path P (--content S | --file LOCAL) [--encoding utf8|base64]
  ports        expose <sandbox-id> --port N [--auth-mode token|public] | close <sandbox-id> <port>
  audit-logs   <sandbox-id> [--limit N]`)
		return nil
	}

	sub, rest := args[0], args[1:]
	switch sub {
	case "templates", "template":
		return runSandboxesTemplates(ctx, rest, deps)
	case "create":
		return runSandboxesCreate(ctx, rest, deps)
	case "list":
		return runSandboxesList(ctx, rest, deps)
	case "get":
		return runSandboxesSimpleID(ctx, rest, deps, http.MethodGet, "", "sandboxes:sandboxes/%s:read", "sandboxes get")
	case "delete":
		return runSandboxesSimpleID(ctx, rest, deps, http.MethodDelete, "", "sandboxes:sandboxes/%s:delete", "sandboxes delete")
	case "extend":
		return runSandboxesExtend(ctx, rest, deps)
	case "pause":
		return runSandboxesSimpleID(ctx, rest, deps, http.MethodPost, "/pause", "sandboxes:sandboxes/%s:manage", "sandboxes pause")
	case "resume":
		return runSandboxesSimpleID(ctx, rest, deps, http.MethodPost, "/resume", "sandboxes:sandboxes/%s:manage", "sandboxes resume")
	case "exec":
		return runSandboxesExec(ctx, rest, deps)
	case "files", "file":
		return runSandboxesFiles(ctx, rest, deps)
	case "ports", "port":
		return runSandboxesPorts(ctx, rest, deps)
	case "audit-logs", "audit":
		return runSandboxesAuditLogs(ctx, rest, deps)
	default:
		return fmt.Errorf("unknown sandboxes subcommand %q (run 'aether sandboxes --help')", sub)
	}
}

func runSandboxesSimpleID(ctx context.Context, args []string, deps Deps, method, suffix, scopeFmt, label string) error {
	fs := flag.NewFlagSet(label, flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	id, flagArgs := extractLeadingID(args)
	if err := fs.Parse(flagArgs); err != nil {
		return err
	}
	if id == "" && fs.NArg() > 0 {
		id = fs.Arg(0)
	}
	if id == "" {
		return fmt.Errorf("usage: aether %s <sandbox-id>", label)
	}
	c, err := sandboxesClient(fs, cf, deps, fmt.Sprintf(scopeFmt, id))
	if err != nil {
		return err
	}
	raw, err := sandboxesDo(ctx, c, method, "/v1/sandboxes/"+url.PathEscape(id)+suffix, idemKey(cf), nil)
	if err != nil {
		return err
	}
	return printRaw(deps, raw)
}

func runSandboxesTemplates(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: aether sandboxes templates <list|get|create|delete>")
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "list":
		fs := flag.NewFlagSet("sandboxes templates list", flag.ContinueOnError)
		fs.SetOutput(deps.Stderr)
		cf := bindCommonFlags(fs, deps)
		limit := fs.Int("limit", 50, "max items (1..100)")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		path := "/v1/sandboxes/templates"
		if *limit > 0 {
			path += "?limit=" + strconv.Itoa(*limit)
		}
		c, err := sandboxesClient(fs, cf, deps, "sandboxes:templates/*:read")
		if err != nil {
			return err
		}
		raw, err := sandboxesDo(ctx, c, http.MethodGet, path, "", nil)
		if err != nil {
			return err
		}
		return printRaw(deps, raw)

	case "get":
		fs := flag.NewFlagSet("sandboxes templates get", flag.ContinueOnError)
		fs.SetOutput(deps.Stderr)
		cf := bindCommonFlags(fs, deps)
		id, flagArgs := extractLeadingID(rest)
		if err := fs.Parse(flagArgs); err != nil {
			return err
		}
		if id == "" && fs.NArg() > 0 {
			id = fs.Arg(0)
		}
		if id == "" {
			return fmt.Errorf("usage: aether sandboxes templates get <template-id>")
		}
		c, err := sandboxesClient(fs, cf, deps, fmt.Sprintf("sandboxes:templates/%s:read", id))
		if err != nil {
			return err
		}
		raw, err := sandboxesDo(ctx, c, http.MethodGet, "/v1/sandboxes/templates/"+url.PathEscape(id), "", nil)
		if err != nil {
			return err
		}
		return printRaw(deps, raw)

	case "create":
		fs := flag.NewFlagSet("sandboxes templates create", flag.ContinueOnError)
		fs.SetOutput(deps.Stderr)
		cf := bindCommonFlags(fs, deps)
		slug := fs.String("slug", "", "template slug")
		imageRef := fs.String("image-ref", "", "digest-pinned image reference under registry.useaether.co")
		desc := fs.String("description", "", "optional description")
		cpu := fs.Int("cpu", 1000, "default_cpu_millis (500|1000|2000|4000)")
		mem := fs.Int("memory", 1024, "default_memory_mib (512|1024|2048|4096|8192)")
		disk := fs.Int("disk", 4096, "default_disk_mib (1024..20480)")
		tier := fs.String("isolation-tier", "gvisor", "isolation tier (gvisor|microvm)")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if strings.TrimSpace(*slug) == "" || strings.TrimSpace(*imageRef) == "" {
			return fmt.Errorf("sandboxes templates create requires --slug and --image-ref")
		}
		body := map[string]any{
			"slug":               strings.TrimSpace(*slug),
			"image_ref":          strings.TrimSpace(*imageRef),
			"default_cpu_millis": *cpu,
			"default_memory_mib": *mem,
			"default_disk_mib":   *disk,
			"isolation_tier":     *tier,
		}
		if *desc != "" {
			body["description"] = *desc
		}
		c, err := sandboxesClient(fs, cf, deps, "sandboxes:templates/*:write")
		if err != nil {
			return err
		}
		raw, err := sandboxesDo(ctx, c, http.MethodPost, "/v1/sandboxes/templates", sandboxesIdemKey(cf), body)
		if err != nil {
			return err
		}
		return printRaw(deps, raw)

	case "delete":
		fs := flag.NewFlagSet("sandboxes templates delete", flag.ContinueOnError)
		fs.SetOutput(deps.Stderr)
		cf := bindCommonFlags(fs, deps)
		id, flagArgs := extractLeadingID(rest)
		if err := fs.Parse(flagArgs); err != nil {
			return err
		}
		if id == "" && fs.NArg() > 0 {
			id = fs.Arg(0)
		}
		if id == "" {
			return fmt.Errorf("usage: aether sandboxes templates delete <template-id>")
		}
		c, err := sandboxesClient(fs, cf, deps, fmt.Sprintf("sandboxes:templates/%s:delete", id))
		if err != nil {
			return err
		}
		raw, err := sandboxesDo(ctx, c, http.MethodDelete, "/v1/sandboxes/templates/"+url.PathEscape(id), idemKey(cf), nil)
		if err != nil {
			return err
		}
		return printRaw(deps, raw)

	default:
		return fmt.Errorf("unknown templates subcommand %q", sub)
	}
}

func runSandboxesCreate(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("sandboxes create", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	tmpl := fs.String("template", "", "curated slug or custom template id/slug")
	cpu := fs.Int("cpu", 0, "cpu_millis (500|1000|2000|4000)")
	mem := fs.Int("memory", 0, "memory_mib (512|1024|2048|4096|8192)")
	disk := fs.Int("disk", 0, "disk_mib (1024..20480)")
	tier := fs.String("isolation-tier", "", "isolation tier (gvisor|microvm)")
	netPolicy := fs.String("network-policy", "", "network policy (none|egress_allowlist|internet)")
	ttl := fs.Int("ttl", 0, "ttl_seconds (60..86400)")
	idle := fs.Int("idle-timeout", 0, "idle_timeout_seconds (60..7200)")
	var allowlist stringListFlag
	fs.Var(&allowlist, "egress-allowlist", "allowed FQDN or public CIDR (repeatable)")
	envSecrets := kvFlag{}
	fs.Var(envSecrets, "env", "secret env var KEY=VALUE (repeatable)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*tmpl) == "" {
		return fmt.Errorf("sandboxes create requires --template")
	}
	body := map[string]any{
		"template": strings.TrimSpace(*tmpl),
	}
	if *cpu > 0 {
		body["cpu_millis"] = *cpu
	}
	if *mem > 0 {
		body["memory_mib"] = *mem
	}
	if *disk > 0 {
		body["disk_mib"] = *disk
	}
	if *tier != "" {
		body["isolation_tier"] = *tier
	}
	if *netPolicy != "" {
		body["network_policy"] = *netPolicy
	}
	if len(allowlist) > 0 {
		body["egress_allowlist"] = []string(allowlist)
	}
	if *ttl > 0 {
		body["ttl_seconds"] = *ttl
	}
	if *idle > 0 {
		body["idle_timeout_seconds"] = *idle
	}
	if len(envSecrets) > 0 {
		body["env_secrets"] = map[string]string(envSecrets)
	}
	c, err := sandboxesClient(fs, cf, deps, "sandboxes:sandboxes/*:write")
	if err != nil {
		return err
	}
	raw, err := sandboxesDo(ctx, c, http.MethodPost, "/v1/sandboxes", sandboxesIdemKey(cf), body)
	if err != nil {
		return err
	}
	return printRaw(deps, raw)
}

func runSandboxesList(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("sandboxes list", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	status := fs.String("status", "", "filter by status")
	limit := fs.Int("limit", 50, "max items (1..100)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	q := url.Values{}
	if *status != "" {
		q.Set("status", *status)
	}
	if *limit > 0 {
		q.Set("limit", strconv.Itoa(*limit))
	}
	path := "/v1/sandboxes"
	if enc := q.Encode(); enc != "" {
		path += "?" + enc
	}
	c, err := sandboxesClient(fs, cf, deps, "sandboxes:sandboxes/*:read")
	if err != nil {
		return err
	}
	raw, err := sandboxesDo(ctx, c, http.MethodGet, path, "", nil)
	if err != nil {
		return err
	}
	return printRaw(deps, raw)
}

func runSandboxesExtend(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("sandboxes extend", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	seconds := fs.Int("seconds", 0, "extend_seconds (60..86400)")
	id, flagArgs := extractLeadingID(args)
	if err := fs.Parse(flagArgs); err != nil {
		return err
	}
	if id == "" && fs.NArg() > 0 {
		id = fs.Arg(0)
	}
	if id == "" || *seconds <= 0 {
		return fmt.Errorf("usage: aether sandboxes extend <sandbox-id> --seconds <n>")
	}
	c, err := sandboxesClient(fs, cf, deps, fmt.Sprintf("sandboxes:sandboxes/%s:manage", id))
	if err != nil {
		return err
	}
	raw, err := sandboxesDo(ctx, c, http.MethodPost, "/v1/sandboxes/"+url.PathEscape(id)+"/extend", idemKey(cf), map[string]any{
		"extend_seconds": *seconds,
	})
	if err != nil {
		return err
	}
	return printRaw(deps, raw)
}

func runSandboxesExec(ctx context.Context, args []string, deps Deps) error {
	flagPart, argv := splitDashDash(args)
	fs := flag.NewFlagSet("sandboxes exec", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	cwd := fs.String("cwd", "/workspace", "working directory inside /workspace")
	timeoutMs := fs.Int("timeout-ms", 30000, "timeout in ms (100..300000)")
	env := kvFlag{}
	fs.Var(env, "env", "env var KEY=VALUE (repeatable)")
	id, flagArgs := extractLeadingID(flagPart)
	if err := fs.Parse(flagArgs); err != nil {
		return err
	}
	if id == "" && fs.NArg() > 0 {
		id = fs.Arg(0)
		if len(argv) == 0 && fs.NArg() > 1 {
			argv = fs.Args()[1:]
		}
	} else if len(argv) == 0 && fs.NArg() > 0 {
		argv = fs.Args()
	}
	if id == "" || len(argv) == 0 {
		return fmt.Errorf("usage: aether sandboxes exec <sandbox-id> [flags] -- <argv...>")
	}
	body := map[string]any{
		"argv":       argv,
		"cwd":        *cwd,
		"timeout_ms": *timeoutMs,
	}
	if len(env) > 0 {
		body["env"] = map[string]string(env)
	}
	c, err := sandboxesClient(fs, cf, deps, "sandboxes:exec/*:write")
	if err != nil {
		return err
	}
	raw, err := sandboxesDo(ctx, c, http.MethodPost, "/v1/sandboxes/"+url.PathEscape(id)+"/exec", "", body)
	if err != nil {
		return err
	}
	return printRaw(deps, raw)
}

func runSandboxesFiles(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: aether sandboxes files <list|read|write>")
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "list":
		fs := flag.NewFlagSet("sandboxes files list", flag.ContinueOnError)
		fs.SetOutput(deps.Stderr)
		cf := bindCommonFlags(fs, deps)
		dirPath := fs.String("path", "/workspace", "directory path inside /workspace")
		id, flagArgs := extractLeadingID(rest)
		if err := fs.Parse(flagArgs); err != nil {
			return err
		}
		if id == "" && fs.NArg() > 0 {
			id = fs.Arg(0)
		}
		if id == "" {
			return fmt.Errorf("usage: aether sandboxes files list <sandbox-id> [--path /workspace]")
		}
		q := url.Values{"path": {*dirPath}}
		c, err := sandboxesClient(fs, cf, deps, "sandboxes:files/*:read")
		if err != nil {
			return err
		}
		raw, err := sandboxesDo(ctx, c, http.MethodGet, "/v1/sandboxes/"+url.PathEscape(id)+"/files/list?"+q.Encode(), "", nil)
		if err != nil {
			return err
		}
		return printRaw(deps, raw)

	case "read":
		fs := flag.NewFlagSet("sandboxes files read", flag.ContinueOnError)
		fs.SetOutput(deps.Stderr)
		cf := bindCommonFlags(fs, deps)
		filePath := fs.String("path", "", "file path inside /workspace")
		id, flagArgs := extractLeadingID(rest)
		if err := fs.Parse(flagArgs); err != nil {
			return err
		}
		if id == "" && fs.NArg() > 0 {
			id = fs.Arg(0)
		}
		if id == "" || strings.TrimSpace(*filePath) == "" {
			return fmt.Errorf("usage: aether sandboxes files read <sandbox-id> --path <path>")
		}
		q := url.Values{"path": {strings.TrimSpace(*filePath)}}
		c, err := sandboxesClient(fs, cf, deps, "sandboxes:files/*:read")
		if err != nil {
			return err
		}
		raw, err := sandboxesDo(ctx, c, http.MethodGet, "/v1/sandboxes/"+url.PathEscape(id)+"/files?"+q.Encode(), "", nil)
		if err != nil {
			return err
		}
		return printRaw(deps, raw)

	case "write":
		fs := flag.NewFlagSet("sandboxes files write", flag.ContinueOnError)
		fs.SetOutput(deps.Stderr)
		cf := bindCommonFlags(fs, deps)
		filePath := fs.String("path", "", "target path inside /workspace")
		content := fs.String("content", "", "inline file content")
		localFile := fs.String("file", "", "read content from local file (sent base64)")
		encoding := fs.String("encoding", "utf8", "content encoding (utf8|base64)")
		id, flagArgs := extractLeadingID(rest)
		if err := fs.Parse(flagArgs); err != nil {
			return err
		}
		if id == "" && fs.NArg() > 0 {
			id = fs.Arg(0)
		}
		if id == "" || strings.TrimSpace(*filePath) == "" {
			return fmt.Errorf("usage: aether sandboxes files write <sandbox-id> --path <path> (--content S | --file LOCAL)")
		}
		payload := *content
		enc := *encoding
		if *localFile != "" {
			data, err := os.ReadFile(*localFile)
			if err != nil {
				return fmt.Errorf("read local file %s: %w", *localFile, err)
			}
			payload = base64.StdEncoding.EncodeToString(data)
			enc = "base64"
		}
		c, err := sandboxesClient(fs, cf, deps, "sandboxes:files/*:write")
		if err != nil {
			return err
		}
		raw, err := sandboxesDo(ctx, c, http.MethodPut, "/v1/sandboxes/"+url.PathEscape(id)+"/files", "", map[string]any{
			"path":     strings.TrimSpace(*filePath),
			"content":  payload,
			"encoding": enc,
		})
		if err != nil {
			return err
		}
		return printRaw(deps, raw)

	default:
		return fmt.Errorf("unknown files subcommand %q", sub)
	}
}

func runSandboxesPorts(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: aether sandboxes ports <expose|close>")
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "expose":
		fs := flag.NewFlagSet("sandboxes ports expose", flag.ContinueOnError)
		fs.SetOutput(deps.Stderr)
		cf := bindCommonFlags(fs, deps)
		port := fs.Int("port", 0, "port to expose (1024..65535, != 49983)")
		authMode := fs.String("auth-mode", "token", "preview auth mode (token|public)")
		id, flagArgs := extractLeadingID(rest)
		if err := fs.Parse(flagArgs); err != nil {
			return err
		}
		if id == "" && fs.NArg() > 0 {
			id = fs.Arg(0)
		}
		if id == "" || *port <= 0 {
			return fmt.Errorf("usage: aether sandboxes ports expose <sandbox-id> --port <n>")
		}
		c, err := sandboxesClient(fs, cf, deps, "sandboxes:ports/*:write")
		if err != nil {
			return err
		}
		raw, err := sandboxesDo(ctx, c, http.MethodPost, "/v1/sandboxes/"+url.PathEscape(id)+"/ports", idemKey(cf), map[string]any{
			"port":      *port,
			"auth_mode": *authMode,
		})
		if err != nil {
			return err
		}
		return printRaw(deps, raw)

	case "close":
		fs := flag.NewFlagSet("sandboxes ports close", flag.ContinueOnError)
		fs.SetOutput(deps.Stderr)
		cf := bindCommonFlags(fs, deps)
		id, afterID := extractLeadingID(rest)
		portStr, flagArgs := extractLeadingID(afterID)
		if err := fs.Parse(flagArgs); err != nil {
			return err
		}
		if id == "" && fs.NArg() > 0 {
			id = fs.Arg(0)
		}
		if portStr == "" && fs.NArg() > 1 {
			portStr = fs.Arg(1)
		}
		port, err := strconv.Atoi(portStr)
		if id == "" || err != nil || port <= 0 {
			return fmt.Errorf("usage: aether sandboxes ports close <sandbox-id> <port>")
		}
		c, err := sandboxesClient(fs, cf, deps, "sandboxes:ports/*:delete")
		if err != nil {
			return err
		}
		raw, err := sandboxesDo(ctx, c, http.MethodDelete, fmt.Sprintf("/v1/sandboxes/%s/ports/%d", url.PathEscape(id), port), idemKey(cf), nil)
		if err != nil {
			return err
		}
		return printRaw(deps, raw)

	default:
		return fmt.Errorf("unknown ports subcommand %q", sub)
	}
}

func runSandboxesAuditLogs(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("sandboxes audit-logs", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	limit := fs.Int("limit", 50, "max items (1..100)")
	id, flagArgs := extractLeadingID(args)
	if err := fs.Parse(flagArgs); err != nil {
		return err
	}
	if id == "" && fs.NArg() > 0 {
		id = fs.Arg(0)
	}
	if id == "" {
		return fmt.Errorf("usage: aether sandboxes audit-logs <sandbox-id> [--limit N]")
	}
	path := "/v1/sandboxes/" + url.PathEscape(id) + "/audit-logs"
	if *limit > 0 {
		path += "?limit=" + strconv.Itoa(*limit)
	}
	c, err := sandboxesClient(fs, cf, deps, fmt.Sprintf("sandboxes:sandboxes/%s:read", id))
	if err != nil {
		return err
	}
	raw, err := sandboxesDo(ctx, c, http.MethodGet, path, "", nil)
	if err != nil {
		return err
	}
	return printRaw(deps, raw)
}
