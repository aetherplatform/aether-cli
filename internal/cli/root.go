package cli

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"text/tabwriter"
	"time"
	"unicode"

	"github.com/aetherplatform/aether-cli/internal/client"
	"github.com/aetherplatform/aether-cli/internal/config"
)

var (
	Version   = "0.1.0-dev"
	Commit    = "none"
	BuildDate = "unknown"
)

type CommandRunner func(ctx context.Context, stdin io.Reader, stdout, stderr io.Writer, name string, args ...string) error

// Deps abstracts external IO so CLI commands are cleanly unit-testable.
type Deps struct {
	Getenv       func(string) string
	Stdin        io.Reader
	Stdout       io.Writer
	Stderr       io.Writer
	HTTPClient   *http.Client
	RunCmd       CommandRunner
	NewKey       func() (string, error)
	PollInterval time.Duration
}

// DefaultDeps wires standard OS dependencies.
func DefaultDeps() Deps {
	return Deps{
		Getenv:       os.Getenv,
		Stdin:        os.Stdin,
		Stdout:       os.Stdout,
		Stderr:       os.Stderr,
		HTTPClient:   client.DefaultHTTPClient(),
		PollInterval: 2 * time.Second,
		RunCmd: func(ctx context.Context, stdin io.Reader, stdout, stderr io.Writer, name string, args ...string) error {
			cmd := exec.CommandContext(ctx, name, args...)
			cmd.Stdin = stdin
			cmd.Stdout = stdout
			cmd.Stderr = stderr
			return cmd.Run()
		},
		NewKey: randomIdempotencyKey,
	}
}

// CommonFlags holds flags shared across all platform commands.
type CommonFlags struct {
	Profile           *string
	APIURL            *string
	AuthURL           *string
	Token             *string
	TokenStdin        *bool
	ClientID          *string
	ClientSecret      *string
	AllowInsecureHTTP *bool
	JSON              *bool
	IdempotencyKey    *string
}

func bindCommonFlags(fs *flag.FlagSet, deps Deps) CommonFlags {
	return CommonFlags{
		Profile:           fs.String("profile", "", "Named CLI profile (default: active profile)"),
		APIURL:            fs.String("api-url", "", "Override platform API base URL"),
		AuthURL:           fs.String("auth-url", "", "Override Identity auth URL"),
		Token:             fs.String("token", "", "Bearer access token"),
		TokenStdin:        fs.Bool("token-stdin", false, "Read bearer access token from stdin"),
		ClientID:          fs.String("client-id", "", "OAuth2 client ID (client_credentials)"),
		ClientSecret:      fs.String("client-secret", "", "OAuth2 client secret (client_credentials)"),
		AllowInsecureHTTP: fs.Bool("allow-insecure-http", false, "Allow plain HTTP for non-loopback endpoints"),
		JSON:              fs.Bool("json", false, "Print raw JSON response"),
		IdempotencyKey:    fs.String("idempotency-key", "", "Explicit Idempotency-Key header"),
	}
}

func (cf CommonFlags) flagWasSet(fs *flag.FlagSet, name string) bool {
	set := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == name {
			set = true
		}
	})
	return set
}

func (cf CommonFlags) idempotencyKey(deps Deps, prefix string) (string, error) {
	if cf.IdempotencyKey != nil {
		if v := strings.TrimSpace(*cf.IdempotencyKey); v != "" {
			return v, nil
		}
	}
	if deps.NewKey != nil {
		return deps.NewKey()
	}
	return client.AutoIdempotencyKey(prefix), nil
}

// Run dispatches top-level `aether` CLI commands.
func Run(ctx context.Context, args []string, deps Deps) error {
	if deps.Getenv == nil {
		deps.Getenv = os.Getenv
	}
	if deps.HTTPClient == nil {
		deps.HTTPClient = client.DefaultHTTPClient()
	}
	if deps.NewKey == nil {
		deps.NewKey = randomIdempotencyKey
	}
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		printRootUsage(deps.Stdout)
		return nil
	}
	if args[0] == "-v" || args[0] == "--version" || args[0] == "version" {
		if WantsJSON(args[1:]) {
			return writeJSON(deps.Stdout, map[string]any{
				"version":    Version,
				"commit":     Commit,
				"build_date": BuildDate,
			})
		}
		_, err := fmt.Fprintf(deps.Stdout, "aether %s\n", Version)
		return err
	}

	sub, rest := args[0], args[1:]
	var err error
	switch sub {
	case "auth":
		err = runAuth(ctx, rest, deps)
	case "config":
		err = runConfig(ctx, rest, deps)
	case "doctor":
		err = runDoctor(ctx, rest, deps)
	case "mcp":
		err = runMCP(ctx, rest, deps)
	case "compute":
		err = runCompute(ctx, rest, deps)
	case "blueprint", "blueprints":
		err = runBlueprint(ctx, rest, deps)
	case "db":
		err = runDB(ctx, rest, deps)
	case "backup", "backups":
		err = runBackup(ctx, rest, deps)
	case "kv":
		err = runKV(ctx, rest, deps)
	case "storage":
		err = runStorage(ctx, rest, deps)
	case "events":
		err = runEvents(ctx, rest, deps)
	case "webhooks":
		err = runWebhooks(ctx, rest, deps)
	case "notifications":
		err = runNotifications(ctx, rest, deps)
	case "lb":
		err = runLB(ctx, rest, deps)
	case "cdn":
		err = runCDN(ctx, rest, deps)
	case "gateway", "gw":
		err = runGateway(ctx, rest, deps)
	case "ai", "ai-gateway", "aig":
		err = runAI(ctx, rest, deps)
	case "domains", "domain":
		err = runDomains(ctx, rest, deps)
	case "workflows", "workflow", "wf":
		err = runWorkflows(ctx, rest, deps)
	case "sandboxes", "sandbox", "sbx":
		err = runSandboxes(ctx, rest, deps)
	case "secrets":
		err = runSecrets(ctx, rest, deps)
	case "obs", "observability":
		err = runObs(ctx, rest, deps)
	case "queues", "queue":
		err = runQueues(ctx, rest, deps)
	case "realtime", "rt":
		err = runRealtime(ctx, rest, deps)
	case "identity":
		err = runIdentity(ctx, rest, deps)
	case "api":
		err = runAPI(ctx, rest, deps)
	default:
		return fmt.Errorf("unknown command %q (run `aether help` for available commands)", sub)
	}
	if errors.Is(err, flag.ErrHelp) {
		return nil
	}
	return err
}

func printRootUsage(out io.Writer) {
	fmt.Fprintln(out, `aether — Unified CLI for the Aether Developer Cloud

Usage: aether <command> [subcommand] [flags]

Core:
  auth           login, logout, status, token (profile & OAuth2 credentials)
  config         profiles, use, show, set
  doctor         Verify config permissions, endpoints, credentials, and OIDC discovery
  mcp            init (remote config), doctor (verify remote MCP & OAuth DCR), url
  api            Raw authenticated HTTP request escape hatch
  version        Print CLI version

Platforms:
  compute        Services, deploys (--image|--source|--static), env, domains, bindings,
                 builds, static-releases, previews, git/ssh-keys, registry, logs, runs
  blueprint      Declarative aether.yaml IaC: validate, list, create, plan, apply, diff, status, destroy
  db             PostgreSQL instances, connections, branches, backups, replicas,
                 promote, databases, roles, extensions, search, logs, metrics
  backup         Unified backup policies, recovery points, legal holds, restores,
                 Restore Drills & RPO posture
  kv             Redis-compatible Valkey instances, connections, ACL users, metrics
  storage        Namespaces, usage, presigned upload/download, objects search/restore
  events         Read-only event catalog and JSON Schemas
  webhooks       Outbound subscriptions, deliveries/replay, inbound endpoints
  notifications  Templates, email domains, send-email, reputation, analytics, broadcasts, inbound
  lb             Load balancers, pools, targets, traffic splits, rules, health, domains
  cdn            CDN distributions, custom domains, cache rules, signing keys, purges, media policy
  gateway        API gateways, priority routes, traffic policies, hashed API keys, domains, audit logs
  ai             AI gateways, BYOK providers, fallback routes, virtual keys, cache purge, domains, audit logs
  domains        Custom wildcard & apex TLS certificates, DNS-01 verification, BYOC upload, inventory & attach
  secrets        Vaults, items, versions, reveal, export, config, flags, audit, and memory-only run
  obs            Logs, live tail, metrics, traces, external drains, alerts, incidents, silences
  queues         Work queues, delayed jobs, push delivery, leasing, and DLQ redrive
  workflows      Durable HTTP-step workflows, sleeps, signal events, sub-workflows, replay, and audit logs
  sandboxes      Ephemeral isolated sandboxes, templates, exec, workspace files, preview ports, and audit logs
  realtime       Namespaces, HS256 channel tokens, publish, presence, history, bridges & SSE subscribe
  identity       OIDC discovery, JWKS, userinfo

Global flags (accepted on commands):
  --profile <name>         Named CLI profile
  --api-url <url>          Override platform API URL
  --auth-url <url>         Override Identity auth URL
  --token <tok>            Bearer token (or --token-stdin / AETHER_API_TOKEN)
  --client-id <id>         OAuth2 client_credentials ID
  --client-secret <sec>    OAuth2 client_credentials secret
  --allow-insecure-http    Permit plain HTTP for non-loopback endpoints
  --json                   Output raw JSON
  --idempotency-key <key>  Explicit Idempotency-Key header

Environment:
  AETHER_API_URL           Default API base URL
  AETHER_AUTH_URL          Default Identity URL
  AETHER_API_TOKEN         Bearer token
  AETHER_CLIENT_ID         OAuth2 client ID
  AETHER_CLIENT_SECRET     OAuth2 client secret
  AETHER_<PLATFORM>_URL    Per-platform URL override (e.g. AETHER_DB_URL)
  AETHER_CONFIG_PATH       Override config file path (~/.config/aether/config.json)`)
}

// buildPlatformClient builds a configured client for one platform audience using precedence:
// flags > env > active profile > defaults.
func buildPlatformClient(fs *flag.FlagSet, cf CommonFlags, deps Deps, platform, audience, scopes string, useAuthBase bool) (*client.Client, *config.Profile, error) {
	cfg, err := config.Load(deps.Getenv)
	if err != nil {
		return nil, nil, err
	}
	_, prof := cfg.Active(*cf.Profile)

	allowHTTP := prof.AllowInsecureHTTP
	if cf.flagWasSet(fs, "allow-insecure-http") {
		allowHTTP = *cf.AllowInsecureHTTP
	}

	authURL := config.ResolveAuthURL(prof, *cf.AuthURL, deps.Getenv)
	baseURL := authURL
	if !useAuthBase {
		baseURL = config.ResolvePlatformURL(prof, platform, *cf.APIURL, deps.Getenv)
	}

	token := ""
	if *cf.TokenStdin {
		if cf.flagWasSet(fs, "token") {
			return nil, nil, errors.New("cannot specify both --token and --token-stdin")
		}
		tok, err := readSecretStdin(deps.Stdin, "--token-stdin")
		if err != nil {
			return nil, nil, err
		}
		token = tok
	} else if cf.flagWasSet(fs, "token") {
		token = strings.TrimSpace(*cf.Token)
	} else if v := strings.TrimSpace(deps.Getenv("AETHER_API_TOKEN")); v != "" {
		token = v
	} else {
		token = strings.TrimSpace(prof.Token)
	}

	clientID := strings.TrimSpace(*cf.ClientID)
	if clientID == "" {
		clientID = strings.TrimSpace(deps.Getenv("AETHER_CLIENT_ID"))
	}
	if clientID == "" {
		clientID = strings.TrimSpace(prof.ClientID)
	}
	clientSecret := *cf.ClientSecret
	if clientSecret == "" {
		clientSecret = deps.Getenv("AETHER_CLIENT_SECRET")
	}
	if clientSecret == "" {
		clientSecret = prof.ClientSecret
	}

	c, err := client.New(client.Client{
		BaseURL:           baseURL,
		AuthURL:           authURL,
		Token:             token,
		ClientID:          clientID,
		ClientSecret:      clientSecret,
		Audience:          audience,
		Scopes:            scopes,
		AllowInsecureHTTP: allowHTTP,
		HTTPClient:        deps.HTTPClient,
	})
	if err != nil {
		return nil, nil, err
	}
	return c, prof, nil
}

func readSecretStdin(in io.Reader, flagName string) (string, error) {
	if in == nil {
		return "", fmt.Errorf("%s requested but stdin is unavailable", flagName)
	}
	raw, err := io.ReadAll(io.LimitReader(in, 16*1024))
	if err != nil {
		return "", fmt.Errorf("read secret from stdin: %w", err)
	}
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return "", fmt.Errorf("empty value read from %s", flagName)
	}
	return trimmed, nil
}

func writeJSON(out io.Writer, v any) error {
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func writeTable(out io.Writer, headers []string, rows [][]string) error {
	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	if len(headers) > 0 {
		if _, err := fmt.Fprintln(tw, strings.Join(headers, "\t")); err != nil {
			return err
		}
	}
	for _, row := range rows {
		if _, err := fmt.Fprintln(tw, strings.Join(row, "\t")); err != nil {
			return err
		}
	}
	return tw.Flush()
}

func formatVal(v any) string {
	if v == nil {
		return "-"
	}
	switch t := v.(type) {
	case string:
		if strings.TrimSpace(t) == "" {
			return "-"
		}
		return t
	case float64:
		if t == float64(int64(t)) {
			return fmt.Sprintf("%d", int64(t))
		}
		return fmt.Sprintf("%g", t)
	case bool:
		return fmt.Sprintf("%t", t)
	default:
		b, err := json.Marshal(t)
		if err != nil {
			return fmt.Sprintf("%v", t)
		}
		return string(b)
	}
}

func asMap(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return map[string]any{}
}

func asSlice(v any) []any {
	if s, ok := v.([]any); ok {
		return s
	}
	return nil
}

func parseFlagsInterleaved(fs *flag.FlagSet, args []string) ([]string, error) {
	type boolFlagger interface {
		IsBoolFlag() bool
	}

	var flagArgs []string
	var positionals []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			positionals = append(positionals, args[i+1:]...)
			break
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			positionals = append(positionals, arg)
			continue
		}

		rawName := strings.TrimPrefix(arg, "--")
		if rawName == arg {
			rawName = strings.TrimPrefix(arg, "-")
		}
		name, _, hasEquals := strings.Cut(rawName, "=")
		if name == "" {
			return nil, fmt.Errorf("malformed flag: %s", arg)
		}
		if name == "h" || name == "help" {
			flagArgs = append(flagArgs, arg)
			continue
		}

		f := fs.Lookup(name)
		if f == nil {
			return nil, fmt.Errorf("unknown flag: %s", arg)
		}
		flagArgs = append(flagArgs, arg)
		if hasEquals {
			continue
		}
		if bf, ok := f.Value.(boolFlagger); ok && bf.IsBoolFlag() {
			continue
		}
		if i+1 >= len(args) {
			return nil, fmt.Errorf("flag needs an argument: %s", arg)
		}
		i++
		flagArgs = append(flagArgs, args[i])
	}
	if err := fs.Parse(flagArgs); err != nil {
		return nil, err
	}
	positionals = append(positionals, fs.Args()...)
	return positionals, nil
}

func hasWhitespaceOrControl(s string) bool {
	for _, r := range s {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return true
		}
	}
	return false
}

func validateID(label, id string) error {
	if id == "" || id == "." || id == ".." || strings.HasPrefix(id, "-") ||
		hasWhitespaceOrControl(id) || strings.ContainsAny(id, "/?#\\") || strings.Contains(id, "..") {
		return fmt.Errorf("invalid <%s> %q", label, id)
	}
	return nil
}

func validateSafeSegment(label, s string) error {
	if s == "" || s == "." || s == ".." || strings.HasPrefix(s, "-") {
		return fmt.Errorf("invalid %s %q", label, s)
	}
	for _, r := range s {
		valid := (r >= 'a' && r <= 'z') ||
			(r >= 'A' && r <= 'Z') ||
			(r >= '0' && r <= '9') ||
			r == '.' || r == '_' || r == '-'
		if !valid {
			return fmt.Errorf("invalid %s %q: disallowed character %q", label, s, r)
		}
	}
	return nil
}

func splitCSV(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func randomIdempotencyKey() (string, error) {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return "cli-" + hex.EncodeToString(buf[:]), nil
}
