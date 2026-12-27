package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"strings"
)

type multiHeaderFlag []string

func (m *multiHeaderFlag) String() string { return strings.Join(*m, ",") }
func (m *multiHeaderFlag) Set(v string) error {
	*m = append(*m, v)
	return nil
}

func runIdentity(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(deps.Stdout, `Usage: aether identity <command> [flags]

Commands:
  discovery   Fetch /.well-known/openid-configuration
  jwks        Fetch /.well-known/jwks.json
  userinfo    Fetch /oauth/userinfo using the current bearer token`)
		return nil
	}
	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("identity "+sub, flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	if _, err := parseFlagsInterleaved(fs, rest); err != nil {
		return err
	}

	var path string
	switch sub {
	case "discovery":
		path = "/.well-known/openid-configuration"
	case "jwks":
		path = "/.well-known/jwks.json"
	case "userinfo":
		path = "/oauth/userinfo"
	default:
		return fmt.Errorf("unknown identity subcommand %q (expected discovery, jwks, userinfo)", sub)
	}

	c, _, err := buildPlatformClient(fs, cf, deps, "identity", "aether-identity", "", true)
	if err != nil {
		return err
	}
	var resp map[string]any
	if err := c.DoJSON(ctx, http.MethodGet, path, "", nil, &resp); err != nil {
		return err
	}
	return writeJSON(deps.Stdout, resp)
}

func runAPI(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("api", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	platform := fs.String("platform", "", "Target platform URL/audience key (compute, db, kv, storage, events, webhooks, notifications, identity)")
	data := fs.String("data", "", "Raw JSON request body")
	scope := fs.String("scope", "", "Optional space-separated OAuth2 scopes for client_credentials")
	var hdrs multiHeaderFlag
	fs.Var(&hdrs, "header", "Extra HTTP header 'Key: Value' (repeatable)")

	pos, err := parseFlagsInterleaved(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 2 {
		return errors.New("usage: aether api <METHOD> <PATH> [--platform <p>] [--data <json>] [--header k:v]")
	}
	method := strings.ToUpper(strings.TrimSpace(pos[0]))
	path := strings.TrimSpace(pos[1])
	if !strings.HasPrefix(path, "/") {
		return fmt.Errorf("invalid path %q (must start with /)", path)
	}

	plat := strings.ToLower(strings.TrimSpace(*platform))
	useAuth := plat == "identity"
	aud := ""
	if plat != "" {
		aud = "aether-" + plat
	}
	c, _, err := buildPlatformClient(fs, cf, deps, plat, aud, strings.TrimSpace(*scope), useAuth)
	if err != nil {
		return err
	}

	headers := map[string]string{}
	for _, raw := range hdrs {
		k, v, ok := strings.Cut(raw, ":")
		if !ok || strings.TrimSpace(k) == "" {
			return fmt.Errorf("invalid --header %q (expected 'Key: Value')", raw)
		}
		headers[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}

	var body any
	if strings.TrimSpace(*data) != "" {
		if !json.Valid([]byte(*data)) {
			return errors.New("--data must be valid JSON")
		}
		body = json.RawMessage(*data)
	}

	idem := ""
	if method == http.MethodPost || method == http.MethodPut || method == http.MethodPatch || method == http.MethodDelete {
		idem, _ = cf.idempotencyKey(deps, "api")
	}

	raw, err := c.DoRaw(ctx, method, path, idem, headers, body)
	if err != nil {
		return err
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	var pretty bytes.Buffer
	if json.Indent(&pretty, raw, "", "  ") == nil {
		_, err = fmt.Fprintln(deps.Stdout, pretty.String())
		return err
	}
	_, err = fmt.Fprintln(deps.Stdout, string(raw))
	return err
}
