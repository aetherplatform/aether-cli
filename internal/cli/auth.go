package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"sort"
	"strings"

	"github.com/aetherplatform/aether-cli/internal/client"
	"github.com/aetherplatform/aether-cli/internal/config"
)

func runAuth(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(deps.Stdout, `Usage: aether auth <command> [flags]

Commands:
  login    Save endpoint & credential settings into a CLI profile
  logout   Remove saved credentials from a CLI profile
  status   Show active profile and optionally verify auth (--verify)
  token    Exchange OAuth2 client_credentials for a scoped single-audience JWT`)
		return nil
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "login":
		return runAuthLogin(rest, deps)
	case "logout":
		return runAuthLogout(rest, deps)
	case "status":
		return runAuthStatus(ctx, rest, deps)
	case "token":
		return runAuthToken(ctx, rest, deps)
	default:
		return fmt.Errorf("unknown auth subcommand %q (expected login, logout, status, token)", sub)
	}
}

func runAuthLogin(args []string, deps Deps) error {
	fs := flag.NewFlagSet("auth login", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	sandbox := fs.Bool("sandbox", false, "Use Aether Sandbox endpoints (api-sandbox / auth-sandbox)")
	secretStdin := fs.Bool("client-secret-stdin", false, "Read OAuth2 client secret from stdin")
	region := fs.String("region", "", "Default region slug (e.g. eu-north-1)")
	computeURL := fs.String("compute-url", "", "Override Compute API URL for this profile")
	dbURL := fs.String("db-url", "", "Override DB API URL for this profile")
	kvURL := fs.String("kv-url", "", "Override KV API URL for this profile")
	storageURL := fs.String("storage-url", "", "Override Storage API URL for this profile")
	eventsURL := fs.String("events-url", "", "Override Events API URL for this profile")
	webhooksURL := fs.String("webhooks-url", "", "Override Webhooks API URL for this profile")
	notificationsURL := fs.String("notifications-url", "", "Override Notifications API URL for this profile")
	setActive := fs.Bool("use", true, "Set this profile as active")

	if _, err := parseFlagsInterleaved(fs, args); err != nil {
		return err
	}

	cfg, err := config.Load(deps.Getenv)
	if err != nil {
		return err
	}
	profName, prof := cfg.GetOrCreateProfile(*cf.Profile)

	if *sandbox {
		prof.APIURL = config.SandboxAPIURL
		prof.AuthURL = config.SandboxAuthURL
	}
	allowHTTP := prof.AllowInsecureHTTP
	if cf.flagWasSet(fs, "allow-insecure-http") {
		allowHTTP = *cf.AllowInsecureHTTP
		prof.AllowInsecureHTTP = allowHTTP
	}

	if cf.flagWasSet(fs, "api-url") {
		validated, err := client.ValidateBaseURL(*cf.APIURL, allowHTTP)
		if err != nil {
			return err
		}
		prof.APIURL = validated
	}
	if cf.flagWasSet(fs, "auth-url") {
		validated, err := client.ValidateBaseURL(*cf.AuthURL, allowHTTP)
		if err != nil {
			return err
		}
		prof.AuthURL = validated
	}

	overrides := map[string]*string{
		"compute":       computeURL,
		"db":            dbURL,
		"kv":            kvURL,
		"storage":       storageURL,
		"events":        eventsURL,
		"webhooks":      webhooksURL,
		"notifications": notificationsURL,
	}
	for plat, ptr := range overrides {
		flagName := plat + "-url"
		if cf.flagWasSet(fs, flagName) {
			if strings.TrimSpace(*ptr) == "" {
				delete(prof.PlatformURLs, plat)
			} else {
				validated, err := client.ValidateBaseURL(*ptr, allowHTTP)
				if err != nil {
					return fmt.Errorf("--%s: %w", flagName, err)
				}
				prof.PlatformURLs[plat] = validated
			}
		}
	}

	if *cf.TokenStdin {
		tok, err := readSecretStdin(deps.Stdin, "--token-stdin")
		if err != nil {
			return err
		}
		prof.Token = tok
	} else if cf.flagWasSet(fs, "token") {
		prof.Token = strings.TrimSpace(*cf.Token)
	}

	if cf.flagWasSet(fs, "client-id") {
		prof.ClientID = strings.TrimSpace(*cf.ClientID)
	}
	if *secretStdin {
		sec, err := readSecretStdin(deps.Stdin, "--client-secret-stdin")
		if err != nil {
			return err
		}
		prof.ClientSecret = sec
	} else if cf.flagWasSet(fs, "client-secret") {
		prof.ClientSecret = *cf.ClientSecret
	}
	if cf.flagWasSet(fs, "region") {
		prof.DefaultRegion = strings.TrimSpace(*region)
	}
	if *setActive {
		cfg.ActiveProfile = profName
	}

	if err := config.Save(cfg, deps.Getenv); err != nil {
		return err
	}
	p, _ := config.Path(deps.Getenv)
	if *cf.JSON {
		return writeJSON(deps.Stdout, map[string]any{
			"profile":        profName,
			"config_path":    p,
			"api_url":        prof.APIURL,
			"auth_url":       prof.AuthURL,
			"default_region": prof.DefaultRegion,
			"has_token":      prof.Token != "",
			"client_id":      prof.ClientID,
			"platform_urls":  prof.PlatformURLs,
			"active":         *setActive,
		})
	}
	_, err = fmt.Fprintf(deps.Stdout, "Saved profile %q to %s (api=%s, auth=%s)\n",
		profName, p, prof.APIURL, prof.AuthURL)
	return err
}

func runAuthLogout(args []string, deps Deps) error {
	fs := flag.NewFlagSet("auth logout", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	if _, err := parseFlagsInterleaved(fs, args); err != nil {
		return err
	}
	cfg, err := config.Load(deps.Getenv)
	if err != nil {
		return err
	}
	name, prof := cfg.GetOrCreateProfile(*cf.Profile)
	prof.Token = ""
	prof.ClientID = ""
	prof.ClientSecret = ""
	if err := config.Save(cfg, deps.Getenv); err != nil {
		return err
	}
	if *cf.JSON {
		return writeJSON(deps.Stdout, map[string]any{
			"profile": name,
			"cleared": true,
		})
	}
	_, err = fmt.Fprintf(deps.Stdout, "Cleared credentials from profile %q\n", name)
	return err
}

func runAuthStatus(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("auth status", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	verify := fs.Bool("verify", false, "Fetch OIDC discovery from AuthURL to confirm connectivity")
	if _, err := parseFlagsInterleaved(fs, args); err != nil {
		return err
	}
	cfg, err := config.Load(deps.Getenv)
	if err != nil {
		return err
	}
	name, prof := cfg.Active(*cf.Profile)
	apiURL := config.ResolvePlatformURL(prof, "", *cf.APIURL, deps.Getenv)
	authURL := config.ResolveAuthURL(prof, *cf.AuthURL, deps.Getenv)
	cfgPath, _ := config.Path(deps.Getenv)

	info := map[string]any{
		"profile":        name,
		"config_path":    cfgPath,
		"api_url":        apiURL,
		"auth_url":       authURL,
		"default_region": prof.DefaultRegion,
		"has_token":      prof.Token != "" || deps.Getenv("AETHER_API_TOKEN") != "",
		"client_id":      prof.ClientID,
		"platform_urls":  prof.PlatformURLs,
	}

	if *verify {
		c, _, err := buildPlatformClient(fs, cf, deps, "identity", "aether-identity", "", true)
		if err != nil {
			return err
		}
		var disc map[string]any
		if err := c.DoJSON(ctx, http.MethodGet, "/.well-known/openid-configuration", "", nil, &disc); err != nil {
			return fmt.Errorf("verify identity discovery: %w", err)
		}
		info["issuer"] = disc["issuer"]
		info["verified"] = true
	}

	if *cf.JSON {
		return writeJSON(deps.Stdout, info)
	}
	_, err = fmt.Fprintf(deps.Stdout, "Profile: %s\nConfig:  %s\nAPI:     %s\nAuth:    %s\nToken:   %s\nClient:  %s\n",
		name, cfgPath, apiURL, authURL, maskPresent(prof.Token), nonEmpty(prof.ClientID, "(none)"))
	if err != nil {
		return err
	}
	if issuer, ok := info["issuer"].(string); ok && issuer != "" {
		_, err = fmt.Fprintf(deps.Stdout, "Issuer:  %s (verified)\n", issuer)
	}
	return err
}

func runAuthToken(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("auth token", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	audience := fs.String("audience", "", "Target single-audience value (e.g. aether-compute)")
	scope := fs.String("scope", "", "Space-separated capability scopes")
	if _, err := parseFlagsInterleaved(fs, args); err != nil {
		return err
	}
	if strings.TrimSpace(*audience) == "" {
		return errors.New("auth token requires --audience (e.g. aether-compute)")
	}
	c, _, err := buildPlatformClient(fs, cf, deps, "identity", strings.TrimSpace(*audience), strings.TrimSpace(*scope), true)
	if err != nil {
		return err
	}
	tok, err := c.ExchangeClientCredentials(ctx, strings.TrimSpace(*audience), strings.TrimSpace(*scope))
	if err != nil {
		return err
	}
	if *cf.JSON {
		return writeJSON(deps.Stdout, tok)
	}
	_, err = fmt.Fprintln(deps.Stdout, tok.AccessToken)
	return err
}

func runConfig(ctx context.Context, args []string, deps Deps) error {
	_ = ctx
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(deps.Stdout, `Usage: aether config <command> [flags]

Commands:
  profiles             List configured profiles
  use <name>           Switch the active profile
  show                 Print active profile (secrets masked)
  set <key> <value>    Update a profile setting (api_url, auth_url, default_region, <platform>_url)`)
		return nil
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "profiles":
		fs := flag.NewFlagSet("config profiles", flag.ContinueOnError)
		fs.SetOutput(deps.Stderr)
		cf := bindCommonFlags(fs, deps)
		if _, err := parseFlagsInterleaved(fs, rest); err != nil {
			return err
		}
		cfg, err := config.Load(deps.Getenv)
		if err != nil {
			return err
		}
		names := make([]string, 0, len(cfg.Profiles))
		for k := range cfg.Profiles {
			names = append(names, k)
		}
		sort.Strings(names)
		if *cf.JSON {
			items := make([]map[string]any, 0, len(names))
			for _, n := range names {
				p := cfg.Profiles[n]
				items = append(items, map[string]any{
					"profile":  n,
					"active":   n == cfg.ActiveProfile,
					"api_url":  nonEmpty(p.APIURL, config.DefaultAPIURL),
					"auth_url": nonEmpty(p.AuthURL, config.DefaultAuthURL),
				})
			}
			return writeJSON(deps.Stdout, items)
		}
		rows := make([][]string, 0, len(names))
		for _, n := range names {
			active := ""
			if n == cfg.ActiveProfile {
				active = "*"
			}
			p := cfg.Profiles[n]
			rows = append(rows, []string{active, n, nonEmpty(p.APIURL, config.DefaultAPIURL), nonEmpty(p.AuthURL, config.DefaultAuthURL)})
		}
		return writeTable(deps.Stdout, []string{"ACTIVE", "PROFILE", "API_URL", "AUTH_URL"}, rows)

	case "use":
		fs := flag.NewFlagSet("config use", flag.ContinueOnError)
		fs.SetOutput(deps.Stderr)
		cf := bindCommonFlags(fs, deps)
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return errors.New("usage: aether config use <profile-name>")
		}
		cfg, err := config.Load(deps.Getenv)
		if err != nil {
			return err
		}
		name, _ := cfg.GetOrCreateProfile(pos[0])
		cfg.ActiveProfile = name
		if err := config.Save(cfg, deps.Getenv); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, map[string]any{"active_profile": name})
		}
		_, err = fmt.Fprintf(deps.Stdout, "Switched active profile to %q\n", name)
		return err

	case "show":
		fs := flag.NewFlagSet("config show", flag.ContinueOnError)
		fs.SetOutput(deps.Stderr)
		cf := bindCommonFlags(fs, deps)
		if _, err := parseFlagsInterleaved(fs, rest); err != nil {
			return err
		}
		cfg, err := config.Load(deps.Getenv)
		if err != nil {
			return err
		}
		name, prof := cfg.Active(*cf.Profile)
		masked := map[string]any{
			"profile":             name,
			"api_url":             prof.APIURL,
			"auth_url":            prof.AuthURL,
			"default_region":      prof.DefaultRegion,
			"allow_insecure_http": prof.AllowInsecureHTTP,
			"token":               config.MaskSecret(prof.Token),
			"client_id":           prof.ClientID,
			"client_secret":       config.MaskSecret(prof.ClientSecret),
			"platform_urls":       prof.PlatformURLs,
		}
		return writeJSON(deps.Stdout, masked)

	case "set":
		fs := flag.NewFlagSet("config set", flag.ContinueOnError)
		fs.SetOutput(deps.Stderr)
		cf := bindCommonFlags(fs, deps)
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 2 {
			return errors.New("usage: aether config set <key> <value>")
		}
		cfg, err := config.Load(deps.Getenv)
		if err != nil {
			return err
		}
		name, prof := cfg.GetOrCreateProfile(*cf.Profile)
		if err := config.SetProfileField(prof, pos[0], pos[1]); err != nil {
			return err
		}
		if err := config.Save(cfg, deps.Getenv); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, map[string]any{
				"profile": name,
				"key":     pos[0],
				"updated": true,
			})
		}
		_, err = fmt.Fprintf(deps.Stdout, "Updated %s on profile %q\n", pos[0], name)
		return err

	default:
		return fmt.Errorf("unknown config subcommand %q (expected profiles, use, show, set)", sub)
	}
}

func maskPresent(s string) string {
	if strings.TrimSpace(s) == "" {
		return "(none)"
	}
	return config.MaskSecret(s)
}

func nonEmpty(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return v
}
