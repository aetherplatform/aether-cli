package cli

import (
	"context"
	"flag"
	"fmt"
	"net/http"
	"os"
	"runtime"
	"sort"
	"strings"

	"github.com/aetherplatform/aether-cli/internal/client"
	"github.com/aetherplatform/aether-cli/internal/config"
)

type doctorCheck struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}

type doctorReport struct {
	OK      bool          `json:"ok"`
	Profile string        `json:"profile"`
	APIURL  string        `json:"api_url"`
	AuthURL string        `json:"auth_url"`
	Checks  []doctorCheck `json:"checks"`
}

func runDoctor(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	offline := fs.Bool("offline", false, "Skip live Identity OIDC discovery check")
	if _, err := parseFlagsInterleaved(fs, args); err != nil {
		return err
	}

	report, err := evaluateDoctor(ctx, fs, cf, deps, *offline)
	if *cf.JSON {
		if writeErr := writeJSON(deps.Stdout, report); writeErr != nil {
			return writeErr
		}
		return err
	}

	rows := make([][]string, 0, len(report.Checks))
	for _, ch := range report.Checks {
		rows = append(rows, []string{strings.ToUpper(ch.Status), ch.Name, ch.Detail})
	}
	if _, printErr := fmt.Fprintf(deps.Stdout, "Profile: %s\nAPI:     %s\nAuth:    %s\n\n", report.Profile, report.APIURL, report.AuthURL); printErr != nil {
		return printErr
	}
	if printErr := writeTable(deps.Stdout, []string{"STATUS", "CHECK", "DETAIL"}, rows); printErr != nil {
		return printErr
	}
	return err
}

func evaluateDoctor(ctx context.Context, fs *flag.FlagSet, cf CommonFlags, deps Deps, offline bool) (doctorReport, error) {
	checks := make([]doctorCheck, 0, 4)
	cfgPath, pathErr := config.Path(deps.Getenv)

	cfg, cfgErr := config.Load(deps.Getenv)
	if cfgErr != nil {
		checks = append(checks, doctorCheck{
			Name:   "config",
			Status: "fail",
			Detail: fmt.Sprintf("unable to load config: %v", cfgErr),
		})
		return doctorReport{OK: false, Checks: checks}, &ExitError{
			Code:      ExitGeneral,
			ErrorCode: "config_error",
			Err:       cfgErr,
		}
	}

	if pathErr != nil {
		checks = append(checks, doctorCheck{Name: "config", Status: "warn", Detail: pathErr.Error()})
	} else if fi, statErr := os.Stat(cfgPath); statErr != nil {
		if os.IsNotExist(statErr) {
			checks = append(checks, doctorCheck{
				Name:   "config",
				Status: "pass",
				Detail: fmt.Sprintf("no config file yet at %s (using defaults/env)", cfgPath),
			})
		} else {
			checks = append(checks, doctorCheck{
				Name:   "config",
				Status: "warn",
				Detail: fmt.Sprintf("cannot stat %s: %v", cfgPath, statErr),
			})
		}
	} else if runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
		checks = append(checks, doctorCheck{
			Name:   "config",
			Status: "warn",
			Detail: fmt.Sprintf("%s has broad permissions (%o); recommend 0600", cfgPath, fi.Mode().Perm()),
		})
	} else {
		checks = append(checks, doctorCheck{
			Name:   "config",
			Status: "pass",
			Detail: fmt.Sprintf("loaded %s (%o)", cfgPath, fi.Mode().Perm()),
		})
	}

	profName, prof := cfg.Active(*cf.Profile)
	allowHTTP := prof.AllowInsecureHTTP
	if cf.flagWasSet(fs, "allow-insecure-http") {
		allowHTTP = *cf.AllowInsecureHTTP
	}

	apiURL := config.ResolvePlatformURL(prof, "", *cf.APIURL, deps.Getenv)
	authURL := config.ResolveAuthURL(prof, *cf.AuthURL, deps.Getenv)

	report := doctorReport{
		OK:      true,
		Profile: profName,
		APIURL:  apiURL,
		AuthURL: authURL,
	}

	var endpointErrors []string
	if _, err := client.ValidateBaseURL(apiURL, allowHTTP); err != nil {
		endpointErrors = append(endpointErrors, fmt.Sprintf("api_url: %v", err))
	}
	if _, err := client.ValidateBaseURL(authURL, allowHTTP); err != nil {
		endpointErrors = append(endpointErrors, fmt.Sprintf("auth_url: %v", err))
	}
	platKeys := make([]string, 0, len(prof.PlatformURLs))
	for k := range prof.PlatformURLs {
		platKeys = append(platKeys, k)
	}
	sort.Strings(platKeys)
	for _, k := range platKeys {
		u := strings.TrimSpace(prof.PlatformURLs[k])
		if u == "" {
			continue
		}
		if _, err := client.ValidateBaseURL(u, allowHTTP); err != nil {
			endpointErrors = append(endpointErrors, fmt.Sprintf("%s_url: %v", k, err))
		}
	}

	var firstFail error
	if len(endpointErrors) > 0 {
		report.OK = false
		detail := strings.Join(endpointErrors, "; ")
		checks = append(checks, doctorCheck{Name: "endpoints", Status: "fail", Detail: detail})
		firstFail = UsageError("invalid endpoint configuration: %s", detail)
	} else {
		checks = append(checks, doctorCheck{
			Name:   "endpoints",
			Status: "pass",
			Detail: fmt.Sprintf("validated api_url, auth_url, and %d platform override(s)", len(platKeys)),
		})
	}

	hasToken := strings.TrimSpace(*cf.Token) != "" ||
		strings.TrimSpace(deps.Getenv("AETHER_API_TOKEN")) != "" ||
		strings.TrimSpace(prof.Token) != ""
	clientID := strings.TrimSpace(*cf.ClientID)
	if clientID == "" {
		clientID = strings.TrimSpace(deps.Getenv("AETHER_CLIENT_ID"))
	}
	if clientID == "" {
		clientID = strings.TrimSpace(prof.ClientID)
	}
	hasSecret := *cf.ClientSecret != "" ||
		deps.Getenv("AETHER_CLIENT_SECRET") != "" ||
		prof.ClientSecret != ""

	switch {
	case hasToken:
		checks = append(checks, doctorCheck{
			Name:   "credentials",
			Status: "pass",
			Detail: "bearer token configured (value masked)",
		})
	case clientID != "" && hasSecret:
		checks = append(checks, doctorCheck{
			Name:   "credentials",
			Status: "pass",
			Detail: fmt.Sprintf("OAuth2 client credentials configured (client_id=%s, secret masked)", clientID),
		})
	case clientID != "" && !hasSecret:
		checks = append(checks, doctorCheck{
			Name:   "credentials",
			Status: "warn",
			Detail: fmt.Sprintf("client_id=%s set without client_secret", clientID),
		})
	default:
		checks = append(checks, doctorCheck{
			Name:   "credentials",
			Status: "warn",
			Detail: "no bearer token or client credentials configured (run `aether auth login`)",
		})
	}

	if offline {
		checks = append(checks, doctorCheck{
			Name:   "identity_discovery",
			Status: "pass",
			Detail: "skipped (--offline)",
		})
	} else if len(endpointErrors) > 0 {
		checks = append(checks, doctorCheck{
			Name:   "identity_discovery",
			Status: "fail",
			Detail: "skipped due to invalid endpoint configuration",
		})
	} else {
		c, _, err := buildPlatformClient(fs, cf, deps, "identity", "aether-identity", "", true)
		if err != nil {
			report.OK = false
			checks = append(checks, doctorCheck{
				Name:   "identity_discovery",
				Status: "fail",
				Detail: err.Error(),
			})
			if firstFail == nil {
				firstFail = err
			}
		} else {
			var disc map[string]any
			if err := c.DoJSON(ctx, http.MethodGet, "/.well-known/openid-configuration", "", nil, &disc); err != nil {
				report.OK = false
				checks = append(checks, doctorCheck{
					Name:   "identity_discovery",
					Status: "fail",
					Detail: fmt.Sprintf("OIDC discovery failed: %v", err),
				})
				if firstFail == nil {
					code := ExitCode(err)
					if code == ExitGeneral {
						code = ExitServer
					}
					firstFail = &ExitError{Code: code, ErrorCode: ErrorCode(err), Err: err}
				}
			} else {
				issuer := formatVal(disc["issuer"])
				tokenEP := formatVal(disc["token_endpoint"])
				if issuer == "-" || tokenEP == "-" {
					report.OK = false
					detail := fmt.Sprintf("discovery missing issuer (%s) or token_endpoint (%s)", issuer, tokenEP)
					checks = append(checks, doctorCheck{Name: "identity_discovery", Status: "fail", Detail: detail})
					if firstFail == nil {
						firstFail = &ExitError{Code: ExitServer, ErrorCode: "invalid_discovery", Err: fmt.Errorf("%s", detail)}
					}
				} else {
					checks = append(checks, doctorCheck{
						Name:   "identity_discovery",
						Status: "pass",
						Detail: fmt.Sprintf("issuer=%s", issuer),
					})
				}
			}
		}
	}

	report.Checks = checks
	return report, firstFail
}
