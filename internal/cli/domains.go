package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/aetherplatform/aether-cli/internal/client"
)

const (
	domainsAudience = "aether-lb"
	maxByocPemBytes = 65536
)

func domainsClient(fs *flag.FlagSet, cf CommonFlags, deps Deps, scope string) (*client.Client, error) {
	c, _, err := buildPlatformClient(fs, cf, deps, "domains", domainsAudience, scope, false)
	return c, err
}

func runDomains(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(deps.Stdout, `Usage: aether domains <command> [flags]

Commands:
  certs <subcommand>    list, get, create, update, delete, orders, chain, verify-dcv, renew, upload
  inventory             List unified domain & TLS coverage across LB, CDN, API Gateway, and AI Gateway
  attach                Attach or detach a TLS certificate on an edge domain (--domain-id ...)
  verify-dcv <id>       Shortcut for: aether domains certs verify-dcv <id>
  renew <id>            Shortcut for: aether domains certs renew <id>
  upload                Shortcut for: aether domains certs upload`)
		return nil
	}

	sub, rest := args[0], args[1:]
	switch sub {
	case "certs", "cert", "certificates":
		return runDomainsCerts(ctx, rest, deps)
	case "inventory":
		return runDomainsInventory(ctx, rest, deps)
	case "attach":
		return runDomainsAttach(ctx, rest, deps)
	case "verify-dcv", "renew", "upload":
		return runDomainsCerts(ctx, append([]string{sub}, rest...), deps)
	default:
		return fmt.Errorf("unknown domains subcommand %q", sub)
	}
}

func runDomainsCerts(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(deps.Stdout, `Usage: aether domains certs <command> [flags]

Commands:
  list [--status S] [--limit N]
  get <cert-id>
  create --base-domain <domain> [--wildcard] [--include-apex] [--challenge-mode cname_delegated|manual_txt] [--label L] [--auto-renew=true|false]
  update <cert-id> [--label L|null] [--auto-renew=true|false]
  delete <cert-id> [--force] [--revoke-at-ca]
  orders <cert-id> [--limit N]
  chain <cert-id> [--out <file>]
  verify-dcv <cert-id>
  renew <cert-id>
  upload --leaf <path> --key <path> [--chain <path>] [--label L]`)
		return nil
	}

	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("domains certs "+sub, flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)

	switch sub {
	case "list":
		status := fs.String("status", "", "Filter by status (pending_dcv|issuing|active|failed|expired|revoked)")
		limit := fs.Int("limit", 0, "Maximum number of certificates (1..100)")
		if _, err := parseFlagsInterleaved(fs, rest); err != nil {
			return err
		}
		q := url.Values{}
		if v := strings.TrimSpace(*status); v != "" {
			q.Set("status", v)
		}
		if *limit > 0 {
			q.Set("limit", strconv.Itoa(*limit))
		}
		path := "/v1/domains/certificates"
		if enc := q.Encode(); enc != "" {
			path += "?" + enc
		}
		c, err := domainsClient(fs, cf, deps, "domains:certificates/*:read")
		if err != nil {
			return err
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
				formatVal(m["base_domain"]),
				formatVal(m["source_kind"]),
				formatVal(m["is_wildcard"]),
				formatVal(m["status"]),
				formatVal(m["auto_renew"]),
				formatVal(m["not_after"]),
			})
		}
		return writeTable(deps.Stdout, []string{"ID", "BASE DOMAIN", "SOURCE", "WILDCARD", "STATUS", "AUTO RENEW", "NOT AFTER"}, rows)

	case "get":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return errors.New("usage: aether domains certs get <cert-id>")
		}
		if err := validateID("cert-id", pos[0]); err != nil {
			return err
		}
		c, err := domainsClient(fs, cf, deps, "domains:certificates/"+pos[0]+":read")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodGet, "/v1/domains/certificates/"+url.PathEscape(pos[0]), "", nil, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		cert := asMap(resp["data"])
		if len(cert) == 0 {
			cert = resp
		}
		return printTlsCertificateDetail(deps, cert)

	case "create":
		baseDomain := fs.String("base-domain", "", "Single base domain (required, e.g. customer.com)")
		isWildcard := fs.Bool("wildcard", false, "Request a single-label wildcard certificate (*.base-domain)")
		includeApex := fs.Bool("include-apex", false, "Include apex base-domain alongside wildcard")
		challengeMode := fs.String("challenge-mode", "cname_delegated", "DNS-01 mode: cname_delegated or manual_txt")
		label := fs.String("label", "", "Optional display label")
		autoRenew := fs.Bool("auto-renew", true, "Automatically renew 30 days before expiry")
		if _, err := parseFlagsInterleaved(fs, rest); err != nil {
			return err
		}
		if strings.TrimSpace(*baseDomain) == "" {
			return errors.New("--base-domain is required")
		}
		body := map[string]any{
			"base_domain":    strings.TrimSpace(*baseDomain),
			"is_wildcard":    *isWildcard,
			"include_apex":   *includeApex,
			"challenge_mode": strings.TrimSpace(*challengeMode),
			"auto_renew":     *autoRenew,
		}
		if cf.flagWasSet(fs, "label") {
			v := strings.TrimSpace(*label)
			if v == "" || strings.EqualFold(v, "null") {
				body["label"] = nil
			} else {
				body["label"] = v
			}
		}
		idemKey, err := cf.idempotencyKey(deps, "domains-cert-create")
		if err != nil {
			return err
		}
		c, err := domainsClient(fs, cf, deps, "domains:certificates/*:write")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPost, "/v1/domains/certificates", idemKey, body, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		cert := asMap(resp["data"])
		if len(cert) == 0 {
			cert = resp
		}
		return printTlsCertificateDetail(deps, cert)

	case "update":
		label := fs.String("label", "", "Display label (or null to clear)")
		autoRenew := fs.Bool("auto-renew", true, "Enable or disable automatic 30-day renewal")
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return errors.New("usage: aether domains certs update <cert-id> [--label L|null] [--auto-renew=true|false]")
		}
		if err := validateID("cert-id", pos[0]); err != nil {
			return err
		}
		body := map[string]any{}
		if cf.flagWasSet(fs, "label") {
			v := strings.TrimSpace(*label)
			if v == "" || strings.EqualFold(v, "null") {
				body["label"] = nil
			} else {
				body["label"] = v
			}
		}
		if cf.flagWasSet(fs, "auto-renew") {
			body["auto_renew"] = *autoRenew
		}
		if len(body) == 0 {
			return errors.New("specify at least one of --label or --auto-renew")
		}
		c, err := domainsClient(fs, cf, deps, "domains:certificates/"+pos[0]+":write")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPatch, "/v1/domains/certificates/"+url.PathEscape(pos[0]), "", body, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		cert := asMap(resp["data"])
		if len(cert) == 0 {
			cert = resp
		}
		return printTlsCertificateDetail(deps, cert)

	case "delete":
		force := fs.Bool("force", false, "Detach attached edge domains before revoking")
		revokeAtCA := fs.Bool("revoke-at-ca", false, "Also perform best-effort RFC 8555 revocation at the issuing CA")
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return errors.New("usage: aether domains certs delete <cert-id> [--force] [--revoke-at-ca]")
		}
		if err := validateID("cert-id", pos[0]); err != nil {
			return err
		}
		q := url.Values{}
		if *force {
			q.Set("force", "true")
		}
		if *revokeAtCA {
			q.Set("revoke_at_ca", "true")
		}
		path := "/v1/domains/certificates/" + url.PathEscape(pos[0])
		if enc := q.Encode(); enc != "" {
			path += "?" + enc
		}
		idemKey := ""
		if cf.IdempotencyKey != nil {
			idemKey = strings.TrimSpace(*cf.IdempotencyKey)
		}
		c, err := domainsClient(fs, cf, deps, "domains:certificates/"+pos[0]+":delete")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodDelete, path, idemKey, nil, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		return writeTable(deps.Stdout, []string{"FIELD", "VALUE"}, [][]string{
			{"certificate_id", formatVal(resp["certificate_id"])},
			{"deleted", formatVal(resp["deleted"])},
			{"status", formatVal(resp["status"])},
			{"ca_revoked", formatVal(resp["ca_revoked"])},
		})

	case "orders":
		limit := fs.Int("limit", 0, "Maximum number of ACME orders (1..50)")
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return errors.New("usage: aether domains certs orders <cert-id> [--limit N]")
		}
		if err := validateID("cert-id", pos[0]); err != nil {
			return err
		}
		path := "/v1/domains/certificates/" + url.PathEscape(pos[0]) + "/orders"
		if *limit > 0 {
			path += "?limit=" + strconv.Itoa(*limit)
		}
		c, err := domainsClient(fs, cf, deps, "domains:certificates/"+pos[0]+":read")
		if err != nil {
			return err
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
				formatVal(m["status"]),
				formatVal(m["attempt_count"]),
				formatVal(m["next_attempt_at"]),
				formatVal(m["last_error_code"]),
				formatVal(m["updated_at"]),
			})
		}
		return writeTable(deps.Stdout, []string{"ORDER ID", "STATUS", "ATTEMPTS", "NEXT ATTEMPT", "ERROR CODE", "UPDATED AT"}, rows)

	case "chain":
		outPath := fs.String("out", "", "Write public leaf+chain PEM to file instead of stdout")
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return errors.New("usage: aether domains certs chain <cert-id> [--out <file>]")
		}
		if err := validateID("cert-id", pos[0]); err != nil {
			return err
		}
		c, err := domainsClient(fs, cf, deps, "domains:certificates/"+pos[0]+":read")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodGet, "/v1/domains/certificates/"+url.PathEscape(pos[0])+"/chain", "", nil, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		fullChain := formatVal(resp["leaf_pem"])
		if ch := strings.TrimSpace(formatVal(resp["chain_pem"])); ch != "" && ch != "-" {
			if !strings.HasSuffix(fullChain, "\n") {
				fullChain += "\n"
			}
			fullChain += ch + "\n"
		}
		if strings.TrimSpace(*outPath) != "" {
			if err := os.WriteFile(strings.TrimSpace(*outPath), []byte(fullChain), 0o644); err != nil {
				return fmt.Errorf("write chain file %s: %w", *outPath, err)
			}
			fmt.Fprintf(deps.Stdout, "Wrote public certificate chain for %s to %s\n", pos[0], strings.TrimSpace(*outPath))
			return nil
		}
		_, err = fmt.Fprint(deps.Stdout, fullChain)
		return err

	case "verify-dcv":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return errors.New("usage: aether domains certs verify-dcv <cert-id>")
		}
		if err := validateID("cert-id", pos[0]); err != nil {
			return err
		}
		c, err := domainsClient(fs, cf, deps, "domains:certificates/"+pos[0]+":write")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPost, "/v1/domains/certificates/"+url.PathEscape(pos[0])+"/verify-dcv", "", nil, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		cert := asMap(resp["certificate"])
		order := asMap(resp["order"])
		return writeTable(deps.Stdout, []string{"FIELD", "VALUE"}, [][]string{
			{"certificate_id", formatVal(cert["id"])},
			{"certificate_status", formatVal(cert["status"])},
			{"dcv_ready", formatVal(resp["dcv_ready"])},
			{"caa_ok", formatVal(resp["caa_ok"])},
			{"order_id", formatVal(order["id"])},
			{"order_status", formatVal(order["status"])},
			{"detail", formatVal(resp["detail"])},
		})

	case "renew":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return errors.New("usage: aether domains certs renew <cert-id>")
		}
		if err := validateID("cert-id", pos[0]); err != nil {
			return err
		}
		idemKey := ""
		if cf.IdempotencyKey != nil {
			idemKey = strings.TrimSpace(*cf.IdempotencyKey)
		}
		c, err := domainsClient(fs, cf, deps, "domains:certificates/"+pos[0]+":write")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPost, "/v1/domains/certificates/"+url.PathEscape(pos[0])+"/renew", idemKey, nil, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		order := asMap(resp["data"])
		if len(order) == 0 {
			order = resp
		}
		return writeTable(deps.Stdout, []string{"FIELD", "VALUE"}, [][]string{
			{"order_id", formatVal(order["id"])},
			{"certificate_id", formatVal(order["certificate_id"])},
			{"status", formatVal(order["status"])},
			{"attempt_count", formatVal(order["attempt_count"])},
		})

	case "upload":
		leafPath := fs.String("leaf", "", "Path to leaf certificate PEM file (required)")
		chainPath := fs.String("chain", "", "Optional path to intermediate chain PEM file")
		keyPath := fs.String("key", "", "Path to private key PEM file (required; never echoed)")
		label := fs.String("label", "", "Optional display label")
		if _, err := parseFlagsInterleaved(fs, rest); err != nil {
			return err
		}
		if strings.TrimSpace(*leafPath) == "" || strings.TrimSpace(*keyPath) == "" {
			return errors.New("--leaf and --key are required")
		}
		leafBytes, err := os.ReadFile(strings.TrimSpace(*leafPath))
		if err != nil {
			return fmt.Errorf("read --leaf file: %w", err)
		}
		keyBytes, err := os.ReadFile(strings.TrimSpace(*keyPath))
		if err != nil {
			return fmt.Errorf("read --key file: %w", err)
		}
		var chainBytes []byte
		if strings.TrimSpace(*chainPath) != "" {
			chainBytes, err = os.ReadFile(strings.TrimSpace(*chainPath))
			if err != nil {
				return fmt.Errorf("read --chain file: %w", err)
			}
		}
		totalBytes := len(leafBytes) + len(chainBytes) + len(keyBytes)
		if totalBytes > maxByocPemBytes {
			return fmt.Errorf("total PEM size %d bytes exceeds %d byte limit", totalBytes, maxByocPemBytes)
		}
		body := map[string]any{
			"leaf_pem":        string(leafBytes),
			"chain_pem":       string(chainBytes),
			"private_key_pem": string(keyBytes),
		}
		if cf.flagWasSet(fs, "label") {
			v := strings.TrimSpace(*label)
			if v == "" || strings.EqualFold(v, "null") {
				body["label"] = nil
			} else {
				body["label"] = v
			}
		}
		idemKey, err := cf.idempotencyKey(deps, "domains-cert-upload")
		if err != nil {
			return err
		}
		c, err := domainsClient(fs, cf, deps, "domains:certificates/*:write")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPost, "/v1/domains/certificates/upload", idemKey, body, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		cert := asMap(resp["data"])
		if len(cert) == 0 {
			cert = resp
		}
		return printTlsCertificateDetail(deps, cert)

	default:
		return fmt.Errorf("unknown domains certs subcommand %q", sub)
	}
}

func runDomainsInventory(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("domains inventory", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	ownerKind := fs.String("owner-kind", "", "Filter by owner_kind (load_balancer|cdn|api_gateway|ai_gateway)")
	tlsStatus := fs.String("tls-status", "", "Filter by tls_status (covered|expiring_soon|unprotected|pending_dcv|suspended)")
	if _, err := parseFlagsInterleaved(fs, args); err != nil {
		return err
	}
	q := url.Values{}
	if v := strings.TrimSpace(*ownerKind); v != "" {
		q.Set("owner_kind", v)
	}
	if v := strings.TrimSpace(*tlsStatus); v != "" {
		q.Set("tls_status", v)
	}
	path := "/v1/domains/inventory"
	if enc := q.Encode(); enc != "" {
		path += "?" + enc
	}
	c, err := domainsClient(fs, cf, deps, "domains:inventory/*:read")
	if err != nil {
		return err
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
		matched := asMap(m["matched_certificate"])
		certID := formatVal(m["certificate_id"])
		if certID == "-" && len(matched) > 0 {
			certID = formatVal(matched["id"]) + " (auto)"
		}
		rows = append(rows, []string{
			formatVal(m["domain_id"]),
			formatVal(m["hostname"]),
			formatVal(m["owner_kind"]),
			formatVal(m["owner_id"]),
			formatVal(m["verification_status"]),
			formatVal(m["tls_status"]),
			certID,
		})
	}
	return writeTable(deps.Stdout, []string{"DOMAIN ID", "HOSTNAME", "OWNER KIND", "OWNER ID", "DOMAIN STATUS", "TLS STATUS", "CERTIFICATE"}, rows)
}

func runDomainsAttach(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("domains attach", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	domainID := fs.String("domain-id", "", "Edge domain ID (required)")
	certID := fs.String("certificate-id", "", "TLS certificate ID to attach")
	detach := fs.Bool("detach", false, "Detach any explicitly attached certificate (sets certificate_id to null)")
	if _, err := parseFlagsInterleaved(fs, args); err != nil {
		return err
	}
	if strings.TrimSpace(*domainID) == "" {
		return errors.New("--domain-id is required")
	}
	if *detach && strings.TrimSpace(*certID) != "" {
		return errors.New("cannot specify both --certificate-id and --detach")
	}
	if !*detach && strings.TrimSpace(*certID) == "" {
		return errors.New("specify either --certificate-id <cert_id> or --detach")
	}
	var target any
	if !*detach {
		target = strings.TrimSpace(*certID)
	}
	body := map[string]any{
		"domain_id":      strings.TrimSpace(*domainID),
		"certificate_id": target,
	}
	idemKey := ""
	if cf.IdempotencyKey != nil {
		idemKey = strings.TrimSpace(*cf.IdempotencyKey)
	}
	c, err := domainsClient(fs, cf, deps, "domains:certificates/*:write")
	if err != nil {
		return err
	}
	var resp map[string]any
	if err := c.DoJSON(ctx, http.MethodPost, "/v1/domains/attach-certificate", idemKey, body, &resp); err != nil {
		return err
	}
	if *cf.JSON {
		return writeJSON(deps.Stdout, resp)
	}
	item := asMap(resp["data"])
	if len(item) == 0 {
		item = resp
	}
	return writeTable(deps.Stdout, []string{"FIELD", "VALUE"}, [][]string{
		{"domain_id", formatVal(item["domain_id"])},
		{"hostname", formatVal(item["hostname"])},
		{"owner_kind", formatVal(item["owner_kind"])},
		{"certificate_id", formatVal(item["certificate_id"])},
		{"tls_status", formatVal(item["tls_status"])},
	})
}

func printTlsCertificateDetail(deps Deps, cert map[string]any) error {
	sans := []string{}
	for _, s := range asSlice(cert["sans"]) {
		sans = append(sans, formatVal(s))
	}
	rows := [][]string{
		{"id", formatVal(cert["id"])},
		{"base_domain", formatVal(cert["base_domain"])},
		{"sans", strings.Join(sans, ", ")},
		{"source_kind", formatVal(cert["source_kind"])},
		{"is_wildcard", formatVal(cert["is_wildcard"])},
		{"include_apex", formatVal(cert["include_apex"])},
		{"challenge_mode", formatVal(cert["challenge_mode"])},
		{"status", formatVal(cert["status"])},
		{"auto_renew", formatVal(cert["auto_renew"])},
		{"label", formatVal(cert["label"])},
		{"fingerprint_sha256", formatVal(cert["fingerprint_sha256"])},
		{"issuer_cn", formatVal(cert["issuer_cn"])},
		{"not_after", formatVal(cert["not_after"])},
	}
	if err := writeTable(deps.Stdout, []string{"FIELD", "VALUE"}, rows); err != nil {
		return err
	}
	cnameName := strings.TrimSpace(formatVal(cert["dcv_cname_name"]))
	cnameTarget := strings.TrimSpace(formatVal(cert["dcv_cname_target"]))
	if formatVal(cert["challenge_mode"]) == "cname_delegated" && cnameName != "-" && cnameTarget != "-" {
		fmt.Fprintf(deps.Stdout, "\nDNS-01 CNAME delegation:\n  %s  CNAME  %s\n", cnameName, cnameTarget)
	}
	txtRecords := asSlice(cert["dcv_txt_records"])
	if len(txtRecords) > 0 && formatVal(cert["challenge_mode"]) == "manual_txt" {
		fmt.Fprintln(deps.Stdout, "\nDNS-01 TXT records:")
		for _, rec := range txtRecords {
			m := asMap(rec)
			fmt.Fprintf(deps.Stdout, "  %s  TXT  %s\n", formatVal(m["fqdn"]), formatVal(m["txt_value"]))
		}
	}
	return nil
}
