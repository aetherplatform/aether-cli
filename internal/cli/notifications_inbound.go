package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

const (
	inboundEmailReadCap   = "notifications:email-inbound/*:read"
	inboundEmailManageCap = "notifications:email-inbound/*:manage"
)

func runNotificationsInbound(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(deps.Stdout, `Usage: aether notifications inbound <command> [flags]

Commands:
  domains     enable <id>, verify <id>, disable <id>, sandbox [--slug <s>]
  routes      list, get <id>, create, update <id>, delete <id>, rotate-secret <id>, resume <id>
  messages    list, get <id>, body <id> --part <text|html>, attachment-download <msg-id> <att-id>
  deliveries  list, replay <id>`)
		return nil
	}

	sub, rest := args[0], args[1:]
	switch sub {
	case "domains":
		return runInboundDomains(ctx, rest, deps)
	case "routes":
		return runInboundRoutes(ctx, rest, deps)
	case "messages":
		return runInboundMessages(ctx, rest, deps)
	case "deliveries":
		return runInboundDeliveries(ctx, rest, deps)
	default:
		return fmt.Errorf("unknown notifications inbound subcommand %q", sub)
	}
}

func runInboundDomains(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 {
		return errors.New("usage: aether notifications inbound domains <enable|verify|disable|sandbox>")
	}
	action, rest := args[0], args[1:]
	fs := flag.NewFlagSet("notifications inbound domains "+action, flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)

	switch action {
	case "sandbox":
		slug := fs.String("slug", "", "Optional hostname slug for in-<slug>-<hash4>.useaether.run")
		if _, err := parseFlagsInterleaved(fs, rest); err != nil {
			return err
		}
		c, _, err := buildPlatformClient(fs, cf, deps, "notifications", notificationsAudience, inboundEmailManageCap, false)
		if err != nil {
			return err
		}
		body := map[string]any{}
		if strings.TrimSpace(*slug) != "" {
			body["slug"] = strings.TrimSpace(*slug)
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPost, "/v1/notifications/email/inbound/domains/sandbox", "", body, &resp); err != nil {
			return err
		}
		return writeJSON(deps.Stdout, resp)

	case "enable", "verify", "disable":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 || validateID("domain-id", pos[0]) != nil {
			return fmt.Errorf("inbound domains %s requires <domain-id>", action)
		}
		c, _, err := buildPlatformClient(fs, cf, deps, "notifications", notificationsAudience, inboundEmailManageCap, false)
		if err != nil {
			return err
		}
		var resp map[string]any
		path := "/v1/notifications/email/inbound/domains/" + url.PathEscape(pos[0]) + "/" + action
		if err := c.DoJSON(ctx, http.MethodPost, path, "", struct{}{}, &resp); err != nil {
			return err
		}
		return writeJSON(deps.Stdout, resp)

	default:
		return fmt.Errorf("unknown inbound domains subcommand %q", action)
	}
}

func runInboundRoutes(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 {
		return errors.New("usage: aether notifications inbound routes <list|get|create|update|delete|rotate-secret|resume>")
	}
	action, rest := args[0], args[1:]
	fs := flag.NewFlagSet("notifications inbound routes "+action, flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)

	switch action {
	case "list":
		domainID := fs.String("domain-id", "", "Filter by domain ID")
		status := fs.String("status", "", "Filter by route status")
		if _, err := parseFlagsInterleaved(fs, rest); err != nil {
			return err
		}
		c, _, err := buildPlatformClient(fs, cf, deps, "notifications", notificationsAudience, inboundEmailReadCap, false)
		if err != nil {
			return err
		}
		q := url.Values{}
		if *domainID != "" {
			q.Set("domain_id", *domainID)
		}
		if *status != "" {
			q.Set("status", *status)
		}
		path := "/v1/notifications/email/inbound/routes"
		if len(q) > 0 {
			path += "?" + q.Encode()
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodGet, path, "", nil, &resp); err != nil {
			return err
		}
		return writeJSON(deps.Stdout, resp)

	case "get":
		return runSingleGet(ctx, fs, cf, rest, deps, "notifications", notificationsAudience, inboundEmailReadCap, "route-id", "/v1/notifications/email/inbound/routes/")

	case "create":
		domainID := fs.String("domain-id", "", "Inbound domain ID")
		name := fs.String("name", "", "Route name")
		priority := fs.Int("priority", 10, "Rule priority (1..1000)")
		matcherType := fs.String("matcher", "catch_all", "Matcher type (exact|prefix|catch_all)")
		matchValue := fs.String("match-value", "", "Local-part match value (for exact/prefix)")
		actionType := fs.String("action", "store_only", "Action type (webhook|event|store_only|reject)")
		webhookURL := fs.String("webhook-url", "", "HTTPS webhook target URL (for action=webhook)")
		waitScan := fs.Bool("wait-for-scan", false, "Defer webhook dispatch up to 30s for attachment scans")
		if _, err := parseFlagsInterleaved(fs, rest); err != nil {
			return err
		}
		if strings.TrimSpace(*domainID) == "" || strings.TrimSpace(*name) == "" {
			return errors.New("inbound routes create requires --domain-id and --name")
		}
		c, _, err := buildPlatformClient(fs, cf, deps, "notifications", notificationsAudience, inboundEmailManageCap, false)
		if err != nil {
			return err
		}
		body := map[string]any{
			"domain_id":                strings.TrimSpace(*domainID),
			"name":                     strings.TrimSpace(*name),
			"priority":                 *priority,
			"matcher_type":             strings.TrimSpace(*matcherType),
			"action_type":              strings.TrimSpace(*actionType),
			"wait_for_attachment_scan": *waitScan,
		}
		if strings.TrimSpace(*matchValue) != "" {
			body["match_value"] = strings.TrimSpace(*matchValue)
		}
		if strings.TrimSpace(*webhookURL) != "" {
			body["webhook_url"] = strings.TrimSpace(*webhookURL)
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPost, "/v1/notifications/email/inbound/routes", "", body, &resp); err != nil {
			return err
		}
		return writeJSON(deps.Stdout, resp)

	case "update":
		name := fs.String("name", "", "Updated route name")
		priority := fs.Int("priority", 0, "Updated priority (1..1000)")
		webhookURL := fs.String("webhook-url", "", "Updated HTTPS webhook URL")
		status := fs.String("status", "", "Updated status (active|paused)")
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 || validateID("route-id", pos[0]) != nil {
			return errors.New("inbound routes update requires <route-id>")
		}
		c, _, err := buildPlatformClient(fs, cf, deps, "notifications", notificationsAudience, inboundEmailManageCap, false)
		if err != nil {
			return err
		}
		body := map[string]any{}
		if *name != "" {
			body["name"] = *name
		}
		if *priority > 0 {
			body["priority"] = *priority
		}
		if *webhookURL != "" {
			body["webhook_url"] = *webhookURL
		}
		if *status != "" {
			body["status"] = *status
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPatch, "/v1/notifications/email/inbound/routes/"+url.PathEscape(pos[0]), "", body, &resp); err != nil {
			return err
		}
		return writeJSON(deps.Stdout, resp)

	case "delete":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 || validateID("route-id", pos[0]) != nil {
			return errors.New("inbound routes delete requires <route-id>")
		}
		c, _, err := buildPlatformClient(fs, cf, deps, "notifications", notificationsAudience, inboundEmailManageCap, false)
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodDelete, "/v1/notifications/email/inbound/routes/"+url.PathEscape(pos[0]), "", nil, &resp); err != nil {
			return err
		}
		return writeJSON(deps.Stdout, resp)

	case "rotate-secret", "resume":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 || validateID("route-id", pos[0]) != nil {
			return fmt.Errorf("inbound routes %s requires <route-id>", action)
		}
		c, _, err := buildPlatformClient(fs, cf, deps, "notifications", notificationsAudience, inboundEmailManageCap, false)
		if err != nil {
			return err
		}
		var resp map[string]any
		path := "/v1/notifications/email/inbound/routes/" + url.PathEscape(pos[0]) + "/" + action
		if err := c.DoJSON(ctx, http.MethodPost, path, "", struct{}{}, &resp); err != nil {
			return err
		}
		return writeJSON(deps.Stdout, resp)

	default:
		return fmt.Errorf("unknown inbound routes subcommand %q", action)
	}
}

func runInboundMessages(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 {
		return errors.New("usage: aether notifications inbound messages <list|get|body|attachment-download>")
	}
	action, rest := args[0], args[1:]
	fs := flag.NewFlagSet("notifications inbound messages "+action, flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)

	switch action {
	case "list":
		domainID := fs.String("domain-id", "", "Filter by domain ID")
		status := fs.String("status", "", "Filter by status")
		recipient := fs.String("recipient", "", "Filter by envelope recipient")
		if _, err := parseFlagsInterleaved(fs, rest); err != nil {
			return err
		}
		c, _, err := buildPlatformClient(fs, cf, deps, "notifications", notificationsAudience, inboundEmailReadCap, false)
		if err != nil {
			return err
		}
		q := url.Values{}
		if *domainID != "" {
			q.Set("domain_id", *domainID)
		}
		if *status != "" {
			q.Set("status", *status)
		}
		if *recipient != "" {
			q.Set("envelope_recipient", *recipient)
		}
		path := "/v1/notifications/email/inbound/messages"
		if len(q) > 0 {
			path += "?" + q.Encode()
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodGet, path, "", nil, &resp); err != nil {
			return err
		}
		return writeJSON(deps.Stdout, resp)

	case "get":
		return runSingleGet(ctx, fs, cf, rest, deps, "notifications", notificationsAudience, inboundEmailReadCap, "message-id", "/v1/notifications/email/inbound/messages/")

	case "body":
		part := fs.String("part", "text", "Body part (text|html)")
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 || validateID("message-id", pos[0]) != nil {
			return errors.New("inbound messages body requires <message-id>")
		}
		if *part != "text" && *part != "html" {
			return errors.New("--part must be text or html")
		}
		c, _, err := buildPlatformClient(fs, cf, deps, "notifications", notificationsAudience, inboundEmailReadCap, false)
		if err != nil {
			return err
		}
		var resp map[string]any
		path := "/v1/notifications/email/inbound/messages/" + url.PathEscape(pos[0]) + "/body/" + url.PathEscape(*part)
		if err := c.DoJSON(ctx, http.MethodGet, path, "", nil, &resp); err != nil {
			return err
		}
		return writeJSON(deps.Stdout, resp)

	case "attachment-download":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 2 || validateID("message-id", pos[0]) != nil || validateID("attachment-id", pos[1]) != nil {
			return errors.New("inbound messages attachment-download requires <message-id> <attachment-id>")
		}
		c, _, err := buildPlatformClient(fs, cf, deps, "notifications", notificationsAudience, inboundEmailReadCap, false)
		if err != nil {
			return err
		}
		var resp map[string]any
		path := "/v1/notifications/email/inbound/messages/" + url.PathEscape(pos[0]) + "/attachments/" + url.PathEscape(pos[1]) + "/download"
		if err := c.DoJSON(ctx, http.MethodGet, path, "", nil, &resp); err != nil {
			return err
		}
		return writeJSON(deps.Stdout, resp)

	default:
		return fmt.Errorf("unknown inbound messages subcommand %q", action)
	}
}

func runInboundDeliveries(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 {
		return errors.New("usage: aether notifications inbound deliveries <list|replay>")
	}
	action, rest := args[0], args[1:]
	fs := flag.NewFlagSet("notifications inbound deliveries "+action, flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)

	switch action {
	case "list":
		routeID := fs.String("route-id", "", "Filter by route ID")
		messageID := fs.String("message-id", "", "Filter by message ID")
		status := fs.String("status", "", "Filter by status")
		if _, err := parseFlagsInterleaved(fs, rest); err != nil {
			return err
		}
		c, _, err := buildPlatformClient(fs, cf, deps, "notifications", notificationsAudience, inboundEmailReadCap, false)
		if err != nil {
			return err
		}
		q := url.Values{}
		if *routeID != "" {
			q.Set("route_id", *routeID)
		}
		if *messageID != "" {
			q.Set("message_id", *messageID)
		}
		if *status != "" {
			q.Set("status", *status)
		}
		path := "/v1/notifications/email/inbound/deliveries"
		if len(q) > 0 {
			path += "?" + q.Encode()
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodGet, path, "", nil, &resp); err != nil {
			return err
		}
		return writeJSON(deps.Stdout, resp)

	case "replay":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 || validateID("delivery-id", pos[0]) != nil {
			return errors.New("inbound deliveries replay requires <delivery-id>")
		}
		c, _, err := buildPlatformClient(fs, cf, deps, "notifications", notificationsAudience, inboundEmailManageCap, false)
		if err != nil {
			return err
		}
		var resp map[string]any
		path := "/v1/notifications/email/inbound/deliveries/" + url.PathEscape(pos[0]) + "/replay"
		if err := c.DoJSON(ctx, http.MethodPost, path, "", struct{}{}, &resp); err != nil {
			return err
		}
		return writeJSON(deps.Stdout, resp)

	default:
		return fmt.Errorf("unknown inbound deliveries subcommand %q", action)
	}
}
