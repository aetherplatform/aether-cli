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
	eventsAudience        = "aether-events"
	webhooksAudience      = "aether-webhooks"
	notificationsAudience = "aether-notifications"
)

// --- Events ---

func runEvents(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(deps.Stdout, `Usage: aether events <command> [flags]

Commands:
  types list
  types get <event-type>
  schemas get <event-type> <version>`)
		return nil
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "types":
		if len(rest) == 0 {
			return errors.New("usage: aether events types <list|get>")
		}
		action, r := rest[0], rest[1:]
		fs := flag.NewFlagSet("events types "+action, flag.ContinueOnError)
		fs.SetOutput(deps.Stderr)
		cf := bindCommonFlags(fs, deps)
		if action == "list" {
			if _, err := parseFlagsInterleaved(fs, r); err != nil {
				return err
			}
			c, _, err := buildPlatformClient(fs, cf, deps, "events", eventsAudience, "events:catalog/*:read", false)
			if err != nil {
				return err
			}
			var resp map[string]any
			if err := c.DoJSON(ctx, http.MethodGet, "/v1/events/catalog", "", nil, &resp); err != nil {
				return err
			}
			return writeJSON(deps.Stdout, resp)
		}
		if action == "get" {
			return runSingleGet(ctx, fs, cf, r, deps, "events", eventsAudience, "events:catalog/*:read", "event-type", "/v1/events/catalog/")
		}
		return fmt.Errorf("unknown events types subcommand %q", action)

	case "schemas":
		if len(rest) == 0 || rest[0] != "get" {
			return errors.New("usage: aether events schemas get <event-type> <version>")
		}
		fs := flag.NewFlagSet("events schemas get", flag.ContinueOnError)
		fs.SetOutput(deps.Stderr)
		cf := bindCommonFlags(fs, deps)
		pos, err := parseFlagsInterleaved(fs, rest[1:])
		if err != nil {
			return err
		}
		if len(pos) != 2 || validateID("event-type", pos[0]) != nil || validateID("version", pos[1]) != nil {
			return errors.New("events schemas get requires <event-type> <version>")
		}
		c, _, err := buildPlatformClient(fs, cf, deps, "events", eventsAudience, "events:schemas/*:read", false)
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodGet, "/v1/events/schemas/"+url.PathEscape(pos[0])+"/"+url.PathEscape(pos[1]), "", nil, &resp); err != nil {
			return err
		}
		return writeJSON(deps.Stdout, resp)
	default:
		return fmt.Errorf("unknown events subcommand %q", sub)
	}
}

// --- Webhooks ---

func runWebhooks(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(deps.Stdout, `Usage: aether webhooks <command> [flags]

Commands:
  subscriptions   list, get, create, delete, rotate-secret, health
  deliveries      list <sub-id>, replay <delivery-id>
  inbound         list, get, create, rotate-secret, replay <event-id>`)
		return nil
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "subscriptions":
		return runWebhookSubscriptions(ctx, rest, deps)
	case "deliveries":
		return runWebhookDeliveries(ctx, rest, deps)
	case "inbound":
		return runWebhookInbound(ctx, rest, deps)
	default:
		return fmt.Errorf("unknown webhooks subcommand %q", sub)
	}
}

func runWebhookSubscriptions(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 {
		return errors.New("usage: aether webhooks subscriptions <list|get|create|delete|rotate-secret|health>")
	}
	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("webhooks subscriptions "+sub, flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	switch sub {
	case "list":
		if _, err := parseFlagsInterleaved(fs, rest); err != nil {
			return err
		}
		c, _, err := buildPlatformClient(fs, cf, deps, "webhooks", webhooksAudience, "webhooks:subscriptions/*:read", false)
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodGet, "/v1/webhooks/subscriptions", "", nil, &resp); err != nil {
			return err
		}
		return writeJSON(deps.Stdout, resp)
	case "get":
		return runSingleGet(ctx, fs, cf, rest, deps, "webhooks", webhooksAudience, "webhooks:subscriptions/*:read", "subscription-id", "/v1/webhooks/subscriptions/")
	case "health":
		return runSingleGet(ctx, fs, cf, rest, deps, "webhooks", webhooksAudience, "webhooks:subscriptions/*:read", "subscription-id", "/v1/webhooks/subscriptions/", "/health")
	case "create":
		targetURL := fs.String("url", "", "HTTPS delivery endpoint URL")
		events := fs.String("events", "", "Comma-separated event types")
		if _, err := parseFlagsInterleaved(fs, rest); err != nil {
			return err
		}
		if strings.TrimSpace(*targetURL) == "" {
			return errors.New("webhooks subscriptions create requires --url")
		}
		c, _, err := buildPlatformClient(fs, cf, deps, "webhooks", webhooksAudience, "webhooks:subscriptions/*:manage", false)
		if err != nil {
			return err
		}
		body := map[string]any{"url": strings.TrimSpace(*targetURL)}
		if evs := splitCSV(*events); len(evs) > 0 {
			body["event_types"] = evs
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPost, "/v1/webhooks/subscriptions", "", body, &resp); err != nil {
			return err
		}
		return writeJSON(deps.Stdout, resp)
	case "delete":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 || validateID("subscription-id", pos[0]) != nil {
			return errors.New("subscriptions delete requires <subscription-id>")
		}
		c, _, err := buildPlatformClient(fs, cf, deps, "webhooks", webhooksAudience, "webhooks:subscriptions/*:manage", false)
		if err != nil {
			return err
		}
		if err := c.DoJSON(ctx, http.MethodDelete, "/v1/webhooks/subscriptions/"+url.PathEscape(pos[0]), "", nil, nil); err != nil {
			return err
		}
		_, err = fmt.Fprintf(deps.Stdout, "Deleted subscription %s\n", pos[0])
		return err
	case "rotate-secret":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 || validateID("subscription-id", pos[0]) != nil {
			return errors.New("subscriptions rotate-secret requires <subscription-id>")
		}
		c, _, err := buildPlatformClient(fs, cf, deps, "webhooks", webhooksAudience, "webhooks:subscriptions/*:manage", false)
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPost, "/v1/webhooks/subscriptions/"+url.PathEscape(pos[0])+"/rotate-secret", "", struct{}{}, &resp); err != nil {
			return err
		}
		return writeJSON(deps.Stdout, resp)
	default:
		return fmt.Errorf("unknown webhooks subscriptions subcommand %q", sub)
	}
}

func runWebhookDeliveries(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 {
		return errors.New("usage: aether webhooks deliveries <list|replay> <id>")
	}
	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("webhooks deliveries "+sub, flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	switch sub {
	case "list":
		return runSingleGet(ctx, fs, cf, rest, deps, "webhooks", webhooksAudience, "webhooks:subscriptions/*:read", "subscription-id", "/v1/webhooks/subscriptions/", "/deliveries")
	case "replay":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 || validateID("delivery-id", pos[0]) != nil {
			return errors.New("deliveries replay requires <delivery-id>")
		}
		c, _, err := buildPlatformClient(fs, cf, deps, "webhooks", webhooksAudience, "webhooks:deliveries/*:replay", false)
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPost, "/v1/webhooks/deliveries/"+url.PathEscape(pos[0])+"/replay", "", struct{}{}, &resp); err != nil {
			return err
		}
		return writeJSON(deps.Stdout, resp)
	default:
		return fmt.Errorf("unknown webhooks deliveries subcommand %q", sub)
	}
}

func runWebhookInbound(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 {
		return errors.New("usage: aether webhooks inbound <list|get|create|rotate-secret|replay>")
	}
	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("webhooks inbound "+sub, flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	switch sub {
	case "list":
		if _, err := parseFlagsInterleaved(fs, rest); err != nil {
			return err
		}
		c, _, err := buildPlatformClient(fs, cf, deps, "webhooks", webhooksAudience, "webhooks:inbound-endpoints/*:read", false)
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodGet, "/v1/webhooks/inbound-endpoints", "", nil, &resp); err != nil {
			return err
		}
		return writeJSON(deps.Stdout, resp)
	case "get":
		return runSingleGet(ctx, fs, cf, rest, deps, "webhooks", webhooksAudience, "webhooks:inbound-endpoints/*:read", "endpoint-id", "/v1/webhooks/inbound-endpoints/")
	case "create":
		name := fs.String("name", "", "Inbound endpoint name")
		provider := fs.String("provider", "generic", "Provider name")
		if _, err := parseFlagsInterleaved(fs, rest); err != nil {
			return err
		}
		if strings.TrimSpace(*name) == "" {
			return errors.New("webhooks inbound create requires --name")
		}
		c, _, err := buildPlatformClient(fs, cf, deps, "webhooks", webhooksAudience, "webhooks:inbound-endpoints/*:manage", false)
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPost, "/v1/webhooks/inbound-endpoints", "", map[string]any{
			"name":     strings.TrimSpace(*name),
			"provider": strings.TrimSpace(*provider),
		}, &resp); err != nil {
			return err
		}
		return writeJSON(deps.Stdout, resp)
	case "rotate-secret":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 || validateID("endpoint-id", pos[0]) != nil {
			return errors.New("inbound rotate-secret requires <endpoint-id>")
		}
		c, _, err := buildPlatformClient(fs, cf, deps, "webhooks", webhooksAudience, "webhooks:inbound-endpoints/*:manage", false)
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPost, "/v1/webhooks/inbound-endpoints/"+url.PathEscape(pos[0])+"/rotate-secret", "", struct{}{}, &resp); err != nil {
			return err
		}
		return writeJSON(deps.Stdout, resp)
	case "replay":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 || validateID("event-id", pos[0]) != nil {
			return errors.New("inbound replay requires <event-id>")
		}
		c, _, err := buildPlatformClient(fs, cf, deps, "webhooks", webhooksAudience, "webhooks:inbound-events/*:replay", false)
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPost, "/v1/webhooks/inbound-events/"+url.PathEscape(pos[0])+"/replay", "", struct{}{}, &resp); err != nil {
			return err
		}
		return writeJSON(deps.Stdout, resp)
	default:
		return fmt.Errorf("unknown webhooks inbound subcommand %q", sub)
	}
}

// --- Notifications ---

func runNotifications(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(deps.Stdout, `Usage: aether notifications <command> [flags]

Commands:
  templates    list, get <slug>, create
  domains      list, get <id>, create --domain <host>, verify <id>, delete <id>
  send-email   --to <addr> --subject <s> --text <body> [--from <addr>]
  reputation   Show email sender reputation
  analytics    Show notification analytics
  broadcasts   list, get <id>
  inbound      domains, routes, messages, deliveries`)
		return nil
	}
	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("notifications "+sub, flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)

	switch sub {
	case "inbound":
		return runNotificationsInbound(ctx, rest, deps)

	case "reputation":
		if _, err := parseFlagsInterleaved(fs, rest); err != nil {
			return err
		}
		c, _, err := buildPlatformClient(fs, cf, deps, "notifications", notificationsAudience, "notifications:email-reputation/*:read", false)
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodGet, "/v1/notifications/email/reputation", "", nil, &resp); err != nil {
			return err
		}
		return writeJSON(deps.Stdout, resp)

	case "analytics":
		if _, err := parseFlagsInterleaved(fs, rest); err != nil {
			return err
		}
		c, _, err := buildPlatformClient(fs, cf, deps, "notifications", notificationsAudience, "notifications:analytics/*:read", false)
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodGet, "/v1/notifications/analytics", "", nil, &resp); err != nil {
			return err
		}
		return writeJSON(deps.Stdout, resp)

	case "send-email":
		to := fs.String("to", "", "Recipient email address")
		from := fs.String("from", "", "Optional sender email address")
		subject := fs.String("subject", "", "Email subject")
		text := fs.String("text", "", "Plain-text body")
		html := fs.String("html", "", "Optional HTML body")
		if _, err := parseFlagsInterleaved(fs, rest); err != nil {
			return err
		}
		if strings.TrimSpace(*to) == "" || strings.TrimSpace(*subject) == "" {
			return errors.New("notifications send-email requires --to and --subject")
		}
		key, _ := cf.idempotencyKey(deps, "notif-email")
		c, _, err := buildPlatformClient(fs, cf, deps, "notifications", notificationsAudience, "notifications:messages/*:send", false)
		if err != nil {
			return err
		}
		body := map[string]any{
			"to":      []string{strings.TrimSpace(*to)},
			"subject": *subject,
		}
		if strings.TrimSpace(*from) != "" {
			body["from"] = strings.TrimSpace(*from)
		}
		if *text != "" {
			body["text"] = *text
		}
		if *html != "" {
			body["html"] = *html
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPost, "/v1/notifications/email/send", key, body, &resp); err != nil {
			return err
		}
		return writeJSON(deps.Stdout, resp)

	case "templates":
		if len(rest) == 0 {
			return errors.New("usage: aether notifications templates <list|get|create>")
		}
		action, r := rest[0], rest[1:]
		tfs := flag.NewFlagSet("notifications templates "+action, flag.ContinueOnError)
		tfs.SetOutput(deps.Stderr)
		tcf := bindCommonFlags(tfs, deps)
		switch action {
		case "list":
			if _, err := parseFlagsInterleaved(tfs, r); err != nil {
				return err
			}
			c, _, err := buildPlatformClient(tfs, tcf, deps, "notifications", notificationsAudience, "notifications:templates/*:read", false)
			if err != nil {
				return err
			}
			var resp map[string]any
			if err := c.DoJSON(ctx, http.MethodGet, "/v1/notifications/templates", "", nil, &resp); err != nil {
				return err
			}
			return writeJSON(deps.Stdout, resp)
		case "get":
			return runSingleGet(ctx, tfs, tcf, r, deps, "notifications", notificationsAudience, "notifications:templates/*:read", "slug", "/v1/notifications/templates/")
		case "create":
			slug := tfs.String("slug", "", "Template slug")
			name := tfs.String("name", "", "Template name")
			channel := tfs.String("channel", "email", "Channel (email, sms, push, whatsapp)")
			subject := tfs.String("subject", "", "Subject line")
			bodyText := tfs.String("body", "", "Template body")
			if _, err := parseFlagsInterleaved(tfs, r); err != nil {
				return err
			}
			if strings.TrimSpace(*slug) == "" || strings.TrimSpace(*name) == "" {
				return errors.New("templates create requires --slug and --name")
			}
			c, _, err := buildPlatformClient(tfs, tcf, deps, "notifications", notificationsAudience, "notifications:templates/*:manage", false)
			if err != nil {
				return err
			}
			var resp map[string]any
			if err := c.DoJSON(ctx, http.MethodPost, "/v1/notifications/templates", "", map[string]any{
				"slug":    strings.TrimSpace(*slug),
				"name":    strings.TrimSpace(*name),
				"channel": strings.TrimSpace(*channel),
				"subject": *subject,
				"body":    *bodyText,
			}, &resp); err != nil {
				return err
			}
			return writeJSON(deps.Stdout, resp)
		default:
			return fmt.Errorf("unknown notifications templates subcommand %q", action)
		}

	case "domains":
		if len(rest) == 0 {
			return errors.New("usage: aether notifications domains <list|get|create|verify|delete>")
		}
		action, r := rest[0], rest[1:]
		dfs := flag.NewFlagSet("notifications domains "+action, flag.ContinueOnError)
		dfs.SetOutput(deps.Stderr)
		dcf := bindCommonFlags(dfs, deps)
		switch action {
		case "list":
			if _, err := parseFlagsInterleaved(dfs, r); err != nil {
				return err
			}
			c, _, err := buildPlatformClient(dfs, dcf, deps, "notifications", notificationsAudience, "notifications:email-domains/*:read", false)
			if err != nil {
				return err
			}
			var resp map[string]any
			if err := c.DoJSON(ctx, http.MethodGet, "/v1/notifications/email/domains", "", nil, &resp); err != nil {
				return err
			}
			return writeJSON(deps.Stdout, resp)
		case "get":
			return runSingleGet(ctx, dfs, dcf, r, deps, "notifications", notificationsAudience, "notifications:email-domains/*:read", "domain-id", "/v1/notifications/email/domains/")
		case "create":
			domain := dfs.String("domain", "", "Sending domain hostname")
			if _, err := parseFlagsInterleaved(dfs, r); err != nil {
				return err
			}
			if strings.TrimSpace(*domain) == "" {
				return errors.New("domains create requires --domain")
			}
			c, _, err := buildPlatformClient(dfs, dcf, deps, "notifications", notificationsAudience, "notifications:email-domains/*:manage", false)
			if err != nil {
				return err
			}
			var resp map[string]any
			if err := c.DoJSON(ctx, http.MethodPost, "/v1/notifications/email/domains", "", map[string]any{"domain": strings.TrimSpace(*domain)}, &resp); err != nil {
				return err
			}
			return writeJSON(deps.Stdout, resp)
		case "verify":
			pos, err := parseFlagsInterleaved(dfs, r)
			if err != nil {
				return err
			}
			if len(pos) != 1 || validateID("domain-id", pos[0]) != nil {
				return errors.New("domains verify requires <domain-id>")
			}
			c, _, err := buildPlatformClient(dfs, dcf, deps, "notifications", notificationsAudience, "notifications:email-domains/*:manage", false)
			if err != nil {
				return err
			}
			var resp map[string]any
			if err := c.DoJSON(ctx, http.MethodPost, "/v1/notifications/email/domains/"+url.PathEscape(pos[0])+"/verify", "", struct{}{}, &resp); err != nil {
				return err
			}
			return writeJSON(deps.Stdout, resp)
		case "delete":
			pos, err := parseFlagsInterleaved(dfs, r)
			if err != nil {
				return err
			}
			if len(pos) != 1 || validateID("domain-id", pos[0]) != nil {
				return errors.New("domains delete requires <domain-id>")
			}
			c, _, err := buildPlatformClient(dfs, dcf, deps, "notifications", notificationsAudience, "notifications:email-domains/*:manage", false)
			if err != nil {
				return err
			}
			if err := c.DoJSON(ctx, http.MethodDelete, "/v1/notifications/email/domains/"+url.PathEscape(pos[0]), "", nil, nil); err != nil {
				return err
			}
			_, err = fmt.Fprintf(deps.Stdout, "Deleted email domain %s\n", pos[0])
			return err
		default:
			return fmt.Errorf("unknown notifications domains subcommand %q", action)
		}

	case "broadcasts":
		if len(rest) == 0 {
			return errors.New("usage: aether notifications broadcasts <list|get>")
		}
		action, r := rest[0], rest[1:]
		bfs := flag.NewFlagSet("notifications broadcasts "+action, flag.ContinueOnError)
		bfs.SetOutput(deps.Stderr)
		bcf := bindCommonFlags(bfs, deps)
		switch action {
		case "list":
			if _, err := parseFlagsInterleaved(bfs, r); err != nil {
				return err
			}
			c, _, err := buildPlatformClient(bfs, bcf, deps, "notifications", notificationsAudience, "notifications:broadcasts/*:read", false)
			if err != nil {
				return err
			}
			var resp map[string]any
			if err := c.DoJSON(ctx, http.MethodGet, "/v1/notifications/broadcasts", "", nil, &resp); err != nil {
				return err
			}
			return writeJSON(deps.Stdout, resp)
		case "get":
			return runSingleGet(ctx, bfs, bcf, r, deps, "notifications", notificationsAudience, "notifications:broadcasts/*:read", "broadcast-id", "/v1/notifications/broadcasts/")
		default:
			return fmt.Errorf("unknown notifications broadcasts subcommand %q", action)
		}

	default:
		return fmt.Errorf("unknown notifications subcommand %q", sub)
	}
}
