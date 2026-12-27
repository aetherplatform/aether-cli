package cli

import (
	"bufio"
	"context"
	"encoding/json"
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

const realtimeAudience = "aether-realtime"

func realtimeClient(fs *flag.FlagSet, cf CommonFlags, deps Deps, scope string) (*client.Client, error) {
	c, _, err := buildPlatformClient(fs, cf, deps, "realtime", realtimeAudience, scope, false)
	return c, err
}

func realtimeDo(ctx context.Context, c *client.Client, method, path, idem string, body any) ([]byte, error) {
	var out json.RawMessage
	if err := c.DoJSON(ctx, method, path, idem, body, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func runRealtime(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprintln(deps.Stdout, `aether realtime — Manage Aether Realtime namespaces, tokens, channels, and bridges

Usage:
  aether realtime ns list|get|create|update|delete|pause|resume|rotate-key [flags]
  aether realtime tokens mint|revoke [flags]
  aether realtime publish <ns-id> --channel <ch> --event <ev> --data <json> [--client-msg-id <id>]
  aether realtime publish <ns-id> --batch-file <path>
  aether realtime presence <ns-id> <channel>
  aether realtime history <ns-id> <channel> [--since-seq <n>] [--limit <n>]
  aether realtime disconnect <ns-id> <client-id>
  aether realtime bridges list|get|create|update|delete [flags]
  aether realtime subscribe <channel> --channel-token <jwt> [--last-event-id <seq>]`)
		return nil
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "ns", "namespaces":
		return runRealtimeNS(ctx, rest, deps)
	case "tokens", "token":
		return runRealtimeTokens(ctx, rest, deps)
	case "publish":
		return runRealtimePublish(ctx, rest, deps)
	case "presence":
		return runRealtimePresence(ctx, rest, deps)
	case "history":
		return runRealtimeHistory(ctx, rest, deps)
	case "disconnect":
		return runRealtimeDisconnect(ctx, rest, deps)
	case "bridges", "bridge":
		return runRealtimeBridges(ctx, rest, deps)
	case "subscribe":
		return runRealtimeSubscribe(ctx, rest, deps)
	default:
		return fmt.Errorf("unknown realtime subcommand %q (run `aether realtime help`)", sub)
	}
}

func runRealtimeNS(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(deps.Stdout, "Usage: aether realtime ns list|get|create|update|delete|pause|resume|rotate-key [flags]")
		return nil
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "list":
		fs := flag.NewFlagSet("realtime ns list", flag.ContinueOnError)
		fs.SetOutput(deps.Stderr)
		cf := bindCommonFlags(fs, deps)
		status := fs.String("status", "", "Filter by active|paused")
		limit := fs.Int("limit", 0, "Max results")
		if _, err := parseFlagsInterleaved(fs, rest); err != nil {
			return err
		}
		q := url.Values{}
		if *status != "" {
			q.Set("status", *status)
		}
		if *limit > 0 {
			q.Set("limit", strconv.Itoa(*limit))
		}
		path := "/v1/realtime/namespaces"
		if len(q) > 0 {
			path += "?" + q.Encode()
		}
		c, err := realtimeClient(fs, cf, deps, "realtime:namespaces/*:read")
		if err != nil {
			return err
		}
		raw, err := realtimeDo(ctx, c, http.MethodGet, path, "", nil)
		if err != nil {
			return err
		}
		return printRaw(deps, raw)
	case "create":
		fs := flag.NewFlagSet("realtime ns create", flag.ContinueOnError)
		fs.SetOutput(deps.Stderr)
		cf := bindCommonFlags(fs, deps)
		name := fs.String("name", "", "Namespace name")
		historyTTL := fs.Int("history-ttl", 0, "History TTL seconds (0 or 60..86400)")
		maxConns := fs.Int("max-connections", 1000, "Max concurrent connections (1..50000)")
		allowPub := fs.Bool("allow-client-publish", false, "Allow client publish frames")
		if _, err := parseFlagsInterleaved(fs, rest); err != nil {
			return err
		}
		if strings.TrimSpace(*name) == "" {
			return errors.New("--name is required")
		}
		body := map[string]any{
			"name":                 *name,
			"history_ttl_seconds":  *historyTTL,
			"max_connections":      *maxConns,
			"allow_client_publish": *allowPub,
		}
		c, err := realtimeClient(fs, cf, deps, "realtime:namespaces/*:create")
		if err != nil {
			return err
		}
		raw, err := realtimeDo(ctx, c, http.MethodPost, "/v1/realtime/namespaces", idemKey(cf), body)
		if err != nil {
			return err
		}
		return printRaw(deps, raw)
	case "update":
		fs := flag.NewFlagSet("realtime ns update", flag.ContinueOnError)
		fs.SetOutput(deps.Stderr)
		cf := bindCommonFlags(fs, deps)
		historyTTL := fs.Int("history-ttl", 0, "History TTL seconds (0 or 60..86400)")
		maxConns := fs.Int("max-connections", 0, "Max concurrent connections (1..50000)")
		allowPub := fs.Bool("allow-client-publish", false, "Allow client publish frames")
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return errors.New("usage: aether realtime ns update <ns-id> [flags]")
		}
		if err := validateID("ns-id", pos[0]); err != nil {
			return err
		}
		body := map[string]any{}
		if cf.flagWasSet(fs, "history-ttl") {
			body["history_ttl_seconds"] = *historyTTL
		}
		if cf.flagWasSet(fs, "max-connections") {
			body["max_connections"] = *maxConns
		}
		if cf.flagWasSet(fs, "allow-client-publish") {
			body["allow_client_publish"] = *allowPub
		}
		c, err := realtimeClient(fs, cf, deps, fmt.Sprintf("realtime:namespaces/%s:update", pos[0]))
		if err != nil {
			return err
		}
		raw, err := realtimeDo(ctx, c, http.MethodPatch, "/v1/realtime/namespaces/"+url.PathEscape(pos[0]), idemKey(cf), body)
		if err != nil {
			return err
		}
		return printRaw(deps, raw)
	case "get":
		return runRealtimeNSSimple(ctx, rest, deps, http.MethodGet, "", "read", "realtime ns get")
	case "delete":
		return runRealtimeNSSimple(ctx, rest, deps, http.MethodDelete, "", "delete", "realtime ns delete")
	case "pause":
		return runRealtimeNSSimple(ctx, rest, deps, http.MethodPost, "/pause", "manage", "realtime ns pause")
	case "resume":
		return runRealtimeNSSimple(ctx, rest, deps, http.MethodPost, "/resume", "manage", "realtime ns resume")
	case "rotate-key":
		return runRealtimeNSSimple(ctx, rest, deps, http.MethodPost, "/rotate-key", "rotate", "realtime ns rotate-key")
	default:
		return fmt.Errorf("unknown realtime ns subcommand %q", sub)
	}
}

func runRealtimeNSSimple(ctx context.Context, rest []string, deps Deps, method, suffix, action, label string) error {
	fs := flag.NewFlagSet(label, flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	pos, err := parseFlagsInterleaved(fs, rest)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return fmt.Errorf("usage: aether %s <ns-id>", label)
	}
	if err := validateID("ns-id", pos[0]); err != nil {
		return err
	}
	c, err := realtimeClient(fs, cf, deps, fmt.Sprintf("realtime:namespaces/%s:%s", pos[0], action))
	if err != nil {
		return err
	}
	idem := ""
	if method != http.MethodGet {
		idem = idemKey(cf)
	}
	raw, err := realtimeDo(ctx, c, method, "/v1/realtime/namespaces/"+url.PathEscape(pos[0])+suffix, idem, nil)
	if err != nil {
		return err
	}
	return printRaw(deps, raw)
}

func runRealtimeTokens(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(deps.Stdout, "Usage: aether realtime tokens mint|revoke <ns-id> [flags]")
		return nil
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "mint":
		fs := flag.NewFlagSet("realtime tokens mint", flag.ContinueOnError)
		fs.SetOutput(deps.Stderr)
		cf := bindCommonFlags(fs, deps)
		subID := fs.String("sub", "", "Client subject identifier")
		channels := fs.String("channels", "", "Comma-separated channel patterns")
		perms := fs.String("perms", "subscribe", "Comma-separated permissions (subscribe,publish,presence)")
		ttl := fs.Int("ttl", 900, "TTL in seconds (60..3600)")
		jti := fs.String("jti", "", "Optional explicit rt_tok_ JTI")
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 || strings.TrimSpace(*subID) == "" || strings.TrimSpace(*channels) == "" {
			return errors.New("usage: aether realtime tokens mint <ns-id> --sub <s> --channels <c1,c2> [--perms subscribe,presence] [--ttl 900]")
		}
		body := map[string]any{
			"sub":         *subID,
			"channels":    splitCSV(*channels),
			"perms":       splitCSV(*perms),
			"ttl_seconds": *ttl,
		}
		if strings.TrimSpace(*jti) != "" {
			body["jti"] = strings.TrimSpace(*jti)
		}
		c, err := realtimeClient(fs, cf, deps, "realtime:tokens/*:create")
		if err != nil {
			return err
		}
		raw, err := realtimeDo(ctx, c, http.MethodPost, "/v1/realtime/namespaces/"+url.PathEscape(pos[0])+"/tokens", idemKey(cf), body)
		if err != nil {
			return err
		}
		return printRaw(deps, raw)
	case "revoke":
		fs := flag.NewFlagSet("realtime tokens revoke", flag.ContinueOnError)
		fs.SetOutput(deps.Stderr)
		cf := bindCommonFlags(fs, deps)
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 2 {
			return errors.New("usage: aether realtime tokens revoke <ns-id> <jti>")
		}
		c, err := realtimeClient(fs, cf, deps, fmt.Sprintf("realtime:tokens/%s:revoke", pos[1]))
		if err != nil {
			return err
		}
		path := fmt.Sprintf("/v1/realtime/namespaces/%s/tokens/%s/revoke", url.PathEscape(pos[0]), url.PathEscape(pos[1]))
		raw, err := realtimeDo(ctx, c, http.MethodPost, path, idemKey(cf), map[string]any{})
		if err != nil {
			return err
		}
		return printRaw(deps, raw)
	default:
		return fmt.Errorf("unknown realtime tokens subcommand %q", sub)
	}
}

func runRealtimePublish(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("realtime publish", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	channel := fs.String("channel", "", "Target channel name")
	event := fs.String("event", "", "Event name")
	data := fs.String("data", "", "JSON message payload")
	clientMsgID := fs.String("client-msg-id", "", "Optional deduplication ID")
	batchFile := fs.String("batch-file", "", "Path to JSON array of batch messages")
	pos, err := parseFlagsInterleaved(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: aether realtime publish <ns-id> (--channel <ch> --event <ev> --data <json> | --batch-file <path>)")
	}
	nsID := pos[0]
	c, err := realtimeClient(fs, cf, deps, "realtime:channels/*:publish")
	if err != nil {
		return err
	}
	if *batchFile != "" {
		rawBytes, err := os.ReadFile(*batchFile)
		if err != nil {
			return err
		}
		var msgs []any
		if err := json.Unmarshal(rawBytes, &msgs); err != nil {
			return fmt.Errorf("parse --batch-file: %w", err)
		}
		raw, err := realtimeDo(ctx, c, http.MethodPost, "/v1/realtime/namespaces/"+url.PathEscape(nsID)+"/publish/batch", idemKey(cf), map[string]any{"messages": msgs})
		if err != nil {
			return err
		}
		return printRaw(deps, raw)
	}
	if strings.TrimSpace(*channel) == "" || strings.TrimSpace(*event) == "" || strings.TrimSpace(*data) == "" {
		return errors.New("--channel, --event, and --data are required")
	}
	var payload any
	if err := json.Unmarshal([]byte(*data), &payload); err != nil {
		return fmt.Errorf("parse --data JSON: %w", err)
	}
	body := map[string]any{"channel": *channel, "event": *event, "data": payload}
	if strings.TrimSpace(*clientMsgID) != "" {
		body["client_msg_id"] = strings.TrimSpace(*clientMsgID)
	}
	raw, err := realtimeDo(ctx, c, http.MethodPost, "/v1/realtime/namespaces/"+url.PathEscape(nsID)+"/publish", idemKey(cf), body)
	if err != nil {
		return err
	}
	return printRaw(deps, raw)
}

func runRealtimePresence(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("realtime presence", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	pos, err := parseFlagsInterleaved(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 2 {
		return errors.New("usage: aether realtime presence <ns-id> <channel>")
	}
	c, err := realtimeClient(fs, cf, deps, fmt.Sprintf("realtime:channels/%s:read", pos[1]))
	if err != nil {
		return err
	}
	path := fmt.Sprintf("/v1/realtime/namespaces/%s/channels/%s/presence", url.PathEscape(pos[0]), url.PathEscape(pos[1]))
	raw, err := realtimeDo(ctx, c, http.MethodGet, path, "", nil)
	if err != nil {
		return err
	}
	return printRaw(deps, raw)
}

func runRealtimeHistory(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("realtime history", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	sinceSeq := fs.Int64("since-seq", 0, "Return messages after this sequence")
	limit := fs.Int("limit", 0, "Max messages (1..100)")
	pos, err := parseFlagsInterleaved(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 2 {
		return errors.New("usage: aether realtime history <ns-id> <channel> [--since-seq N] [--limit N]")
	}
	q := url.Values{}
	if cf.flagWasSet(fs, "since-seq") {
		q.Set("since_seq", strconv.FormatInt(*sinceSeq, 10))
	}
	if *limit > 0 {
		q.Set("limit", strconv.Itoa(*limit))
	}
	path := fmt.Sprintf("/v1/realtime/namespaces/%s/channels/%s/history", url.PathEscape(pos[0]), url.PathEscape(pos[1]))
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	c, err := realtimeClient(fs, cf, deps, fmt.Sprintf("realtime:channels/%s:read", pos[1]))
	if err != nil {
		return err
	}
	raw, err := realtimeDo(ctx, c, http.MethodGet, path, "", nil)
	if err != nil {
		return err
	}
	return printRaw(deps, raw)
}

func runRealtimeDisconnect(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("realtime disconnect", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	pos, err := parseFlagsInterleaved(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 2 {
		return errors.New("usage: aether realtime disconnect <ns-id> <client-id>")
	}
	c, err := realtimeClient(fs, cf, deps, fmt.Sprintf("realtime:channels/%s:read", pos[1]))
	if err != nil {
		return err
	}
	path := fmt.Sprintf("/v1/realtime/namespaces/%s/clients/%s/disconnect", url.PathEscape(pos[0]), url.PathEscape(pos[1]))
	raw, err := realtimeDo(ctx, c, http.MethodPost, path, idemKey(cf), nil)
	if err != nil {
		return err
	}
	return printRaw(deps, raw)
}

func runRealtimeBridges(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(deps.Stdout, "Usage: aether realtime bridges list|get|create|update|delete <ns-id> [bridge-id] [flags]")
		return nil
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "list":
		fs := flag.NewFlagSet("realtime bridges list", flag.ContinueOnError)
		fs.SetOutput(deps.Stderr)
		cf := bindCommonFlags(fs, deps)
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return errors.New("usage: aether realtime bridges list <ns-id>")
		}
		c, err := realtimeClient(fs, cf, deps, "realtime:bridges/*:read")
		if err != nil {
			return err
		}
		raw, err := realtimeDo(ctx, c, http.MethodGet, "/v1/realtime/namespaces/"+url.PathEscape(pos[0])+"/bridges", "", nil)
		if err != nil {
			return err
		}
		return printRaw(deps, raw)
	case "create":
		fs := flag.NewFlagSet("realtime bridges create", flag.ContinueOnError)
		fs.SetOutput(deps.Stderr)
		cf := bindCommonFlags(fs, deps)
		name := fs.String("name", "", "Bridge name")
		pattern := fs.String("event-pattern", "", "Aether Events pattern (rejects realtime.*)")
		template := fs.String("channel-template", "", "Channel template (e.g. deploys:{{service_id}})")
		filter := fs.String("filter", "", "Optional JSON object filter")
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 || strings.TrimSpace(*name) == "" || strings.TrimSpace(*pattern) == "" || strings.TrimSpace(*template) == "" {
			return errors.New("usage: aether realtime bridges create <ns-id> --name <n> --event-pattern <pat> --channel-template <tpl>")
		}
		body := map[string]any{
			"name":               *name,
			"event_type_pattern": *pattern,
			"channel_template":   *template,
		}
		if strings.TrimSpace(*filter) != "" {
			var f map[string]any
			if err := json.Unmarshal([]byte(*filter), &f); err != nil {
				return fmt.Errorf("parse --filter JSON: %w", err)
			}
			body["filter_json"] = f
		}
		c, err := realtimeClient(fs, cf, deps, "realtime:bridges/*:create")
		if err != nil {
			return err
		}
		raw, err := realtimeDo(ctx, c, http.MethodPost, "/v1/realtime/namespaces/"+url.PathEscape(pos[0])+"/bridges", idemKey(cf), body)
		if err != nil {
			return err
		}
		return printRaw(deps, raw)
	case "get":
		return runRealtimeBridgeSimple(ctx, rest, deps, http.MethodGet, "read", "realtime bridges get")
	case "delete":
		return runRealtimeBridgeSimple(ctx, rest, deps, http.MethodDelete, "delete", "realtime bridges delete")
	case "update":
		fs := flag.NewFlagSet("realtime bridges update", flag.ContinueOnError)
		fs.SetOutput(deps.Stderr)
		cf := bindCommonFlags(fs, deps)
		enabled := fs.Bool("enabled", true, "Enable or disable bridge")
		pattern := fs.String("event-pattern", "", "Updated event pattern")
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 2 {
			return errors.New("usage: aether realtime bridges update <ns-id> <bridge-id> [flags]")
		}
		body := map[string]any{}
		if cf.flagWasSet(fs, "enabled") {
			body["enabled"] = *enabled
		}
		if cf.flagWasSet(fs, "event-pattern") {
			body["event_type_pattern"] = *pattern
		}
		c, err := realtimeClient(fs, cf, deps, fmt.Sprintf("realtime:bridges/%s:update", pos[1]))
		if err != nil {
			return err
		}
		path := fmt.Sprintf("/v1/realtime/namespaces/%s/bridges/%s", url.PathEscape(pos[0]), url.PathEscape(pos[1]))
		raw, err := realtimeDo(ctx, c, http.MethodPatch, path, idemKey(cf), body)
		if err != nil {
			return err
		}
		return printRaw(deps, raw)
	default:
		return fmt.Errorf("unknown realtime bridges subcommand %q", sub)
	}
}

func runRealtimeBridgeSimple(ctx context.Context, rest []string, deps Deps, method, action, label string) error {
	fs := flag.NewFlagSet(label, flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	pos, err := parseFlagsInterleaved(fs, rest)
	if err != nil {
		return err
	}
	if len(pos) != 2 {
		return fmt.Errorf("usage: aether %s <ns-id> <bridge-id>", label)
	}
	c, err := realtimeClient(fs, cf, deps, fmt.Sprintf("realtime:bridges/%s:%s", pos[1], action))
	if err != nil {
		return err
	}
	idem := ""
	if method != http.MethodGet {
		idem = idemKey(cf)
	}
	path := fmt.Sprintf("/v1/realtime/namespaces/%s/bridges/%s", url.PathEscape(pos[0]), url.PathEscape(pos[1]))
	raw, err := realtimeDo(ctx, c, method, path, idem, nil)
	if err != nil {
		return err
	}
	return printRaw(deps, raw)
}

func runRealtimeSubscribe(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("realtime subscribe", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	chToken := fs.String("channel-token", "", "Short-lived HS256 channel token (sent via Authorization Bearer, never URL)")
	lastEventID := fs.String("last-event-id", "", "Optional Last-Event-ID sequence cursor")
	pos, err := parseFlagsInterleaved(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 || strings.TrimSpace(*chToken) == "" {
		return errors.New("usage: aether realtime subscribe <channel> --channel-token <jwt> [--last-event-id <seq>]")
	}
	c, err := realtimeClient(fs, cf, deps, "realtime:channels/*:subscribe")
	if err != nil {
		return err
	}
	target := strings.TrimRight(c.BaseURL, "/") + "/v1/realtime/sse?channel=" + url.QueryEscape(pos[0])
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(*chToken))
	req.Header.Set("Accept", "text/event-stream")
	if strings.TrimSpace(*lastEventID) != "" {
		req.Header.Set("Last-Event-ID", strings.TrimSpace(*lastEventID))
	}
	resp, err := deps.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("subscribe failed with HTTP %d", resp.StatusCode)
	}
	scanner := bufio.NewScanner(resp.Body)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "data:") {
			fmt.Fprintln(deps.Stdout, strings.TrimSpace(strings.TrimPrefix(line, "data:")))
		}
	}
	return scanner.Err()
}
