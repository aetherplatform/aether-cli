package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/aetherplatform/aether-cli/internal/client"
)

const obsAudience = "aether-observability"

func obsClient(fs *flag.FlagSet, cf CommonFlags, deps Deps, scope string) (*client.Client, error) {
	c, _, err := buildPlatformClient(fs, cf, deps, "observability", obsAudience, scope, false)
	return c, err
}

func obsDo(ctx context.Context, c *client.Client, method, path, idem string, body any) ([]byte, error) {
	var out json.RawMessage
	if err := c.DoJSON(ctx, method, path, idem, body, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func runObs(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(deps.Stdout, `Usage: aether obs <command> [flags]

Commands:
  logs       [--platform P] [--service S] [--level L] [--status-bucket B] [--search Q] [--limit N]
  tail       [--platform P] [--service S] [--level L] [--search Q]
  metrics    --metric <name> [--aggregation avg|sum|min|max|count|p95]
  traces     list [--service S] [--status ok|error] | get <trace-id>
  drains     list | get <id> | create | update <id> | delete <id> | test <id> | rotate-secret <id> | deliveries <id>
  alerts     list | get <id> | create | update <id> | delete <id>
  incidents  list [--status firing|acknowledged|resolved] | ack <id>
  silences   list | create | delete <id>`)
		return nil
	}

	sub, rest := args[0], args[1:]
	switch sub {
	case "logs":
		return runObsLogs(ctx, rest, deps)
	case "tail":
		return runObsTail(ctx, rest, deps)
	case "metrics":
		return runObsMetrics(ctx, rest, deps)
	case "traces":
		return runObsTraces(ctx, rest, deps)
	case "drains":
		return runObsDrains(ctx, rest, deps)
	case "alerts":
		return runObsAlerts(ctx, rest, deps)
	case "incidents":
		return runObsIncidents(ctx, rest, deps)
	case "silences":
		return runObsSilences(ctx, rest, deps)
	default:
		return fmt.Errorf("unknown obs subcommand %q (run 'aether obs --help')", sub)
	}
}

func runObsLogs(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("obs logs", flag.ContinueOnError)
	cf := bindCommonFlags(fs, deps)
	platform := fs.String("platform", "", "Platform filter")
	service := fs.String("service", "", "Service filter")
	level := fs.String("level", "", "Level filter")
	statusBucket := fs.String("status-bucket", "", "Status bucket (2xx|3xx|4xx|5xx)")
	search := fs.String("search", "", "Search substring")
	limit := fs.Int("limit", 100, "Max records")
	if err := fs.Parse(args); err != nil {
		return err
	}
	c, err := obsClient(fs, cf, deps, "observability:logs/*:read")
	if err != nil {
		return err
	}
	q := url.Values{}
	if *platform != "" {
		q.Set("platform", *platform)
	}
	if *service != "" {
		q.Set("service", *service)
	}
	if *level != "" {
		q.Set("level", *level)
	}
	if *statusBucket != "" {
		q.Set("status_bucket", *statusBucket)
	}
	if *search != "" {
		q.Set("search", *search)
	}
	q.Set("limit", strconv.Itoa(*limit))
	raw, err := obsDo(ctx, c, http.MethodGet, "/v1/observability/logs?"+q.Encode(), "", nil)
	if err != nil {
		return err
	}
	fmt.Fprintln(deps.Stdout, string(raw))
	return nil
}

func runObsTail(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("obs tail", flag.ContinueOnError)
	cf := bindCommonFlags(fs, deps)
	platform := fs.String("platform", "", "Platform filter")
	service := fs.String("service", "", "Service filter")
	level := fs.String("level", "", "Level filter")
	search := fs.String("search", "", "Search substring")
	if err := fs.Parse(args); err != nil {
		return err
	}
	c, _, err := buildPlatformClient(fs, cf, deps, "observability", obsAudience, "observability:logs/*:read", false)
	if err != nil {
		return err
	}
	q := url.Values{}
	if *platform != "" {
		q.Set("platform", *platform)
	}
	if *service != "" {
		q.Set("service", *service)
	}
	if *level != "" {
		q.Set("level", *level)
	}
	if *search != "" {
		q.Set("search", *search)
	}
	path := "/v1/observability/logs/stream"
	if enc := q.Encode(); enc != "" {
		path += "?" + enc
	}
	raw, err := c.DoRaw(ctx, http.MethodGet, path, "", map[string]string{"Accept": "text/event-stream"}, nil)
	if err != nil {
		return err
	}
	scanner := bufio.NewScanner(strings.NewReader(string(raw)))
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "data:") {
			fmt.Fprintln(deps.Stdout, strings.TrimSpace(strings.TrimPrefix(line, "data:")))
		}
	}
	return scanner.Err()
}

func runObsMetrics(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("obs metrics", flag.ContinueOnError)
	cf := bindCommonFlags(fs, deps)
	metric := fs.String("metric", "", "Metric name (required)")
	agg := fs.String("aggregation", "avg", "Aggregation (avg|sum|min|max|count|p95)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *metric == "" {
		return fmt.Errorf("--metric is required")
	}
	c, err := obsClient(fs, cf, deps, "observability:metrics/*:read")
	if err != nil {
		return err
	}
	q := url.Values{}
	q.Set("metric", *metric)
	q.Set("aggregation", *agg)
	raw, err := obsDo(ctx, c, http.MethodGet, "/v1/observability/metrics?"+q.Encode(), "", nil)
	if err != nil {
		return err
	}
	fmt.Fprintln(deps.Stdout, string(raw))
	return nil
}

func runObsTraces(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: aether obs traces <list|get>")
	}
	action, rest := args[0], args[1:]
	switch action {
	case "list":
		fs := flag.NewFlagSet("obs traces list", flag.ContinueOnError)
		cf := bindCommonFlags(fs, deps)
		service := fs.String("service", "", "Service filter")
		status := fs.String("status", "", "Status filter (ok|error)")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		c, err := obsClient(fs, cf, deps, "observability:traces/*:read")
		if err != nil {
			return err
		}
		q := url.Values{}
		if *service != "" {
			q.Set("service", *service)
		}
		if *status != "" {
			q.Set("status", *status)
		}
		path := "/v1/observability/traces"
		if enc := q.Encode(); enc != "" {
			path += "?" + enc
		}
		raw, err := obsDo(ctx, c, http.MethodGet, path, "", nil)
		if err != nil {
			return err
		}
		fmt.Fprintln(deps.Stdout, string(raw))
		return nil
	case "get":
		fs := flag.NewFlagSet("obs traces get", flag.ContinueOnError)
		cf := bindCommonFlags(fs, deps)
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if fs.NArg() != 1 {
			return fmt.Errorf("usage: aether obs traces get <trace-id>")
		}
		id := fs.Arg(0)
		c, err := obsClient(fs, cf, deps, "observability:traces/"+id+":read")
		if err != nil {
			return err
		}
		raw, err := obsDo(ctx, c, http.MethodGet, "/v1/observability/traces/"+url.PathEscape(id), "", nil)
		if err != nil {
			return err
		}
		fmt.Fprintln(deps.Stdout, string(raw))
		return nil
	default:
		return fmt.Errorf("unknown traces action %q", action)
	}
}

func runObsDrains(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: aether obs drains <list|get|create|update|delete|test|rotate-secret|deliveries>")
	}
	action, rest := args[0], args[1:]
	switch action {
	case "list":
		fs := flag.NewFlagSet("obs drains list", flag.ContinueOnError)
		cf := bindCommonFlags(fs, deps)
		if err := fs.Parse(rest); err != nil {
			return err
		}
		c, err := obsClient(fs, cf, deps, "observability:drains/*:read")
		if err != nil {
			return err
		}
		raw, err := obsDo(ctx, c, http.MethodGet, "/v1/observability/drains", "", nil)
		if err != nil {
			return err
		}
		fmt.Fprintln(deps.Stdout, string(raw))
		return nil
	case "get":
		fs := flag.NewFlagSet("obs drains get", flag.ContinueOnError)
		cf := bindCommonFlags(fs, deps)
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if fs.NArg() != 1 {
			return fmt.Errorf("usage: aether obs drains get <id>")
		}
		id := fs.Arg(0)
		c, err := obsClient(fs, cf, deps, "observability:drains/"+id+":read")
		if err != nil {
			return err
		}
		raw, err := obsDo(ctx, c, http.MethodGet, "/v1/observability/drains/"+url.PathEscape(id), "", nil)
		if err != nil {
			return err
		}
		fmt.Fprintln(deps.Stdout, string(raw))
		return nil
	case "create":
		fs := flag.NewFlagSet("obs drains create", flag.ContinueOnError)
		cf := bindCommonFlags(fs, deps)
		name := fs.String("name", "", "Drain name (required)")
		kind := fs.String("kind", "https_ndjson", "Destination kind (https_ndjson|otlp_http|s3_batch)")
		endpoint := fs.String("endpoint", "", "HTTPS endpoint URL")
		bucket := fs.String("s3-bucket", "", "S3 bucket name")
		region := fs.String("s3-region", "", "S3 region")
		prefix := fs.String("s3-prefix", "", "S3 key prefix")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if *name == "" {
			return fmt.Errorf("--name is required")
		}
		body := map[string]any{"name": *name, "destination_kind": *kind}
		if *kind == "s3_batch" {
			cfg := map[string]any{"bucket": *bucket, "region": *region}
			if *prefix != "" {
				cfg["prefix"] = *prefix
			}
			body["s3_config_json"] = cfg
		} else {
			body["endpoint_url"] = *endpoint
		}
		c, err := obsClient(fs, cf, deps, "observability:drains/*:create")
		if err != nil {
			return err
		}
		raw, err := obsDo(ctx, c, http.MethodPost, "/v1/observability/drains", *cf.IdempotencyKey, body)
		if err != nil {
			return err
		}
		fmt.Fprintln(deps.Stdout, string(raw))
		return nil
	case "update":
		fs := flag.NewFlagSet("obs drains update", flag.ContinueOnError)
		cf := bindCommonFlags(fs, deps)
		status := fs.String("status", "", "Status (active|paused)")
		endpoint := fs.String("endpoint", "", "HTTPS endpoint URL")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if fs.NArg() != 1 {
			return fmt.Errorf("usage: aether obs drains update <id> [--status active|paused]")
		}
		id := fs.Arg(0)
		body := map[string]any{}
		if *status != "" {
			body["status"] = *status
		}
		if *endpoint != "" {
			body["endpoint_url"] = *endpoint
		}
		c, err := obsClient(fs, cf, deps, "observability:drains/"+id+":update")
		if err != nil {
			return err
		}
		raw, err := obsDo(ctx, c, http.MethodPatch, "/v1/observability/drains/"+url.PathEscape(id), "", body)
		if err != nil {
			return err
		}
		fmt.Fprintln(deps.Stdout, string(raw))
		return nil
	case "delete":
		fs := flag.NewFlagSet("obs drains delete", flag.ContinueOnError)
		cf := bindCommonFlags(fs, deps)
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if fs.NArg() != 1 {
			return fmt.Errorf("usage: aether obs drains delete <id>")
		}
		id := fs.Arg(0)
		c, err := obsClient(fs, cf, deps, "observability:drains/"+id+":delete")
		if err != nil {
			return err
		}
		raw, err := obsDo(ctx, c, http.MethodDelete, "/v1/observability/drains/"+url.PathEscape(id), "", nil)
		if err != nil {
			return err
		}
		fmt.Fprintln(deps.Stdout, string(raw))
		return nil
	case "test":
		fs := flag.NewFlagSet("obs drains test", flag.ContinueOnError)
		cf := bindCommonFlags(fs, deps)
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if fs.NArg() != 1 {
			return fmt.Errorf("usage: aether obs drains test <id>")
		}
		id := fs.Arg(0)
		c, err := obsClient(fs, cf, deps, "observability:drains/"+id+":test")
		if err != nil {
			return err
		}
		raw, err := obsDo(ctx, c, http.MethodPost, "/v1/observability/drains/"+url.PathEscape(id)+"/test", "", nil)
		if err != nil {
			return err
		}
		fmt.Fprintln(deps.Stdout, string(raw))
		return nil
	case "rotate-secret":
		fs := flag.NewFlagSet("obs drains rotate-secret", flag.ContinueOnError)
		cf := bindCommonFlags(fs, deps)
		overlap := fs.Int("overlap-hours", 24, "Dual-signature overlap window in hours (1..72)")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if fs.NArg() != 1 {
			return fmt.Errorf("usage: aether obs drains rotate-secret <id>")
		}
		id := fs.Arg(0)
		c, err := obsClient(fs, cf, deps, "observability:drains/"+id+":rotate")
		if err != nil {
			return err
		}
		raw, err := obsDo(ctx, c, http.MethodPost, "/v1/observability/drains/"+url.PathEscape(id)+"/rotate-secret", *cf.IdempotencyKey, map[string]any{"overlap_hours": *overlap})
		if err != nil {
			return err
		}
		fmt.Fprintln(deps.Stdout, string(raw))
		return nil
	case "deliveries":
		fs := flag.NewFlagSet("obs drains deliveries", flag.ContinueOnError)
		cf := bindCommonFlags(fs, deps)
		limit := fs.Int("limit", 50, "Max delivery summaries")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if fs.NArg() != 1 {
			return fmt.Errorf("usage: aether obs drains deliveries <id>")
		}
		id := fs.Arg(0)
		c, err := obsClient(fs, cf, deps, "observability:drains/"+id+":read")
		if err != nil {
			return err
		}
		raw, err := obsDo(ctx, c, http.MethodGet, "/v1/observability/drains/"+url.PathEscape(id)+"/deliveries?limit="+strconv.Itoa(*limit), "", nil)
		if err != nil {
			return err
		}
		fmt.Fprintln(deps.Stdout, string(raw))
		return nil
	default:
		return fmt.Errorf("unknown drains action %q", action)
	}
}

func runObsAlerts(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: aether obs alerts <list|get|create|update|delete>")
	}
	action, rest := args[0], args[1:]
	switch action {
	case "list":
		fs := flag.NewFlagSet("obs alerts list", flag.ContinueOnError)
		cf := bindCommonFlags(fs, deps)
		if err := fs.Parse(rest); err != nil {
			return err
		}
		c, err := obsClient(fs, cf, deps, "observability:alerts/*:read")
		if err != nil {
			return err
		}
		raw, err := obsDo(ctx, c, http.MethodGet, "/v1/observability/alerts/rules", "", nil)
		if err != nil {
			return err
		}
		fmt.Fprintln(deps.Stdout, string(raw))
		return nil
	case "get":
		fs := flag.NewFlagSet("obs alerts get", flag.ContinueOnError)
		cf := bindCommonFlags(fs, deps)
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if fs.NArg() != 1 {
			return fmt.Errorf("usage: aether obs alerts get <id>")
		}
		id := fs.Arg(0)
		c, err := obsClient(fs, cf, deps, "observability:alerts/"+id+":read")
		if err != nil {
			return err
		}
		raw, err := obsDo(ctx, c, http.MethodGet, "/v1/observability/alerts/rules/"+url.PathEscape(id), "", nil)
		if err != nil {
			return err
		}
		fmt.Fprintln(deps.Stdout, string(raw))
		return nil
	case "create":
		fs := flag.NewFlagSet("obs alerts create", flag.ContinueOnError)
		cf := bindCommonFlags(fs, deps)
		name := fs.String("name", "", "Rule name (required)")
		metric := fs.String("metric", "log_error_count", "Allowlisted metric")
		op := fs.String("operator", "gt", "Operator (gt|gte|lt|lte)")
		threshold := fs.Float64("threshold", 1, "Threshold value")
		severity := fs.String("severity", "warning", "Severity (info|warning|critical)")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if *name == "" {
			return fmt.Errorf("--name is required")
		}
		c, err := obsClient(fs, cf, deps, "observability:alerts/*:create")
		if err != nil {
			return err
		}
		body := map[string]any{
			"name":      *name,
			"metric":    *metric,
			"operator":  *op,
			"threshold": *threshold,
			"severity":  *severity,
		}
		raw, err := obsDo(ctx, c, http.MethodPost, "/v1/observability/alerts/rules", *cf.IdempotencyKey, body)
		if err != nil {
			return err
		}
		fmt.Fprintln(deps.Stdout, string(raw))
		return nil
	case "update":
		fs := flag.NewFlagSet("obs alerts update", flag.ContinueOnError)
		cf := bindCommonFlags(fs, deps)
		enabled := fs.Bool("enabled", true, "Enabled state")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if fs.NArg() != 1 {
			return fmt.Errorf("usage: aether obs alerts update <id>")
		}
		id := fs.Arg(0)
		c, err := obsClient(fs, cf, deps, "observability:alerts/"+id+":update")
		if err != nil {
			return err
		}
		raw, err := obsDo(ctx, c, http.MethodPatch, "/v1/observability/alerts/rules/"+url.PathEscape(id), "", map[string]any{"enabled": *enabled})
		if err != nil {
			return err
		}
		fmt.Fprintln(deps.Stdout, string(raw))
		return nil
	case "delete":
		fs := flag.NewFlagSet("obs alerts delete", flag.ContinueOnError)
		cf := bindCommonFlags(fs, deps)
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if fs.NArg() != 1 {
			return fmt.Errorf("usage: aether obs alerts delete <id>")
		}
		id := fs.Arg(0)
		c, err := obsClient(fs, cf, deps, "observability:alerts/"+id+":delete")
		if err != nil {
			return err
		}
		raw, err := obsDo(ctx, c, http.MethodDelete, "/v1/observability/alerts/rules/"+url.PathEscape(id), "", nil)
		if err != nil {
			return err
		}
		fmt.Fprintln(deps.Stdout, string(raw))
		return nil
	default:
		return fmt.Errorf("unknown alerts action %q", action)
	}
}

func runObsIncidents(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: aether obs incidents <list|ack>")
	}
	action, rest := args[0], args[1:]
	switch action {
	case "list":
		fs := flag.NewFlagSet("obs incidents list", flag.ContinueOnError)
		cf := bindCommonFlags(fs, deps)
		status := fs.String("status", "", "Status filter (firing|acknowledged|resolved)")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		c, err := obsClient(fs, cf, deps, "observability:alerts/*:read")
		if err != nil {
			return err
		}
		path := "/v1/observability/alerts/incidents"
		if *status != "" {
			path += "?status=" + url.QueryEscape(*status)
		}
		raw, err := obsDo(ctx, c, http.MethodGet, path, "", nil)
		if err != nil {
			return err
		}
		fmt.Fprintln(deps.Stdout, string(raw))
		return nil
	case "ack":
		fs := flag.NewFlagSet("obs incidents ack", flag.ContinueOnError)
		cf := bindCommonFlags(fs, deps)
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if fs.NArg() != 1 {
			return fmt.Errorf("usage: aether obs incidents ack <id>")
		}
		id := fs.Arg(0)
		c, err := obsClient(fs, cf, deps, "observability:alerts/"+id+":ack")
		if err != nil {
			return err
		}
		raw, err := obsDo(ctx, c, http.MethodPost, "/v1/observability/alerts/incidents/"+url.PathEscape(id)+"/ack", "", nil)
		if err != nil {
			return err
		}
		fmt.Fprintln(deps.Stdout, string(raw))
		return nil
	default:
		return fmt.Errorf("unknown incidents action %q", action)
	}
}

func runObsSilences(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: aether obs silences <list|create|delete>")
	}
	action, rest := args[0], args[1:]
	switch action {
	case "list":
		fs := flag.NewFlagSet("obs silences list", flag.ContinueOnError)
		cf := bindCommonFlags(fs, deps)
		if err := fs.Parse(rest); err != nil {
			return err
		}
		c, err := obsClient(fs, cf, deps, "observability:alerts/*:read")
		if err != nil {
			return err
		}
		raw, err := obsDo(ctx, c, http.MethodGet, "/v1/observability/alerts/silences", "", nil)
		if err != nil {
			return err
		}
		fmt.Fprintln(deps.Stdout, string(raw))
		return nil
	case "create":
		fs := flag.NewFlagSet("obs silences create", flag.ContinueOnError)
		cf := bindCommonFlags(fs, deps)
		ruleID := fs.String("rule-id", "", "Optional rule ID")
		reason := fs.String("reason", "", "Reason (required)")
		startsAt := fs.String("starts-at", "", "RFC3339 start timestamp (required)")
		endsAt := fs.String("ends-at", "", "RFC3339 end timestamp (required)")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if *reason == "" || *startsAt == "" || *endsAt == "" {
			return fmt.Errorf("--reason, --starts-at, and --ends-at are required")
		}
		matcher := map[string]any{}
		if *ruleID != "" {
			matcher["rule_id"] = *ruleID
		}
		body := map[string]any{
			"matcher_json": matcher,
			"reason":       *reason,
			"starts_at":    *startsAt,
			"ends_at":      *endsAt,
		}
		c, err := obsClient(fs, cf, deps, "observability:alerts/*:create")
		if err != nil {
			return err
		}
		raw, err := obsDo(ctx, c, http.MethodPost, "/v1/observability/alerts/silences", *cf.IdempotencyKey, body)
		if err != nil {
			return err
		}
		fmt.Fprintln(deps.Stdout, string(raw))
		return nil
	case "delete":
		fs := flag.NewFlagSet("obs silences delete", flag.ContinueOnError)
		cf := bindCommonFlags(fs, deps)
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if fs.NArg() != 1 {
			return fmt.Errorf("usage: aether obs silences delete <id>")
		}
		id := fs.Arg(0)
		c, err := obsClient(fs, cf, deps, "observability:alerts/"+id+":delete")
		if err != nil {
			return err
		}
		raw, err := obsDo(ctx, c, http.MethodDelete, "/v1/observability/alerts/silences/"+url.PathEscape(id), "", nil)
		if err != nil {
			return err
		}
		fmt.Fprintln(deps.Stdout, string(raw))
		return nil
	default:
		return fmt.Errorf("unknown silences action %q", action)
	}
}
