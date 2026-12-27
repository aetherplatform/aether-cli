package cli

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/aetherplatform/aether-cli/internal/client"
)

const workflowsAudience = "aether-workflows"

func workflowsClient(fs *flag.FlagSet, cf CommonFlags, deps Deps, scope string) (*client.Client, error) {
	c, _, err := buildPlatformClient(fs, cf, deps, "workflows", workflowsAudience, scope, false)
	return c, err
}

func workflowsIdemKey(cf CommonFlags) string {
	if k := idemKey(cf); k != "" {
		return k
	}
	buf := make([]byte, 8)
	_, _ = rand.Read(buf)
	return "cli_wf_" + hex.EncodeToString(buf)
}

func workflowsDo(ctx context.Context, c *client.Client, method, path, idem string, body any) ([]byte, error) {
	var out json.RawMessage
	if err := c.DoJSON(ctx, method, path, idem, body, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// extractLeadingID splits a leading positional ID (if it doesn't start with '-')
// from flags so both `aether workflows get wfl_1 --token t` and
// `aether workflows get --token t wfl_1` work seamlessly with stdlib flag.
func extractLeadingID(args []string) (string, []string) {
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		return args[0], args[1:]
	}
	return "", args
}

func runWorkflows(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(deps.Stdout, `Usage: aether workflows <command> [flags]

Commands:
  create         --name N --url URL [--description D] [--trigger-pattern P] [--max-concurrency N] [--step-timeout-ms MS] [--step-max-attempts N] [--retention S] [--header K=V]...
  list           [--status active|paused|paused_circuit_open] [--limit N]
  get            <workflow-id>
  update         <workflow-id> [--url URL] [--description D] [--trigger-pattern P] [--max-concurrency N] [--step-timeout-ms MS] [--step-max-attempts N] [--retention S] [--header K=V]...
  delete         <workflow-id>
  pause          <workflow-id>
  resume         <workflow-id>
  rotate-secret  <workflow-id>
  trigger        <workflow-id> [--input JSON] [--delay S]
  runs           list <workflow-id> [--status S] [--limit N] | get <run-id> | cancel <run-id> | replay <run-id> [--from-step S]
  events         publish --name N [--match-key K] [--payload JSON]
  audit          <workflow-id> [--limit N]
  metrics        <workflow-id>`)
		return nil
	}

	sub, rest := args[0], args[1:]
	switch sub {
	case "create":
		return runWorkflowsCreate(ctx, rest, deps)
	case "list":
		return runWorkflowsList(ctx, rest, deps)
	case "get":
		return runWorkflowsSimpleID(ctx, rest, deps, http.MethodGet, "", "workflows:workflows/%s:read", "workflows get")
	case "update":
		return runWorkflowsUpdate(ctx, rest, deps)
	case "delete":
		return runWorkflowsSimpleID(ctx, rest, deps, http.MethodDelete, "", "workflows:workflows/%s:delete", "workflows delete")
	case "pause":
		return runWorkflowsSimpleID(ctx, rest, deps, http.MethodPost, "/pause", "workflows:workflows/%s:manage", "workflows pause")
	case "resume":
		return runWorkflowsSimpleID(ctx, rest, deps, http.MethodPost, "/resume", "workflows:workflows/%s:manage", "workflows resume")
	case "rotate-secret":
		return runWorkflowsSimpleID(ctx, rest, deps, http.MethodPost, "/rotate-secret", "workflows:workflows/%s:rotate", "workflows rotate-secret")
	case "trigger":
		return runWorkflowsTrigger(ctx, rest, deps)
	case "runs":
		return runWorkflowsRuns(ctx, rest, deps)
	case "events", "event":
		return runWorkflowsEvents(ctx, rest, deps)
	case "audit":
		return runWorkflowsAudit(ctx, rest, deps)
	case "metrics":
		return runWorkflowsSimpleID(ctx, rest, deps, http.MethodGet, "/metrics", "workflows:workflows/%s:read", "workflows metrics")
	default:
		return fmt.Errorf("unknown workflows subcommand %q (run 'aether workflows --help')", sub)
	}
}

func runWorkflowsSimpleID(ctx context.Context, args []string, deps Deps, method, suffix, scopeFmt, label string) error {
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
		return fmt.Errorf("usage: aether %s <workflow-id>", label)
	}
	c, err := workflowsClient(fs, cf, deps, fmt.Sprintf(scopeFmt, id))
	if err != nil {
		return err
	}
	raw, err := workflowsDo(ctx, c, method, "/v1/workflows/"+url.PathEscape(id)+suffix, idemKey(cf), nil)
	if err != nil {
		return err
	}
	return printRaw(deps, raw)
}

func runWorkflowsCreate(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("workflows create", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	name := fs.String("name", "", "workflow name")
	endpointURL := fs.String("url", "", "HTTPS worker endpoint URL")
	description := fs.String("description", "", "optional workflow description")
	triggerPattern := fs.String("trigger-pattern", "", "optional trigger event pattern")
	maxConc := fs.Int("max-concurrency", 10, "max concurrent runs (1..50)")
	timeoutMs := fs.Int("step-timeout-ms", 30000, "step timeout in ms (1000..120000)")
	maxAttempts := fs.Int("step-max-attempts", 5, "max step attempts (1..20)")
	retention := fs.Int("retention", 604800, "run retention seconds (3600..2592000)")
	headers := kvFlag{}
	fs.Var(headers, "header", "custom outbound auth header KEY=VALUE (repeatable)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*name) == "" || strings.TrimSpace(*endpointURL) == "" {
		return fmt.Errorf("workflows create requires --name and --url")
	}
	body := map[string]any{
		"name":              strings.TrimSpace(*name),
		"endpoint_url":      strings.TrimSpace(*endpointURL),
		"max_concurrency":   *maxConc,
		"step_timeout_ms":   *timeoutMs,
		"step_max_attempts": *maxAttempts,
		"retention_seconds": *retention,
	}
	if *description != "" {
		body["description"] = *description
	}
	if *triggerPattern != "" {
		body["trigger_event_pattern"] = *triggerPattern
	}
	if len(headers) > 0 {
		body["auth_headers"] = map[string]string(headers)
	}
	c, err := workflowsClient(fs, cf, deps, "workflows:workflows/*:write")
	if err != nil {
		return err
	}
	raw, err := workflowsDo(ctx, c, http.MethodPost, "/v1/workflows", workflowsIdemKey(cf), body)
	if err != nil {
		return err
	}
	return printRaw(deps, raw)
}

func runWorkflowsList(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("workflows list", flag.ContinueOnError)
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
	path := "/v1/workflows"
	if enc := q.Encode(); enc != "" {
		path += "?" + enc
	}
	c, err := workflowsClient(fs, cf, deps, "workflows:workflows/*:read")
	if err != nil {
		return err
	}
	raw, err := workflowsDo(ctx, c, http.MethodGet, path, "", nil)
	if err != nil {
		return err
	}
	return printRaw(deps, raw)
}

func runWorkflowsUpdate(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("workflows update", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	endpointURL := fs.String("url", "", "new HTTPS worker endpoint URL")
	description := fs.String("description", "", "new description")
	triggerPattern := fs.String("trigger-pattern", "", "new trigger event pattern")
	maxConc := fs.Int("max-concurrency", 0, "max concurrent runs (1..50)")
	timeoutMs := fs.Int("step-timeout-ms", 0, "step timeout in ms (1000..120000)")
	maxAttempts := fs.Int("step-max-attempts", 0, "max step attempts (1..20)")
	retention := fs.Int("retention", 0, "run retention seconds (3600..2592000)")
	headers := kvFlag{}
	fs.Var(headers, "header", "custom outbound auth header KEY=VALUE (repeatable)")
	id, flagArgs := extractLeadingID(args)
	if err := fs.Parse(flagArgs); err != nil {
		return err
	}
	if id == "" && fs.NArg() > 0 {
		id = fs.Arg(0)
	}
	if id == "" {
		return fmt.Errorf("usage: aether workflows update <workflow-id> [flags]")
	}
	body := map[string]any{}
	if *endpointURL != "" {
		body["endpoint_url"] = *endpointURL
	}
	if *description != "" {
		body["description"] = *description
	}
	if *triggerPattern != "" {
		body["trigger_event_pattern"] = *triggerPattern
	}
	if *maxConc > 0 {
		body["max_concurrency"] = *maxConc
	}
	if *timeoutMs > 0 {
		body["step_timeout_ms"] = *timeoutMs
	}
	if *maxAttempts > 0 {
		body["step_max_attempts"] = *maxAttempts
	}
	if *retention > 0 {
		body["retention_seconds"] = *retention
	}
	if len(headers) > 0 {
		body["auth_headers"] = map[string]string(headers)
	}
	c, err := workflowsClient(fs, cf, deps, fmt.Sprintf("workflows:workflows/%s:write", id))
	if err != nil {
		return err
	}
	raw, err := workflowsDo(ctx, c, http.MethodPatch, "/v1/workflows/"+url.PathEscape(id), "", body)
	if err != nil {
		return err
	}
	return printRaw(deps, raw)
}

func runWorkflowsTrigger(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("workflows trigger", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	inputStr := fs.String("input", "{}", "JSON input object")
	delay := fs.Int("delay", 0, "optional delay in seconds (0..2592000)")
	id, flagArgs := extractLeadingID(args)
	if err := fs.Parse(flagArgs); err != nil {
		return err
	}
	if id == "" && fs.NArg() > 0 {
		id = fs.Arg(0)
	}
	if id == "" {
		return fmt.Errorf("usage: aether workflows trigger <workflow-id> [--input JSON] [--delay S]")
	}
	var input map[string]any
	if err := json.Unmarshal([]byte(*inputStr), &input); err != nil {
		return fmt.Errorf("invalid --input JSON: %w", err)
	}
	body := map[string]any{"input": input}
	if *delay > 0 {
		body["delay_seconds"] = *delay
	}
	c, err := workflowsClient(fs, cf, deps, "workflows:runs/*:write")
	if err != nil {
		return err
	}
	raw, err := workflowsDo(ctx, c, http.MethodPost, "/v1/workflows/"+url.PathEscape(id)+"/runs", workflowsIdemKey(cf), body)
	if err != nil {
		return err
	}
	return printRaw(deps, raw)
}

func runWorkflowsRuns(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: aether workflows runs <list|get|cancel|replay> ...")
	}
	action, rest := args[0], args[1:]
	switch action {
	case "list":
		fs := flag.NewFlagSet("workflows runs list", flag.ContinueOnError)
		fs.SetOutput(deps.Stderr)
		cf := bindCommonFlags(fs, deps)
		status := fs.String("status", "", "filter by run status")
		limit := fs.Int("limit", 50, "max items (1..100)")
		id, flagArgs := extractLeadingID(rest)
		if err := fs.Parse(flagArgs); err != nil {
			return err
		}
		if id == "" && fs.NArg() > 0 {
			id = fs.Arg(0)
		}
		if id == "" {
			return fmt.Errorf("usage: aether workflows runs list <workflow-id> [--status S] [--limit N]")
		}
		q := url.Values{}
		if *status != "" {
			q.Set("status", *status)
		}
		if *limit > 0 {
			q.Set("limit", strconv.Itoa(*limit))
		}
		path := "/v1/workflows/" + url.PathEscape(id) + "/runs"
		if enc := q.Encode(); enc != "" {
			path += "?" + enc
		}
		c, err := workflowsClient(fs, cf, deps, "workflows:runs/*:read")
		if err != nil {
			return err
		}
		raw, err := workflowsDo(ctx, c, http.MethodGet, path, "", nil)
		if err != nil {
			return err
		}
		return printRaw(deps, raw)

	case "get":
		fs := flag.NewFlagSet("workflows runs get", flag.ContinueOnError)
		fs.SetOutput(deps.Stderr)
		cf := bindCommonFlags(fs, deps)
		runID, flagArgs := extractLeadingID(rest)
		if err := fs.Parse(flagArgs); err != nil {
			return err
		}
		if runID == "" && fs.NArg() > 0 {
			runID = fs.Arg(0)
		}
		if runID == "" {
			return fmt.Errorf("usage: aether workflows runs get <run-id>")
		}
		c, err := workflowsClient(fs, cf, deps, fmt.Sprintf("workflows:runs/%s:read", runID))
		if err != nil {
			return err
		}
		raw, err := workflowsDo(ctx, c, http.MethodGet, "/v1/workflows/runs/"+url.PathEscape(runID), "", nil)
		if err != nil {
			return err
		}
		return printRaw(deps, raw)

	case "cancel":
		fs := flag.NewFlagSet("workflows runs cancel", flag.ContinueOnError)
		fs.SetOutput(deps.Stderr)
		cf := bindCommonFlags(fs, deps)
		runID, flagArgs := extractLeadingID(rest)
		if err := fs.Parse(flagArgs); err != nil {
			return err
		}
		if runID == "" && fs.NArg() > 0 {
			runID = fs.Arg(0)
		}
		if runID == "" {
			return fmt.Errorf("usage: aether workflows runs cancel <run-id>")
		}
		c, err := workflowsClient(fs, cf, deps, fmt.Sprintf("workflows:runs/%s:manage", runID))
		if err != nil {
			return err
		}
		raw, err := workflowsDo(ctx, c, http.MethodPost, "/v1/workflows/runs/"+url.PathEscape(runID)+"/cancel", idemKey(cf), nil)
		if err != nil {
			return err
		}
		return printRaw(deps, raw)

	case "replay":
		fs := flag.NewFlagSet("workflows runs replay", flag.ContinueOnError)
		fs.SetOutput(deps.Stderr)
		cf := bindCommonFlags(fs, deps)
		fromStep := fs.String("from-step", "", "optional step ID to replay from")
		runID, flagArgs := extractLeadingID(rest)
		if err := fs.Parse(flagArgs); err != nil {
			return err
		}
		if runID == "" && fs.NArg() > 0 {
			runID = fs.Arg(0)
		}
		if runID == "" {
			return fmt.Errorf("usage: aether workflows runs replay <run-id> [--from-step S]")
		}
		body := map[string]any{}
		if *fromStep != "" {
			body["from_step_id"] = *fromStep
		}
		c, err := workflowsClient(fs, cf, deps, fmt.Sprintf("workflows:runs/%s:write", runID))
		if err != nil {
			return err
		}
		raw, err := workflowsDo(ctx, c, http.MethodPost, "/v1/workflows/runs/"+url.PathEscape(runID)+"/replay", workflowsIdemKey(cf), body)
		if err != nil {
			return err
		}
		return printRaw(deps, raw)

	default:
		return fmt.Errorf("unknown workflows runs subcommand %q", action)
	}
}

func runWorkflowsEvents(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 || args[0] != "publish" {
		return fmt.Errorf("usage: aether workflows events publish --name N [--match-key K] [--payload JSON]")
	}
	fs := flag.NewFlagSet("workflows events publish", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	name := fs.String("name", "", "event name")
	matchKey := fs.String("match-key", "", "exact match key")
	payloadStr := fs.String("payload", "{}", "JSON payload object")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if strings.TrimSpace(*name) == "" {
		return fmt.Errorf("workflows events publish requires --name")
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(*payloadStr), &payload); err != nil {
		return fmt.Errorf("invalid --payload JSON: %w", err)
	}
	body := map[string]any{
		"event_name": strings.TrimSpace(*name),
		"match_key":  *matchKey,
		"payload":    payload,
	}
	c, err := workflowsClient(fs, cf, deps, "workflows:events/*:write")
	if err != nil {
		return err
	}
	raw, err := workflowsDo(ctx, c, http.MethodPost, "/v1/workflows/events", workflowsIdemKey(cf), body)
	if err != nil {
		return err
	}
	return printRaw(deps, raw)
}

func runWorkflowsAudit(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("workflows audit", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	limit := fs.Int("limit", 50, "max entries (1..100)")
	id, flagArgs := extractLeadingID(args)
	if err := fs.Parse(flagArgs); err != nil {
		return err
	}
	if id == "" && fs.NArg() > 0 {
		id = fs.Arg(0)
	}
	if id == "" {
		return fmt.Errorf("usage: aether workflows audit <workflow-id> [--limit N]")
	}
	path := fmt.Sprintf("/v1/workflows/%s/audit-logs?limit=%d", url.PathEscape(id), *limit)
	c, err := workflowsClient(fs, cf, deps, fmt.Sprintf("workflows:workflows/%s:read", id))
	if err != nil {
		return err
	}
	raw, err := workflowsDo(ctx, c, http.MethodGet, path, "", nil)
	if err != nil {
		return err
	}
	return printRaw(deps, raw)
}
