package cli

import (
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

const queuesAudience = "aether-queues"

type kvFlag map[string]string

func (k kvFlag) String() string { return "" }
func (k kvFlag) Set(val string) error {
	parts := strings.SplitN(val, "=", 2)
	if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" {
		return fmt.Errorf("invalid header %q (expected KEY=VALUE)", val)
	}
	k[strings.TrimSpace(parts[0])] = parts[1]
	return nil
}

func queuesClient(fs *flag.FlagSet, cf CommonFlags, deps Deps, scope string) (*client.Client, error) {
	c, _, err := buildPlatformClient(fs, cf, deps, "queues", queuesAudience, scope, false)
	return c, err
}

func idemKey(cf CommonFlags) string {
	if cf.IdempotencyKey == nil {
		return ""
	}
	return *cf.IdempotencyKey
}

func queuesDo(ctx context.Context, c *client.Client, method, path, idem string, body any) ([]byte, error) {
	var out json.RawMessage
	if err := c.DoJSON(ctx, method, path, idem, body, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func printRaw(deps Deps, raw []byte) error {
	_, err := fmt.Fprintln(deps.Stdout, string(raw))
	return err
}

func runQueues(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(deps.Stdout, `Usage: aether queues <command> [flags]

Commands:
  create         --name N --mode pull|push [--push-url U] [--visibility S] [--max-attempts N] [--retention S] [--dlq-retention S] [--push-timeout-ms MS] [--push-concurrency N] [--header K=V]...
  list           [--mode pull|push] [--status active|paused|paused_circuit_open] [--limit N] [--cursor C]
  get            <queue-id>
  update         <queue-id> [--visibility S] [--max-attempts N] [--retention S] [--dlq-retention S] [--push-url U] [--push-timeout-ms MS] [--push-concurrency N]
  delete         <queue-id>
  pause          <queue-id>
  resume         <queue-id>
  purge          <queue-id>
  rotate-secret  <queue-id>
  enqueue        <queue-id> --payload JSON [--priority 0..9] [--delay S] [--deliver-at ISO] [--dedup-key K] [--dedup-ttl S] [--max-attempts N]
  enqueue-batch  <queue-id> --messages JSON_ARRAY
  message        get <queue-id> <message-id> | cancel <queue-id> <message-id>
  lease          <queue-id> [--batch-size 1..10] [--wait 0..20] [--visibility S]
  ack            <queue-id> <message-id> --lease-token TOKEN
  nack           <queue-id> <message-id> --lease-token TOKEN [--delay S] [--dead-letter] [--reason MSG]
  touch          <queue-id> <message-id> --lease-token TOKEN [--visibility S]
  dlq            list <queue-id> | get <queue-id> <dlq-id> | redrive <queue-id> <dlq-id> | redrive-batch <queue-id> [--limit N] [--ids a,b] | delete <queue-id> <dlq-id>`)
		return nil
	}

	sub, rest := args[0], args[1:]
	switch sub {
	case "create":
		return runQueuesCreate(ctx, rest, deps)
	case "list":
		return runQueuesList(ctx, rest, deps)
	case "get":
		return runQueuesSimpleID(ctx, rest, deps, http.MethodGet, "", "queues:queues/%s:read", "queues get")
	case "update":
		return runQueuesUpdate(ctx, rest, deps)
	case "delete":
		return runQueuesSimpleID(ctx, rest, deps, http.MethodDelete, "", "queues:queues/%s:delete", "queues delete")
	case "pause":
		return runQueuesSimpleID(ctx, rest, deps, http.MethodPost, "/pause", "queues:queues/%s:manage", "queues pause")
	case "resume":
		return runQueuesSimpleID(ctx, rest, deps, http.MethodPost, "/resume", "queues:queues/%s:manage", "queues resume")
	case "purge":
		return runQueuesSimpleID(ctx, rest, deps, http.MethodPost, "/purge", "queues:queues/%s:manage", "queues purge")
	case "rotate-secret":
		return runQueuesSimpleID(ctx, rest, deps, http.MethodPost, "/rotate-secret", "queues:queues/%s:rotate", "queues rotate-secret")
	case "enqueue":
		return runQueuesEnqueue(ctx, rest, deps)
	case "enqueue-batch":
		return runQueuesEnqueueBatch(ctx, rest, deps)
	case "message":
		return runQueuesMessage(ctx, rest, deps)
	case "lease":
		return runQueuesLease(ctx, rest, deps)
	case "ack":
		return runQueuesAck(ctx, rest, deps)
	case "nack":
		return runQueuesNack(ctx, rest, deps)
	case "touch":
		return runQueuesTouch(ctx, rest, deps)
	case "dlq":
		return runQueuesDLQ(ctx, rest, deps)
	default:
		return fmt.Errorf("unknown queues subcommand %q (run 'aether queues --help')", sub)
	}
}

func runQueuesCreate(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("queues create", flag.ContinueOnError)
	cf := bindCommonFlags(fs, deps)
	name := fs.String("name", "", "Queue name")
	mode := fs.String("mode", "pull", "Delivery mode (pull|push)")
	pushURL := fs.String("push-url", "", "HTTPS endpoint URL for push queues")
	vis := fs.Int("visibility", 0, "Visibility timeout in seconds")
	maxAttempts := fs.Int("max-attempts", 0, "Max delivery attempts")
	retention := fs.Int("retention", 0, "Message retention in seconds")
	dlqRetention := fs.Int("dlq-retention", 0, "DLQ retention in seconds")
	pushTimeout := fs.Int("push-timeout-ms", 0, "Push timeout in ms")
	pushConc := fs.Int("push-concurrency", 0, "Max concurrent push deliveries")
	headers := kvFlag{}
	fs.Var(headers, "header", "Custom push header KEY=VALUE (repeatable)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *name == "" {
		return fmt.Errorf("--name is required")
	}
	body := map[string]any{
		"name":          *name,
		"delivery_mode": *mode,
	}
	if *pushURL != "" {
		body["push_endpoint_url"] = *pushURL
	}
	if *vis > 0 {
		body["visibility_timeout_seconds"] = *vis
	}
	if *maxAttempts > 0 {
		body["max_attempts"] = *maxAttempts
	}
	if *retention > 0 {
		body["retention_seconds"] = *retention
	}
	if *dlqRetention > 0 {
		body["dlq_retention_seconds"] = *dlqRetention
	}
	if *pushTimeout > 0 {
		body["push_timeout_ms"] = *pushTimeout
	}
	if *pushConc > 0 {
		body["push_max_concurrency"] = *pushConc
	}
	if len(headers) > 0 {
		body["push_auth_headers"] = map[string]string(headers)
	}
	c, err := queuesClient(fs, cf, deps, "queues:queues/*:create")
	if err != nil {
		return err
	}
	raw, err := queuesDo(ctx, c, http.MethodPost, "/v1/queues", idemKey(cf), body)
	if err != nil {
		return err
	}
	return printRaw(deps, raw)
}

func runQueuesList(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("queues list", flag.ContinueOnError)
	cf := bindCommonFlags(fs, deps)
	mode := fs.String("mode", "", "Delivery mode filter")
	status := fs.String("status", "", "Status filter")
	limit := fs.Int("limit", 50, "Page limit")
	cursor := fs.String("cursor", "", "Pagination cursor")
	if err := fs.Parse(args); err != nil {
		return err
	}
	c, err := queuesClient(fs, cf, deps, "queues:queues/*:read")
	if err != nil {
		return err
	}
	q := url.Values{}
	if *mode != "" {
		q.Set("delivery_mode", *mode)
	}
	if *status != "" {
		q.Set("status", *status)
	}
	if *limit > 0 {
		q.Set("limit", strconv.Itoa(*limit))
	}
	if *cursor != "" {
		q.Set("cursor", *cursor)
	}
	path := "/v1/queues"
	if enc := q.Encode(); enc != "" {
		path += "?" + enc
	}
	raw, err := queuesDo(ctx, c, http.MethodGet, path, "", nil)
	if err != nil {
		return err
	}
	return printRaw(deps, raw)
}

func runQueuesSimpleID(ctx context.Context, args []string, deps Deps, method, suffix, scopeFmt, name string) error {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	cf := bindCommonFlags(fs, deps)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return fmt.Errorf("usage: aether %s <queue-id>", name)
	}
	id := fs.Arg(0)
	c, err := queuesClient(fs, cf, deps, fmt.Sprintf(scopeFmt, id))
	if err != nil {
		return err
	}
	path := "/v1/queues/" + url.PathEscape(id) + suffix
	idem := ""
	if method != http.MethodGet {
		idem = idemKey(cf)
	}
	raw, err := queuesDo(ctx, c, method, path, idem, nil)
	if err != nil {
		return err
	}
	return printRaw(deps, raw)
}

func runQueuesUpdate(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("queues update", flag.ContinueOnError)
	cf := bindCommonFlags(fs, deps)
	vis := fs.Int("visibility", 0, "Visibility timeout in seconds")
	maxAttempts := fs.Int("max-attempts", 0, "Max delivery attempts")
	retention := fs.Int("retention", 0, "Message retention in seconds")
	dlqRetention := fs.Int("dlq-retention", 0, "DLQ retention in seconds")
	pushURL := fs.String("push-url", "", "HTTPS endpoint URL")
	pushTimeout := fs.Int("push-timeout-ms", 0, "Push timeout in ms")
	pushConc := fs.Int("push-concurrency", 0, "Max concurrent push deliveries")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return fmt.Errorf("usage: aether queues update <queue-id> [flags]")
	}
	id := fs.Arg(0)
	body := map[string]any{}
	if *vis > 0 {
		body["visibility_timeout_seconds"] = *vis
	}
	if *maxAttempts > 0 {
		body["max_attempts"] = *maxAttempts
	}
	if *retention > 0 {
		body["retention_seconds"] = *retention
	}
	if *dlqRetention > 0 {
		body["dlq_retention_seconds"] = *dlqRetention
	}
	if *pushURL != "" {
		body["push_endpoint_url"] = *pushURL
	}
	if *pushTimeout > 0 {
		body["push_timeout_ms"] = *pushTimeout
	}
	if *pushConc > 0 {
		body["push_max_concurrency"] = *pushConc
	}
	c, err := queuesClient(fs, cf, deps, fmt.Sprintf("queues:queues/%s:update", id))
	if err != nil {
		return err
	}
	raw, err := queuesDo(ctx, c, http.MethodPatch, "/v1/queues/"+url.PathEscape(id), idemKey(cf), body)
	if err != nil {
		return err
	}
	return printRaw(deps, raw)
}

func runQueuesEnqueue(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("queues enqueue", flag.ContinueOnError)
	cf := bindCommonFlags(fs, deps)
	payloadStr := fs.String("payload", "", "JSON object payload")
	priority := fs.Int("priority", -1, "Priority 0..9")
	delay := fs.Int("delay", 0, "Delay in seconds")
	deliverAt := fs.String("deliver-at", "", "RFC3339 deliver_at timestamp")
	dedupKey := fs.String("dedup-key", "", "Deduplication key")
	dedupTTL := fs.Int("dedup-ttl", 0, "Deduplication TTL seconds")
	maxAttempts := fs.Int("max-attempts", 0, "Override max attempts")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() < 1 || *payloadStr == "" {
		return fmt.Errorf("usage: aether queues enqueue <queue-id> --payload <json>")
	}
	id := fs.Arg(0)
	var payload map[string]any
	if err := json.Unmarshal([]byte(*payloadStr), &payload); err != nil {
		return fmt.Errorf("invalid --payload JSON object: %w", err)
	}
	body := map[string]any{"payload": payload}
	if *priority >= 0 {
		body["priority"] = *priority
	}
	if *delay > 0 {
		body["delay_seconds"] = *delay
	}
	if *deliverAt != "" {
		body["deliver_at"] = *deliverAt
	}
	if *dedupKey != "" {
		body["deduplication_key"] = *dedupKey
	}
	if *dedupTTL > 0 {
		body["deduplication_ttl_seconds"] = *dedupTTL
	}
	if *maxAttempts > 0 {
		body["max_attempts"] = *maxAttempts
	}
	c, err := queuesClient(fs, cf, deps, "queues:messages/*:publish")
	if err != nil {
		return err
	}
	raw, err := queuesDo(ctx, c, http.MethodPost, "/v1/queues/"+url.PathEscape(id)+"/messages", idemKey(cf), body)
	if err != nil {
		return err
	}
	return printRaw(deps, raw)
}

func runQueuesEnqueueBatch(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("queues enqueue-batch", flag.ContinueOnError)
	cf := bindCommonFlags(fs, deps)
	messagesStr := fs.String("messages", "", "JSON array of enqueue request objects")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() < 1 || *messagesStr == "" {
		return fmt.Errorf("usage: aether queues enqueue-batch <queue-id> --messages <json-array>")
	}
	id := fs.Arg(0)
	var msgs []map[string]any
	if err := json.Unmarshal([]byte(*messagesStr), &msgs); err != nil {
		return fmt.Errorf("invalid --messages JSON array: %w", err)
	}
	c, err := queuesClient(fs, cf, deps, "queues:messages/*:publish")
	if err != nil {
		return err
	}
	raw, err := queuesDo(ctx, c, http.MethodPost, "/v1/queues/"+url.PathEscape(id)+"/messages/batch", idemKey(cf), map[string]any{"messages": msgs})
	if err != nil {
		return err
	}
	return printRaw(deps, raw)
}

func runQueuesMessage(ctx context.Context, args []string, deps Deps) error {
	if len(args) < 3 {
		return fmt.Errorf("usage: aether queues message <get|cancel> <queue-id> <message-id>")
	}
	action, rest := args[0], args[1:]
	fs := flag.NewFlagSet("queues message "+action, flag.ContinueOnError)
	cf := bindCommonFlags(fs, deps)
	if err := fs.Parse(rest); err != nil {
		return err
	}
	if fs.NArg() < 2 {
		return fmt.Errorf("usage: aether queues message %s <queue-id> <message-id>", action)
	}
	qid, mid := fs.Arg(0), fs.Arg(1)
	path := fmt.Sprintf("/v1/queues/%s/messages/%s", url.PathEscape(qid), url.PathEscape(mid))
	switch action {
	case "get":
		c, err := queuesClient(fs, cf, deps, fmt.Sprintf("queues:messages/%s:read", mid))
		if err != nil {
			return err
		}
		raw, err := queuesDo(ctx, c, http.MethodGet, path, "", nil)
		if err != nil {
			return err
		}
		return printRaw(deps, raw)
	case "cancel":
		c, err := queuesClient(fs, cf, deps, fmt.Sprintf("queues:messages/%s:manage", mid))
		if err != nil {
			return err
		}
		raw, err := queuesDo(ctx, c, http.MethodDelete, path, idemKey(cf), nil)
		if err != nil {
			return err
		}
		return printRaw(deps, raw)
	default:
		return fmt.Errorf("unknown message action %q (expected get|cancel)", action)
	}
}

func runQueuesLease(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("queues lease", flag.ContinueOnError)
	cf := bindCommonFlags(fs, deps)
	batchSize := fs.Int("batch-size", 1, "Batch size 1..10")
	wait := fs.Int("wait", 0, "Long-poll wait_seconds 0..20")
	vis := fs.Int("visibility", 0, "Override visibility timeout seconds")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return fmt.Errorf("usage: aether queues lease <queue-id> [flags]")
	}
	id := fs.Arg(0)
	body := map[string]any{"batch_size": *batchSize, "wait_seconds": *wait}
	if *vis > 0 {
		body["visibility_timeout_seconds"] = *vis
	}
	c, err := queuesClient(fs, cf, deps, "queues:messages/*:ack")
	if err != nil {
		return err
	}
	raw, err := queuesDo(ctx, c, http.MethodPost, "/v1/queues/"+url.PathEscape(id)+"/lease", "", body)
	if err != nil {
		return err
	}
	return printRaw(deps, raw)
}

func runQueuesAck(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("queues ack", flag.ContinueOnError)
	cf := bindCommonFlags(fs, deps)
	token := fs.String("lease-token", "", "Fencing lease token (qls_*)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() < 2 || *token == "" {
		return fmt.Errorf("usage: aether queues ack <queue-id> <message-id> --lease-token <qls_*>")
	}
	qid, mid := fs.Arg(0), fs.Arg(1)
	c, err := queuesClient(fs, cf, deps, fmt.Sprintf("queues:messages/%s:ack", mid))
	if err != nil {
		return err
	}
	path := fmt.Sprintf("/v1/queues/%s/messages/%s/ack", url.PathEscape(qid), url.PathEscape(mid))
	raw, err := queuesDo(ctx, c, http.MethodPost, path, "", map[string]any{"lease_token": *token})
	if err != nil {
		return err
	}
	return printRaw(deps, raw)
}

func runQueuesNack(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("queues nack", flag.ContinueOnError)
	cf := bindCommonFlags(fs, deps)
	token := fs.String("lease-token", "", "Fencing lease token (qls_*)")
	delay := fs.Int("delay", -1, "Optional retry delay seconds")
	deadLetter := fs.Bool("dead-letter", false, "Move immediately to DLQ")
	reason := fs.String("reason", "", "Optional failure reason")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() < 2 || *token == "" {
		return fmt.Errorf("usage: aether queues nack <queue-id> <message-id> --lease-token <qls_*>")
	}
	qid, mid := fs.Arg(0), fs.Arg(1)
	body := map[string]any{"lease_token": *token, "dead_letter": *deadLetter}
	if *delay >= 0 {
		body["delay_seconds"] = *delay
	}
	if *reason != "" {
		body["failure_reason"] = *reason
	}
	c, err := queuesClient(fs, cf, deps, fmt.Sprintf("queues:messages/%s:ack", mid))
	if err != nil {
		return err
	}
	path := fmt.Sprintf("/v1/queues/%s/messages/%s/nack", url.PathEscape(qid), url.PathEscape(mid))
	raw, err := queuesDo(ctx, c, http.MethodPost, path, "", body)
	if err != nil {
		return err
	}
	return printRaw(deps, raw)
}

func runQueuesTouch(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("queues touch", flag.ContinueOnError)
	cf := bindCommonFlags(fs, deps)
	token := fs.String("lease-token", "", "Fencing lease token (qls_*)")
	vis := fs.Int("visibility", 0, "Visibility timeout seconds")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() < 2 || *token == "" {
		return fmt.Errorf("usage: aether queues touch <queue-id> <message-id> --lease-token <qls_*>")
	}
	qid, mid := fs.Arg(0), fs.Arg(1)
	body := map[string]any{"lease_token": *token}
	if *vis > 0 {
		body["visibility_timeout_seconds"] = *vis
	}
	c, err := queuesClient(fs, cf, deps, fmt.Sprintf("queues:messages/%s:ack", mid))
	if err != nil {
		return err
	}
	path := fmt.Sprintf("/v1/queues/%s/messages/%s/touch", url.PathEscape(qid), url.PathEscape(mid))
	raw, err := queuesDo(ctx, c, http.MethodPost, path, "", body)
	if err != nil {
		return err
	}
	return printRaw(deps, raw)
}

func runQueuesDLQ(ctx context.Context, args []string, deps Deps) error {
	if len(args) < 2 {
		return fmt.Errorf("usage: aether queues dlq <list|get|redrive|redrive-batch|delete> ...")
	}
	action, rest := args[0], args[1:]
	fs := flag.NewFlagSet("queues dlq "+action, flag.ContinueOnError)
	cf := bindCommonFlags(fs, deps)
	limit := fs.Int("limit", 100, "Max items")
	idsStr := fs.String("ids", "", "Comma-separated DLQ IDs for redrive-batch")
	if err := fs.Parse(rest); err != nil {
		return err
	}

	switch action {
	case "list":
		if fs.NArg() < 1 {
			return fmt.Errorf("usage: aether queues dlq list <queue-id>")
		}
		qid := fs.Arg(0)
		c, err := queuesClient(fs, cf, deps, "queues:dlq/*:read")
		if err != nil {
			return err
		}
		raw, err := queuesDo(ctx, c, http.MethodGet, fmt.Sprintf("/v1/queues/%s/dlq?limit=%d", url.PathEscape(qid), *limit), "", nil)
		if err != nil {
			return err
		}
		return printRaw(deps, raw)
	case "get":
		if fs.NArg() < 2 {
			return fmt.Errorf("usage: aether queues dlq get <queue-id> <dlq-id>")
		}
		qid, did := fs.Arg(0), fs.Arg(1)
		c, err := queuesClient(fs, cf, deps, fmt.Sprintf("queues:dlq/%s:read", did))
		if err != nil {
			return err
		}
		raw, err := queuesDo(ctx, c, http.MethodGet, fmt.Sprintf("/v1/queues/%s/dlq/%s", url.PathEscape(qid), url.PathEscape(did)), "", nil)
		if err != nil {
			return err
		}
		return printRaw(deps, raw)
	case "redrive":
		if fs.NArg() < 2 {
			return fmt.Errorf("usage: aether queues dlq redrive <queue-id> <dlq-id>")
		}
		qid, did := fs.Arg(0), fs.Arg(1)
		c, err := queuesClient(fs, cf, deps, fmt.Sprintf("queues:dlq/%s:replay", did))
		if err != nil {
			return err
		}
		raw, err := queuesDo(ctx, c, http.MethodPost, fmt.Sprintf("/v1/queues/%s/dlq/%s/redrive", url.PathEscape(qid), url.PathEscape(did)), idemKey(cf), nil)
		if err != nil {
			return err
		}
		return printRaw(deps, raw)
	case "redrive-batch":
		if fs.NArg() < 1 {
			return fmt.Errorf("usage: aether queues dlq redrive-batch <queue-id> [--limit N] [--ids id1,id2]")
		}
		qid := fs.Arg(0)
		body := map[string]any{"limit": *limit}
		if *idsStr != "" {
			body["dlq_ids"] = strings.Split(*idsStr, ",")
		}
		c, err := queuesClient(fs, cf, deps, "queues:dlq/*:replay")
		if err != nil {
			return err
		}
		raw, err := queuesDo(ctx, c, http.MethodPost, fmt.Sprintf("/v1/queues/%s/dlq/redrive", url.PathEscape(qid)), idemKey(cf), body)
		if err != nil {
			return err
		}
		return printRaw(deps, raw)
	case "delete":
		if fs.NArg() < 2 {
			return fmt.Errorf("usage: aether queues dlq delete <queue-id> <dlq-id>")
		}
		qid, did := fs.Arg(0), fs.Arg(1)
		c, err := queuesClient(fs, cf, deps, fmt.Sprintf("queues:dlq/%s:delete", did))
		if err != nil {
			return err
		}
		raw, err := queuesDo(ctx, c, http.MethodDelete, fmt.Sprintf("/v1/queues/%s/dlq/%s", url.PathEscape(qid), url.PathEscape(did)), idemKey(cf), nil)
		if err != nil {
			return err
		}
		return printRaw(deps, raw)
	default:
		return fmt.Errorf("unknown dlq action %q", action)
	}
}
