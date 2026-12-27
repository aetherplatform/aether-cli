package cli

import (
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
)

func runDBDataAPI(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(deps.Stdout, `Usage: aether db data-api <command> [flags]

Commands:
  config       get <inst-id>, set <inst-id> [flags]
  schema       <inst-id> [--database <name>]
  audit-logs   <inst-id> [--action <a>] [--publication-id <id>] [--limit <n>] [--cursor <c>]
  query        <inst-id> --schema <s> --table <t> [flags]
  rows         insert|update|delete <inst-id> <schema> <table> [flags]
  rpc          <inst-id> <schema> <fn> [--args <json>] [--read-only] [--bypass-rls] [--user-token <jwt>]`)
		return nil
	}

	sub, rest := args[0], args[1:]
	switch sub {
	case "config":
		return runDBDataAPIConfig(ctx, rest, deps)
	case "schema":
		return runDBDataAPISchema(ctx, rest, deps)
	case "audit-logs":
		return runDBDataAPIAuditLogs(ctx, rest, deps)
	case "query":
		return runDBDataAPIQuery(ctx, rest, deps)
	case "rows":
		return runDBDataAPIRows(ctx, rest, deps)
	case "rpc":
		return runDBDataAPIRPC(ctx, rest, deps)
	default:
		return fmt.Errorf("unknown db data-api subcommand %q", sub)
	}
}

func runDBRealtime(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(deps.Stdout, `Usage: aether db realtime <command> [flags]

Commands:
  publications  list <inst-id>, get <inst-id> <pub-id>, create <inst-id> [flags],
                update <inst-id> <pub-id> [flags], delete <inst-id> <pub-id>`)
		return nil
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "publications":
		return runDBRealtimePublications(ctx, rest, deps)
	default:
		return fmt.Errorf("unknown db realtime subcommand %q", sub)
	}
}

func dapiHeaders(userToken string) map[string]string {
	t := strings.TrimSpace(userToken)
	if t == "" {
		return nil
	}
	return map[string]string{"X-Aether-User-Token": t}
}

func readJSONOrFile(raw string) ([]byte, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("JSON value must not be empty")
	}
	if strings.HasPrefix(trimmed, "@") {
		path := strings.TrimPrefix(trimmed, "@")
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", path, err)
		}
		return data, nil
	}
	return []byte(trimmed), nil
}

func parseTableRefs(raw string) ([]map[string]any, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("--tables must not be empty")
	}
	if strings.HasPrefix(trimmed, "[") {
		var out []map[string]any
		if err := json.Unmarshal([]byte(trimmed), &out); err != nil {
			return nil, fmt.Errorf("invalid --tables JSON: %w", err)
		}
		return out, nil
	}
	var out []map[string]any
	for _, entry := range splitCSV(trimmed) {
		schema, table, ok := strings.Cut(entry, ".")
		if !ok || strings.TrimSpace(schema) == "" || strings.TrimSpace(table) == "" {
			return nil, fmt.Errorf("invalid table reference %q (expected schema.table)", entry)
		}
		out = append(out, map[string]any{"schema": strings.TrimSpace(schema), "table": strings.TrimSpace(table)})
	}
	if len(out) == 0 {
		return nil, errors.New("--tables must contain at least one entry")
	}
	return out, nil
}

func runDBDataAPIConfig(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 {
		return errors.New("usage: aether db data-api config <get|set> <inst-id>")
	}
	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("db data-api config "+sub, flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)

	switch sub {
	case "get":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) < 1 {
			return errors.New("usage: aether db data-api config get <inst-id>")
		}
		c, err := dbClient(fs, cf, deps, "db:data-api/*:read")
		if err != nil {
			return err
		}
		var resp map[string]any
		path := "/v1/db/instances/" + url.PathEscape(pos[0]) + "/data-api/config"
		if err := c.DoJSON(ctx, http.MethodGet, path, "", nil, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		m := asMap(resp["data"])
		_, err = fmt.Fprintf(deps.Stdout, "instance=%s enabled=%s require_rls=%s allow_rpc=%s schemas=%s\n",
			formatVal(m["instance_id"]), formatVal(m["enabled"]), formatVal(m["require_rls"]),
			formatVal(m["allow_rpc"]), formatVal(m["exposed_schemas"]))
		return err
	case "set":
		enabled := fs.String("enabled", "", "true or false")
		schemas := fs.String("exposed-schemas", "", "Comma-separated schemas")
		maxRows := fs.Int("max-rows", 0, "max_rows_per_request (1..1000)")
		maxMut := fs.Int("max-mutation-rows", 0, "max_mutation_rows (1..1000)")
		timeout := fs.Int("statement-timeout-ms", 0, "statement_timeout_ms (100..15000)")
		jwksURL := fs.String("jwks-url", "", "end_user_jwks_url (https://...)")
		issuer := fs.String("issuer", "", "end_user_issuer")
		audience := fs.String("audience", "", "end_user_audience")
		allowAnon := fs.String("allow-anon", "", "true or false")
		allowRPC := fs.String("allow-rpc", "", "true or false")
		allowedRPC := fs.String("allowed-rpc", "", "Comma-separated schema.function entries")
		requireRLS := fs.String("require-rls", "", "true or false")
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) < 1 {
			return errors.New("usage: aether db data-api config set <inst-id> [flags]")
		}
		body := map[string]any{}
		if v := strings.TrimSpace(*enabled); v != "" {
			b, err := strconv.ParseBool(v)
			if err != nil {
				return fmt.Errorf("invalid --enabled: %w", err)
			}
			body["enabled"] = b
		}
		if v := strings.TrimSpace(*schemas); v != "" {
			body["exposed_schemas"] = splitCSV(v)
		}
		if *maxRows > 0 {
			body["max_rows_per_request"] = *maxRows
		}
		if *maxMut > 0 {
			body["max_mutation_rows"] = *maxMut
		}
		if *timeout > 0 {
			body["statement_timeout_ms"] = *timeout
		}
		if v := strings.TrimSpace(*jwksURL); v != "" {
			body["end_user_jwks_url"] = v
		}
		if v := strings.TrimSpace(*issuer); v != "" {
			body["end_user_issuer"] = v
		}
		if v := strings.TrimSpace(*audience); v != "" {
			body["end_user_audience"] = v
		}
		if v := strings.TrimSpace(*allowAnon); v != "" {
			b, err := strconv.ParseBool(v)
			if err != nil {
				return fmt.Errorf("invalid --allow-anon: %w", err)
			}
			body["allow_anon"] = b
		}
		if v := strings.TrimSpace(*allowRPC); v != "" {
			b, err := strconv.ParseBool(v)
			if err != nil {
				return fmt.Errorf("invalid --allow-rpc: %w", err)
			}
			body["allow_rpc"] = b
		}
		if v := strings.TrimSpace(*allowedRPC); v != "" {
			body["allowed_rpc_functions"] = splitCSV(v)
		}
		if v := strings.TrimSpace(*requireRLS); v != "" {
			b, err := strconv.ParseBool(v)
			if err != nil {
				return fmt.Errorf("invalid --require-rls: %w", err)
			}
			body["require_rls"] = b
		}
		c, err := dbClient(fs, cf, deps, "db:data-api/*:manage")
		if err != nil {
			return err
		}
		var resp map[string]any
		path := "/v1/db/instances/" + url.PathEscape(pos[0]) + "/data-api/config"
		if err := c.DoJSON(ctx, http.MethodPut, path, "", body, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		m := asMap(resp["data"])
		_, err = fmt.Fprintf(deps.Stdout, "updated instance=%s enabled=%s\n", formatVal(m["instance_id"]), formatVal(m["enabled"]))
		return err
	default:
		return fmt.Errorf("unknown db data-api config subcommand %q", sub)
	}
}

func runDBDataAPISchema(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("db data-api schema", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	dbName := fs.String("database", "", "Logical database name")
	pos, err := parseFlagsInterleaved(fs, args)
	if err != nil {
		return err
	}
	if len(pos) < 1 {
		return errors.New("usage: aether db data-api schema <inst-id> [--database <name>]")
	}
	c, err := dbClient(fs, cf, deps, "db:data-api/*:read")
	if err != nil {
		return err
	}
	path := "/v1/db/instances/" + url.PathEscape(pos[0]) + "/data-api/schema"
	if v := strings.TrimSpace(*dbName); v != "" {
		path += "?database_name=" + url.QueryEscape(v)
	}
	var resp map[string]any
	if err := c.DoJSON(ctx, http.MethodGet, path, "", nil, &resp); err != nil {
		return err
	}
	if *cf.JSON {
		return writeJSON(deps.Stdout, resp)
	}
	data := asMap(resp["data"])
	rows := [][]string{}
	for _, item := range asSlice(data["tables"]) {
		t := asMap(item)
		rows = append(rows, []string{formatVal(t["schema"]), formatVal(t["name"]), formatVal(t["rls_enabled"]), formatVal(t["replica_identity"])})
	}
	return writeTable(deps.Stdout, []string{"SCHEMA", "TABLE", "RLS", "REPLICA_IDENTITY"}, rows)
}

func runDBDataAPIAuditLogs(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("db data-api audit-logs", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	action := fs.String("action", "", "Filter by action")
	pubID := fs.String("publication-id", "", "Filter by publication ID")
	limit := fs.Int("limit", 0, "Page limit (1..100)")
	cursor := fs.String("cursor", "", "Pagination cursor")
	pos, err := parseFlagsInterleaved(fs, args)
	if err != nil {
		return err
	}
	if len(pos) < 1 {
		return errors.New("usage: aether db data-api audit-logs <inst-id> [flags]")
	}
	q := url.Values{}
	if v := strings.TrimSpace(*action); v != "" {
		q.Set("action", v)
	}
	if v := strings.TrimSpace(*pubID); v != "" {
		q.Set("publication_id", v)
	}
	if *limit > 0 {
		q.Set("limit", strconv.Itoa(*limit))
	}
	if v := strings.TrimSpace(*cursor); v != "" {
		q.Set("cursor", v)
	}
	path := "/v1/db/instances/" + url.PathEscape(pos[0]) + "/data-api/audit-logs"
	if enc := q.Encode(); enc != "" {
		path += "?" + enc
	}
	c, err := dbClient(fs, cf, deps, "db:data-api/*:read")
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
		rows = append(rows, []string{formatVal(m["id"]), formatVal(m["action"]), formatVal(m["actor_id"]), formatVal(m["created_at"])})
	}
	return writeTable(deps.Stdout, []string{"ID", "ACTION", "ACTOR", "CREATED_AT"}, rows)
}

func runDBDataAPIQuery(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("db data-api query", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	schema := fs.String("schema", "public", "Schema name")
	table := fs.String("table", "", "Table name")
	dbName := fs.String("database", "", "Logical database name")
	selectCols := fs.String("select", "", "Comma-separated column names")
	filterRaw := fs.String("filter", "", "Filter JSON or @file")
	orderRaw := fs.String("order", "", "Order JSON array")
	limit := fs.Int("limit", 0, "Row limit")
	offset := fs.Int("offset", 0, "Row offset")
	countMode := fs.String("count", "", "none, exact, or estimated")
	bypassRLS := fs.Bool("bypass-rls", false, "Bypass RLS (requires manage capability)")
	userToken := fs.String("user-token", "", "End-user JWT passed via X-Aether-User-Token")
	pos, err := parseFlagsInterleaved(fs, args)
	if err != nil {
		return err
	}
	if len(pos) < 1 || strings.TrimSpace(*table) == "" {
		return errors.New("usage: aether db data-api query <inst-id> --table <t> [--schema public] [flags]")
	}
	body := map[string]any{"schema": strings.TrimSpace(*schema), "table": strings.TrimSpace(*table)}
	if v := strings.TrimSpace(*dbName); v != "" {
		body["database_name"] = v
	}
	if v := strings.TrimSpace(*selectCols); v != "" {
		body["select"] = splitCSV(v)
	}
	if v := strings.TrimSpace(*filterRaw); v != "" {
		raw, err := readJSONOrFile(v)
		if err != nil {
			return err
		}
		var parsed map[string]any
		if err := json.Unmarshal(raw, &parsed); err != nil {
			return fmt.Errorf("invalid --filter JSON: %w", err)
		}
		body["filter"] = parsed
	}
	if v := strings.TrimSpace(*orderRaw); v != "" {
		var parsed []map[string]any
		if err := json.Unmarshal([]byte(v), &parsed); err != nil {
			return fmt.Errorf("invalid --order JSON: %w", err)
		}
		body["order"] = parsed
	}
	if *limit > 0 {
		body["limit"] = *limit
	}
	if *offset > 0 {
		body["offset"] = *offset
	}
	if v := strings.TrimSpace(*countMode); v != "" {
		body["count"] = v
	}
	if *bypassRLS {
		body["bypass_rls"] = true
	}
	c, err := dbClient(fs, cf, deps, "db:data-api/*:read")
	if err != nil {
		return err
	}
	path := "/v1/db/instances/" + url.PathEscape(pos[0]) + "/data-api/query"
	var resp map[string]any
	if err := c.DoJSONWithHeaders(ctx, http.MethodPost, path, "", dapiHeaders(*userToken), body, &resp); err != nil {
		return err
	}
	if *cf.JSON {
		return writeJSON(deps.Stdout, resp)
	}
	meta := asMap(resp["meta"])
	_, err = fmt.Fprintf(deps.Stdout, "returned=%s rls_mode=%s total_count=%s\n",
		formatVal(meta["returned"]), formatVal(meta["rls_mode"]), formatVal(meta["total_count"]))
	return err
}

func runDBDataAPIRows(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 {
		return errors.New("usage: aether db data-api rows <insert|update|delete> <inst-id> <schema> <table> [flags]")
	}
	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("db data-api rows "+sub, flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	dbName := fs.String("database", "", "Logical database name")
	returning := fs.Bool("returning", true, "Return affected rows")
	bypassRLS := fs.Bool("bypass-rls", false, "Bypass RLS (requires manage capability)")
	userToken := fs.String("user-token", "", "End-user JWT passed via X-Aether-User-Token")

	switch sub {
	case "insert":
		rowsRaw := fs.String("rows", "", "JSON array of row objects or @file")
		onConflict := fs.String("on-conflict", "", "Comma-separated conflict columns for upsert")
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) < 3 || strings.TrimSpace(*rowsRaw) == "" {
			return errors.New("usage: aether db data-api rows insert <inst-id> <schema> <table> --rows <json|@file>")
		}
		raw, err := readJSONOrFile(*rowsRaw)
		if err != nil {
			return err
		}
		var rows []map[string]any
		if err := json.Unmarshal(raw, &rows); err != nil {
			return fmt.Errorf("invalid --rows JSON: %w", err)
		}
		body := map[string]any{"rows": rows, "returning": *returning}
		if v := strings.TrimSpace(*dbName); v != "" {
			body["database_name"] = v
		}
		if v := strings.TrimSpace(*onConflict); v != "" {
			body["on_conflict"] = splitCSV(v)
		}
		if *bypassRLS {
			body["bypass_rls"] = true
		}
		c, err := dbClient(fs, cf, deps, "db:data-api/*:write")
		if err != nil {
			return err
		}
		path := fmt.Sprintf("/v1/db/instances/%s/data-api/tables/%s/%s/rows",
			url.PathEscape(pos[0]), url.PathEscape(pos[1]), url.PathEscape(pos[2]))
		var resp map[string]any
		if err := c.DoJSONWithHeaders(ctx, http.MethodPost, path, "", dapiHeaders(*userToken), body, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		_, err = fmt.Fprintf(deps.Stdout, "affected=%s rls_mode=%s\n", formatVal(resp["affected_count"]), formatVal(resp["rls_mode"]))
		return err

	case "update":
		filterRaw := fs.String("filter", "", "Required non-empty filter JSON or @file")
		valuesRaw := fs.String("values", "", "JSON object of column updates or @file")
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) < 3 || strings.TrimSpace(*filterRaw) == "" || strings.TrimSpace(*valuesRaw) == "" {
			return errors.New("usage: aether db data-api rows update <inst-id> <schema> <table> --filter <json> --values <json>")
		}
		fBytes, err := readJSONOrFile(*filterRaw)
		if err != nil {
			return err
		}
		vBytes, err := readJSONOrFile(*valuesRaw)
		if err != nil {
			return err
		}
		var filter, values map[string]any
		if err := json.Unmarshal(fBytes, &filter); err != nil {
			return fmt.Errorf("invalid --filter JSON: %w", err)
		}
		if err := json.Unmarshal(vBytes, &values); err != nil {
			return fmt.Errorf("invalid --values JSON: %w", err)
		}
		body := map[string]any{"filter": filter, "values": values, "returning": *returning}
		if v := strings.TrimSpace(*dbName); v != "" {
			body["database_name"] = v
		}
		if *bypassRLS {
			body["bypass_rls"] = true
		}
		c, err := dbClient(fs, cf, deps, "db:data-api/*:write")
		if err != nil {
			return err
		}
		path := fmt.Sprintf("/v1/db/instances/%s/data-api/tables/%s/%s/rows",
			url.PathEscape(pos[0]), url.PathEscape(pos[1]), url.PathEscape(pos[2]))
		var resp map[string]any
		if err := c.DoJSONWithHeaders(ctx, http.MethodPatch, path, "", dapiHeaders(*userToken), body, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		_, err = fmt.Fprintf(deps.Stdout, "affected=%s rls_mode=%s\n", formatVal(resp["affected_count"]), formatVal(resp["rls_mode"]))
		return err

	case "delete":
		filterRaw := fs.String("filter", "", "Required non-empty filter JSON or @file")
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) < 3 || strings.TrimSpace(*filterRaw) == "" {
			return errors.New("usage: aether db data-api rows delete <inst-id> <schema> <table> --filter <json>")
		}
		fBytes, err := readJSONOrFile(*filterRaw)
		if err != nil {
			return err
		}
		var filter map[string]any
		if err := json.Unmarshal(fBytes, &filter); err != nil {
			return fmt.Errorf("invalid --filter JSON: %w", err)
		}
		body := map[string]any{"filter": filter, "returning": *returning}
		if v := strings.TrimSpace(*dbName); v != "" {
			body["database_name"] = v
		}
		if *bypassRLS {
			body["bypass_rls"] = true
		}
		c, err := dbClient(fs, cf, deps, "db:data-api/*:write")
		if err != nil {
			return err
		}
		path := fmt.Sprintf("/v1/db/instances/%s/data-api/tables/%s/%s/delete",
			url.PathEscape(pos[0]), url.PathEscape(pos[1]), url.PathEscape(pos[2]))
		var resp map[string]any
		if err := c.DoJSONWithHeaders(ctx, http.MethodPost, path, "", dapiHeaders(*userToken), body, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		_, err = fmt.Fprintf(deps.Stdout, "affected=%s rls_mode=%s\n", formatVal(resp["affected_count"]), formatVal(resp["rls_mode"]))
		return err

	default:
		return fmt.Errorf("unknown db data-api rows subcommand %q", sub)
	}
}

func runDBDataAPIRPC(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("db data-api rpc", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)
	argsRaw := fs.String("args", "{}", "JSON object of named arguments or @file")
	dbName := fs.String("database", "", "Logical database name")
	readOnly := fs.Bool("read-only", false, "Run inside SET TRANSACTION READ ONLY (replica-safe)")
	bypassRLS := fs.Bool("bypass-rls", false, "Bypass RLS (requires manage capability)")
	userToken := fs.String("user-token", "", "End-user JWT passed via X-Aether-User-Token")
	pos, err := parseFlagsInterleaved(fs, args)
	if err != nil {
		return err
	}
	if len(pos) < 3 {
		return errors.New("usage: aether db data-api rpc <inst-id> <schema> <fn> [--args <json>]")
	}
	aBytes, err := readJSONOrFile(*argsRaw)
	if err != nil {
		return err
	}
	var rpcArgs map[string]any
	if err := json.Unmarshal(aBytes, &rpcArgs); err != nil {
		return fmt.Errorf("invalid --args JSON: %w", err)
	}
	body := map[string]any{"args": rpcArgs, "read_only": *readOnly}
	if v := strings.TrimSpace(*dbName); v != "" {
		body["database_name"] = v
	}
	if *bypassRLS {
		body["bypass_rls"] = true
	}
	c, err := dbClient(fs, cf, deps, "db:data-api/*:write")
	if err != nil {
		return err
	}
	path := fmt.Sprintf("/v1/db/instances/%s/data-api/rpc/%s/%s",
		url.PathEscape(pos[0]), url.PathEscape(pos[1]), url.PathEscape(pos[2]))
	var resp map[string]any
	if err := c.DoJSONWithHeaders(ctx, http.MethodPost, path, "", dapiHeaders(*userToken), body, &resp); err != nil {
		return err
	}
	if *cf.JSON {
		return writeJSON(deps.Stdout, resp)
	}
	_, err = fmt.Fprintf(deps.Stdout, "result=%s rls_mode=%s\n", formatVal(resp["result"]), formatVal(resp["rls_mode"]))
	return err
}

func runDBRealtimePublications(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 {
		return errors.New("usage: aether db realtime publications <list|get|create|update|delete>")
	}
	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("db realtime publications "+sub, flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)

	switch sub {
	case "list":
		status := fs.String("status", "", "Filter by status")
		limit := fs.Int("limit", 0, "Page limit")
		cursor := fs.String("cursor", "", "Pagination cursor")
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) < 1 {
			return errors.New("usage: aether db realtime publications list <inst-id>")
		}
		q := url.Values{}
		if v := strings.TrimSpace(*status); v != "" {
			q.Set("status", v)
		}
		if *limit > 0 {
			q.Set("limit", strconv.Itoa(*limit))
		}
		if v := strings.TrimSpace(*cursor); v != "" {
			q.Set("cursor", v)
		}
		path := "/v1/db/instances/" + url.PathEscape(pos[0]) + "/realtime/publications"
		if enc := q.Encode(); enc != "" {
			path += "?" + enc
		}
		c, err := dbClient(fs, cf, deps, "db:realtime/*:read")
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
			rows = append(rows, []string{formatVal(m["id"]), formatVal(m["name"]), formatVal(m["database_name"]), formatVal(m["status"]), formatVal(m["slot_lag_bytes"])})
		}
		return writeTable(deps.Stdout, []string{"ID", "NAME", "DATABASE", "STATUS", "LAG_BYTES"}, rows)

	case "get":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) < 2 {
			return errors.New("usage: aether db realtime publications get <inst-id> <pub-id>")
		}
		c, err := dbClient(fs, cf, deps, "db:realtime/*:read")
		if err != nil {
			return err
		}
		path := "/v1/db/instances/" + url.PathEscape(pos[0]) + "/realtime/publications/" + url.PathEscape(pos[1])
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodGet, path, "", nil, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		m := asMap(resp["data"])
		_, err = fmt.Fprintf(deps.Stdout, "id=%s name=%s slot=%s status=%s lag_bytes=%s\n",
			formatVal(m["id"]), formatVal(m["name"]), formatVal(m["slot_name"]), formatVal(m["status"]), formatVal(m["slot_lag_bytes"]))
		return err

	case "create":
		name := fs.String("name", "", "Publication name")
		dbName := fs.String("database", "app", "Logical database name")
		rtAppID := fs.String("realtime-app-id", "", "Target Aether Realtime application ID")
		rtNsID := fs.String("realtime-namespace-id", "", "Target Aether Realtime namespace ID")
		prefix := fs.String("channel-prefix", "db", "Channel prefix")
		tablesRaw := fs.String("tables", "", "Comma-separated schema.table entries or JSON array")
		eventsRaw := fs.String("events", "insert,update,delete", "Comma-separated events")
		redactedRaw := fs.String("redacted-columns", "", "Comma-separated columns to strip")
		includeOld := fs.Bool("include-old-record", false, "Include old_record (requires REPLICA IDENTITY FULL)")
		maxWalMB := fs.Int("max-wal-mb", 1024, "max_slot_wal_keep_mb (64..16384)")
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) < 1 || strings.TrimSpace(*name) == "" || strings.TrimSpace(*rtAppID) == "" ||
			strings.TrimSpace(*rtNsID) == "" || strings.TrimSpace(*tablesRaw) == "" {
			return errors.New("usage: aether db realtime publications create <inst-id> --name <n> --realtime-app-id <id> --realtime-namespace-id <id> --tables <schema.table,...>")
		}
		tables, err := parseTableRefs(*tablesRaw)
		if err != nil {
			return err
		}
		body := map[string]any{
			"name":                    strings.TrimSpace(*name),
			"database_name":           strings.TrimSpace(*dbName),
			"realtime_application_id": strings.TrimSpace(*rtAppID),
			"realtime_namespace_id":   strings.TrimSpace(*rtNsID),
			"channel_prefix":          strings.TrimSpace(*prefix),
			"tables":                  tables,
			"events":                  splitCSV(*eventsRaw),
			"include_old_record":      *includeOld,
			"max_slot_wal_keep_mb":    *maxWalMB,
		}
		if v := strings.TrimSpace(*redactedRaw); v != "" {
			body["redacted_columns"] = splitCSV(v)
		}
		idemKey, err := cf.idempotencyKey(deps, "rt-pub-create")
		if err != nil {
			return err
		}
		c, err := dbClient(fs, cf, deps, "db:realtime/*:manage")
		if err != nil {
			return err
		}
		path := "/v1/db/instances/" + url.PathEscape(pos[0]) + "/realtime/publications"
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPost, path, idemKey, body, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		m := asMap(resp["data"])
		_, err = fmt.Fprintf(deps.Stdout, "created id=%s name=%s slot=%s status=%s\n",
			formatVal(m["id"]), formatVal(m["name"]), formatVal(m["slot_name"]), formatVal(m["status"]))
		return err

	case "update":
		status := fs.String("status", "", "active or paused")
		tablesRaw := fs.String("tables", "", "Comma-separated schema.table entries or JSON array")
		eventsRaw := fs.String("events", "", "Comma-separated events")
		redactedRaw := fs.String("redacted-columns", "", "Comma-separated columns to strip")
		includeOld := fs.String("include-old-record", "", "true or false")
		maxWalMB := fs.Int("max-wal-mb", 0, "max_slot_wal_keep_mb (64..16384)")
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) < 2 {
			return errors.New("usage: aether db realtime publications update <inst-id> <pub-id> [flags]")
		}
		body := map[string]any{}
		if v := strings.TrimSpace(*status); v != "" {
			body["status"] = v
		}
		if v := strings.TrimSpace(*tablesRaw); v != "" {
			tables, err := parseTableRefs(v)
			if err != nil {
				return err
			}
			body["tables"] = tables
		}
		if v := strings.TrimSpace(*eventsRaw); v != "" {
			body["events"] = splitCSV(v)
		}
		if v := strings.TrimSpace(*redactedRaw); v != "" {
			body["redacted_columns"] = splitCSV(v)
		}
		if v := strings.TrimSpace(*includeOld); v != "" {
			b, err := strconv.ParseBool(v)
			if err != nil {
				return fmt.Errorf("invalid --include-old-record: %w", err)
			}
			body["include_old_record"] = b
		}
		if *maxWalMB > 0 {
			body["max_slot_wal_keep_mb"] = *maxWalMB
		}
		c, err := dbClient(fs, cf, deps, "db:realtime/*:manage")
		if err != nil {
			return err
		}
		path := "/v1/db/instances/" + url.PathEscape(pos[0]) + "/realtime/publications/" + url.PathEscape(pos[1])
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPatch, path, "", body, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		m := asMap(resp["data"])
		_, err = fmt.Fprintf(deps.Stdout, "updated id=%s status=%s\n", formatVal(m["id"]), formatVal(m["status"]))
		return err

	case "delete":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) < 2 {
			return errors.New("usage: aether db realtime publications delete <inst-id> <pub-id>")
		}
		c, err := dbClient(fs, cf, deps, "db:realtime/*:manage")
		if err != nil {
			return err
		}
		path := "/v1/db/instances/" + url.PathEscape(pos[0]) + "/realtime/publications/" + url.PathEscape(pos[1])
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodDelete, path, "", nil, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		_, err = fmt.Fprintf(deps.Stdout, "deleted id=%s status=%s\n", formatVal(resp["publication_id"]), formatVal(resp["status"]))
		return err

	default:
		return fmt.Errorf("unknown db realtime publications subcommand %q", sub)
	}
}
