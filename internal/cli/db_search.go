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

func runDBSearch(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(deps.Stdout, `Usage: aether db search <command> [flags]

Commands:
  indexes    list <inst-id>, get <inst-id> <index-id>, create <inst-id>,
             update <inst-id> <index-id>, delete <inst-id> <index-id>,
             reindex <inst-id> <index-id>, stats <inst-id> <index-id>
  docs       upsert <inst-id> <index-id>, delete <inst-id> <index-id> <doc-id>
  query      <inst-id> <index-id> [flags]
  templates  <inst-id> --table <t> --id-column <c> --text-columns <cols> [flags]`)
		return nil
	}

	sub, rest := args[0], args[1:]
	switch sub {
	case "indexes":
		return runDBSearchIndexes(ctx, rest, deps)
	case "docs":
		return runDBSearchDocs(ctx, rest, deps)
	case "query":
		return runDBSearchQuery(ctx, rest, deps)
	case "templates":
		return runDBSearchTemplates(ctx, rest, deps)
	default:
		return fmt.Errorf("unknown db search subcommand %q", sub)
	}
}

// parseSearchFields accepts either a JSON array of {name,weight} objects or CSV `title:A,body:B`.
func parseSearchFields(raw string) ([]map[string]any, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("fields must not be empty")
	}
	if strings.HasPrefix(trimmed, "[") {
		var parsed []map[string]any
		if err := json.Unmarshal([]byte(trimmed), &parsed); err != nil {
			return nil, fmt.Errorf("invalid fields JSON: %w", err)
		}
		if len(parsed) == 0 {
			return nil, errors.New("fields array must contain at least one entry")
		}
		return parsed, nil
	}
	var out []map[string]any
	for _, entry := range strings.Split(trimmed, ",") {
		part := strings.TrimSpace(entry)
		if part == "" {
			continue
		}
		name, weight, hasWeight := strings.Cut(part, ":")
		name = strings.TrimSpace(name)
		if name == "" {
			return nil, fmt.Errorf("invalid field entry %q", part)
		}
		w := "B"
		if hasWeight {
			w = strings.ToUpper(strings.TrimSpace(weight))
		}
		out = append(out, map[string]any{"name": name, "weight": w})
	}
	if len(out) == 0 {
		return nil, errors.New("fields must contain at least one entry")
	}
	return out, nil
}

func runDBSearchIndexes(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 {
		return errors.New("usage: aether db search indexes <list|get|create|update|delete|reindex|stats>")
	}
	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("db search indexes "+sub, flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)

	switch sub {
	case "list":
		dbName := fs.String("database", "", "Filter by logical database name")
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return errors.New("usage: aether db search indexes list <instance-id> [--database <name>]")
		}
		if err := validateID("instance-id", pos[0]); err != nil {
			return err
		}
		c, err := dbClient(fs, cf, deps, "db:search/*:read")
		if err != nil {
			return err
		}
		path := "/v1/db/instances/" + url.PathEscape(pos[0]) + "/search/indexes"
		if strings.TrimSpace(*dbName) != "" {
			path += "?database_name=" + url.QueryEscape(strings.TrimSpace(*dbName))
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
			vec := "-"
			if m["vector_dimensions"] != nil {
				vec = fmt.Sprintf("%s (%s)", formatVal(m["vector_dimensions"]), formatVal(m["distance_metric"]))
			}
			rows = append(rows, []string{
				formatVal(m["id"]),
				formatVal(m["name"]),
				formatVal(m["database_name"]),
				formatVal(m["text_config"]),
				vec,
				formatVal(m["reindex_required"]),
				formatVal(m["status"]),
			})
		}
		return writeTable(deps.Stdout, []string{"ID", "NAME", "DATABASE", "TEXT CONFIG", "VECTOR", "REINDEX REQ", "STATUS"}, rows)

	case "get":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 2 {
			return errors.New("usage: aether db search indexes get <instance-id> <index-id>")
		}
		if err := validateID("instance-id", pos[0]); err != nil {
			return err
		}
		if err := validateID("index-id", pos[1]); err != nil {
			return err
		}
		c, err := dbClient(fs, cf, deps, "db:search/*:read")
		if err != nil {
			return err
		}
		path := "/v1/db/instances/" + url.PathEscape(pos[0]) + "/search/indexes/" + url.PathEscape(pos[1])
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodGet, path, "", nil, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		m := asMap(resp["data"])
		return writeTable(deps.Stdout, []string{"FIELD", "VALUE"}, [][]string{
			{"id", formatVal(m["id"])},
			{"name", formatVal(m["name"])},
			{"database_name", formatVal(m["database_name"])},
			{"table_name", formatVal(m["table_name"])},
			{"text_config", formatVal(m["text_config"])},
			{"vector_dimensions", formatVal(m["vector_dimensions"])},
			{"distance_metric", formatVal(m["distance_metric"])},
			{"rrf_k", formatVal(m["rrf_k"])},
			{"fts_weight", formatVal(m["fts_weight"])},
			{"vector_weight", formatVal(m["vector_weight"])},
			{"reindex_required", formatVal(m["reindex_required"])},
			{"status", formatVal(m["status"])},
		})

	case "create":
		name := fs.String("name", "", "Index name (required)")
		fieldsRaw := fs.String("fields", "", "Searchable fields JSON or CSV title:A,body:B (required)")
		dbName := fs.String("database", "", "Logical database name (default instance default)")
		desc := fs.String("description", "", "Optional description")
		textConfig := fs.String("text-config", "english", "Text search configuration")
		vecDims := fs.Int("vector-dimensions", 0, "Optional vector dimensions (1..2000)")
		distMetric := fs.String("distance-metric", "", "cosine, l2, or inner_product")
		hnswM := fs.Int("hnsw-m", 16, "HNSW m parameter (4..64)")
		hnswEf := fs.Int("hnsw-ef-construction", 64, "HNSW ef_construction parameter (16..512)")
		rrfK := fs.Int("rrf-k", 60, "Default hybrid RRF k (1..1000)")
		ftsW := fs.Float64("fts-weight", 0.5, "Default hybrid FTS weight (0..10)")
		vecW := fs.Float64("vector-weight", 0.5, "Default hybrid vector weight (0..10)")
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 1 || strings.TrimSpace(*name) == "" || strings.TrimSpace(*fieldsRaw) == "" {
			return errors.New("usage: aether db search indexes create <instance-id> --name <n> --fields <cols> [flags]")
		}
		if err := validateID("instance-id", pos[0]); err != nil {
			return err
		}
		fields, err := parseSearchFields(*fieldsRaw)
		if err != nil {
			return err
		}
		body := map[string]any{
			"name":                 strings.TrimSpace(*name),
			"text_config":          strings.TrimSpace(*textConfig),
			"searchable_fields":    fields,
			"hnsw_m":               *hnswM,
			"hnsw_ef_construction": *hnswEf,
			"rrf_k":                *rrfK,
			"fts_weight":           *ftsW,
			"vector_weight":        *vecW,
		}
		if strings.TrimSpace(*dbName) != "" {
			body["database_name"] = strings.TrimSpace(*dbName)
		}
		if cf.flagWasSet(fs, "description") {
			body["description"] = strings.TrimSpace(*desc)
		}
		if cf.flagWasSet(fs, "vector-dimensions") && *vecDims > 0 {
			body["vector_dimensions"] = *vecDims
			metric := strings.TrimSpace(*distMetric)
			if metric == "" {
				metric = "cosine"
			}
			body["distance_metric"] = metric
		}
		key, err := cf.idempotencyKey(deps, "db-sidx-create")
		if err != nil {
			return err
		}
		c, err := dbClient(fs, cf, deps, "db:search/*:manage")
		if err != nil {
			return err
		}
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPost, "/v1/db/instances/"+url.PathEscape(pos[0])+"/search/indexes", key, body, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		m := asMap(resp["data"])
		fmt.Fprintf(deps.Stdout, "Created search index %s (%s on %s)\n", formatVal(m["id"]), formatVal(m["name"]), formatVal(m["database_name"]))
		return nil

	case "update":
		desc := fs.String("description", "", "Updated description")
		textConfig := fs.String("text-config", "", "Updated text search configuration")
		fieldsRaw := fs.String("fields", "", "Updated searchable fields JSON or CSV")
		rrfK := fs.Int("rrf-k", 0, "Updated hybrid RRF k")
		ftsW := fs.Float64("fts-weight", 0, "Updated hybrid FTS weight")
		vecW := fs.Float64("vector-weight", 0, "Updated hybrid vector weight")
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 2 {
			return errors.New("usage: aether db search indexes update <instance-id> <index-id> [flags]")
		}
		if err := validateID("instance-id", pos[0]); err != nil {
			return err
		}
		if err := validateID("index-id", pos[1]); err != nil {
			return err
		}
		body := map[string]any{}
		if cf.flagWasSet(fs, "description") {
			body["description"] = strings.TrimSpace(*desc)
		}
		if cf.flagWasSet(fs, "text-config") {
			body["text_config"] = strings.TrimSpace(*textConfig)
		}
		if cf.flagWasSet(fs, "fields") {
			fields, err := parseSearchFields(*fieldsRaw)
			if err != nil {
				return err
			}
			body["searchable_fields"] = fields
		}
		if cf.flagWasSet(fs, "rrf-k") {
			body["rrf_k"] = *rrfK
		}
		if cf.flagWasSet(fs, "fts-weight") {
			body["fts_weight"] = *ftsW
		}
		if cf.flagWasSet(fs, "vector-weight") {
			body["vector_weight"] = *vecW
		}
		c, err := dbClient(fs, cf, deps, "db:search/*:manage")
		if err != nil {
			return err
		}
		path := "/v1/db/instances/" + url.PathEscape(pos[0]) + "/search/indexes/" + url.PathEscape(pos[1])
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPatch, path, "", body, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		m := asMap(resp["data"])
		fmt.Fprintf(deps.Stdout, "Updated search index %s (reindex_required=%s)\n", formatVal(m["id"]), formatVal(m["reindex_required"]))
		return nil

	case "delete":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 2 {
			return errors.New("usage: aether db search indexes delete <instance-id> <index-id>")
		}
		if err := validateID("instance-id", pos[0]); err != nil {
			return err
		}
		if err := validateID("index-id", pos[1]); err != nil {
			return err
		}
		key, err := cf.idempotencyKey(deps, "db-sidx-del")
		if err != nil {
			return err
		}
		c, err := dbClient(fs, cf, deps, "db:search/*:manage")
		if err != nil {
			return err
		}
		path := "/v1/db/instances/" + url.PathEscape(pos[0]) + "/search/indexes/" + url.PathEscape(pos[1])
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodDelete, path, key, nil, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		fmt.Fprintf(deps.Stdout, "Deleted search index %s\n", pos[1])
		return nil

	case "reindex":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 2 {
			return errors.New("usage: aether db search indexes reindex <instance-id> <index-id>")
		}
		if err := validateID("instance-id", pos[0]); err != nil {
			return err
		}
		if err := validateID("index-id", pos[1]); err != nil {
			return err
		}
		key, err := cf.idempotencyKey(deps, "db-sidx-reindex")
		if err != nil {
			return err
		}
		c, err := dbClient(fs, cf, deps, "db:search/*:manage")
		if err != nil {
			return err
		}
		path := "/v1/db/instances/" + url.PathEscape(pos[0]) + "/search/indexes/" + url.PathEscape(pos[1]) + "/reindex"
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPost, path, key, map[string]any{}, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		op := asMap(resp["operation"])
		fmt.Fprintf(deps.Stdout, "Queued reindex for %s (operation=%s, status=%s)\n", pos[1], formatVal(op["id"]), formatVal(op["status"]))
		return nil

	case "stats":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 2 {
			return errors.New("usage: aether db search indexes stats <instance-id> <index-id>")
		}
		if err := validateID("instance-id", pos[0]); err != nil {
			return err
		}
		if err := validateID("index-id", pos[1]); err != nil {
			return err
		}
		c, err := dbClient(fs, cf, deps, "db:search/*:read")
		if err != nil {
			return err
		}
		path := "/v1/db/instances/" + url.PathEscape(pos[0]) + "/search/indexes/" + url.PathEscape(pos[1]) + "/stats"
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodGet, path, "", nil, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		m := asMap(resp["data"])
		return writeTable(deps.Stdout, []string{"METRIC", "VALUE"}, [][]string{
			{"index_id", formatVal(m["index_id"])},
			{"estimated_doc_count", formatVal(m["estimated_doc_count"])},
			{"table_bytes", formatVal(m["table_bytes"])},
			{"index_bytes", formatVal(m["index_bytes"])},
			{"total_bytes", formatVal(m["total_bytes"])},
			{"reindex_required", formatVal(m["reindex_required"])},
			{"last_reindexed_at", formatVal(m["last_reindexed_at"])},
		})
	default:
		return fmt.Errorf("unknown db search indexes subcommand %q", sub)
	}
}

func runDBSearchDocs(ctx context.Context, args []string, deps Deps) error {
	if len(args) == 0 {
		return errors.New("usage: aether db search docs <upsert|delete>")
	}
	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("db search docs "+sub, flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)

	switch sub {
	case "upsert":
		docsRaw := fs.String("documents", "", "JSON array of document objects")
		filePath := fs.String("file", "", "Path to JSON file containing documents array or {\"documents\":[...]}")
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 2 {
			return errors.New("usage: aether db search docs upsert <instance-id> <index-id> (--documents <json> | --file <path>)")
		}
		if err := validateID("instance-id", pos[0]); err != nil {
			return err
		}
		if err := validateID("index-id", pos[1]); err != nil {
			return err
		}
		var payload []byte
		if strings.TrimSpace(*filePath) != "" {
			payload, err = os.ReadFile(strings.TrimSpace(*filePath))
			if err != nil {
				return fmt.Errorf("read --file: %w", err)
			}
		} else if strings.TrimSpace(*docsRaw) != "" {
			payload = []byte(strings.TrimSpace(*docsRaw))
		} else {
			return errors.New("--documents or --file is required")
		}
		var docs []map[string]any
		if strings.HasPrefix(strings.TrimSpace(string(payload)), "[") {
			if err := json.Unmarshal(payload, &docs); err != nil {
				return fmt.Errorf("invalid documents JSON array: %w", err)
			}
		} else {
			var wrapper struct {
				Documents []map[string]any `json:"documents"`
			}
			if err := json.Unmarshal(payload, &wrapper); err != nil {
				return fmt.Errorf("invalid documents JSON object: %w", err)
			}
			docs = wrapper.Documents
		}
		key, err := cf.idempotencyKey(deps, "db-sdoc-upsert")
		if err != nil {
			return err
		}
		c, err := dbClient(fs, cf, deps, "db:search/*:write")
		if err != nil {
			return err
		}
		path := "/v1/db/instances/" + url.PathEscape(pos[0]) + "/search/indexes/" + url.PathEscape(pos[1]) + "/documents"
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodPost, path, key, map[string]any{"documents": docs}, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		fmt.Fprintf(deps.Stdout, "Upserted %s documents into %s\n", formatVal(resp["upserted"]), formatVal(resp["index_id"]))
		return nil

	case "delete":
		pos, err := parseFlagsInterleaved(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) != 3 {
			return errors.New("usage: aether db search docs delete <instance-id> <index-id> <doc-id>")
		}
		if err := validateID("instance-id", pos[0]); err != nil {
			return err
		}
		if err := validateID("index-id", pos[1]); err != nil {
			return err
		}
		if err := validateID("doc-id", pos[2]); err != nil {
			return err
		}
		c, err := dbClient(fs, cf, deps, "db:search/*:write")
		if err != nil {
			return err
		}
		path := "/v1/db/instances/" + url.PathEscape(pos[0]) + "/search/indexes/" + url.PathEscape(pos[1]) + "/documents/" + url.PathEscape(pos[2])
		var resp map[string]any
		if err := c.DoJSON(ctx, http.MethodDelete, path, "", nil, &resp); err != nil {
			return err
		}
		if *cf.JSON {
			return writeJSON(deps.Stdout, resp)
		}
		fmt.Fprintf(deps.Stdout, "Deleted document %s (deleted=%s)\n", pos[2], formatVal(resp["deleted"]))
		return nil
	default:
		return fmt.Errorf("unknown db search docs subcommand %q", sub)
	}
}

func runDBSearchQuery(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("db search query", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)

	mode := fs.String("mode", "", "fts, fuzzy, vector, or hybrid")
	queryStr := fs.String("query", "", "Search text query")
	vecRaw := fs.String("vector", "", "JSON float array query_vector")
	filterRaw := fs.String("filter", "", "Structured filter DSL JSON object")
	limit := fs.Int("limit", 10, "Max hits (1..100)")
	offset := fs.Int("offset", 0, "Offset (0..1000; limit+offset<=200 for vector/hybrid)")
	efSearch := fs.Int("ef-search", 40, "HNSW ef_search (10..400)")
	fuzzyThr := fs.Float64("fuzzy-threshold", 0.3, "pg_trgm word_similarity threshold (0.1..0.9)")
	rrfK := fs.Int("rrf-k", 0, "Override RRF k")
	ftsW := fs.Float64("fts-weight", 0, "Override RRF FTS weight")
	vecW := fs.Float64("vector-weight", 0, "Override RRF vector weight")
	highlight := fs.Bool("highlight", false, "Return XSS-safe highlights")
	hlFmt := fs.String("highlight-format", "mark", "mark, brackets, or plain")
	includeVec := fs.Bool("include-vectors", false, "Include stored embedding arrays in results")
	timeoutMs := fs.Int("timeout-ms", 5000, "Query timeout in ms (100..15000)")

	pos, err := parseFlagsInterleaved(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 2 {
		return errors.New("usage: aether db search query <instance-id> <index-id> [flags]")
	}
	if err := validateID("instance-id", pos[0]); err != nil {
		return err
	}
	if err := validateID("index-id", pos[1]); err != nil {
		return err
	}
	body := map[string]any{
		"limit":            *limit,
		"offset":           *offset,
		"ef_search":        *efSearch,
		"fuzzy_threshold":  *fuzzyThr,
		"highlight":        *highlight,
		"highlight_format": strings.TrimSpace(*hlFmt),
		"include_vectors":  *includeVec,
		"timeout_ms":       *timeoutMs,
	}
	if cf.flagWasSet(fs, "mode") {
		body["mode"] = strings.TrimSpace(*mode)
	}
	if cf.flagWasSet(fs, "query") {
		body["query"] = *queryStr
	}
	if strings.TrimSpace(*vecRaw) != "" {
		var vec []float64
		if err := json.Unmarshal([]byte(*vecRaw), &vec); err != nil {
			return fmt.Errorf("invalid --vector JSON array: %w", err)
		}
		body["query_vector"] = vec
	}
	if strings.TrimSpace(*filterRaw) != "" {
		parsed, err := parseJSONObject(*filterRaw, "--filter")
		if err != nil {
			return err
		}
		body["filter"] = parsed
	}
	if cf.flagWasSet(fs, "rrf-k") {
		body["rrf_k"] = *rrfK
	}
	if cf.flagWasSet(fs, "fts-weight") {
		body["fts_weight"] = *ftsW
	}
	if cf.flagWasSet(fs, "vector-weight") {
		body["vector_weight"] = *vecW
	}

	c, err := dbClient(fs, cf, deps, "db:search/*:read")
	if err != nil {
		return err
	}
	path := "/v1/db/instances/" + url.PathEscape(pos[0]) + "/search/indexes/" + url.PathEscape(pos[1]) + "/query"
	var resp map[string]any
	if err := c.DoJSON(ctx, http.MethodPost, path, "", body, &resp); err != nil {
		return err
	}
	if *cf.JSON {
		return writeJSON(deps.Stdout, resp)
	}
	rows := [][]string{}
	for _, item := range asSlice(resp["data"]) {
		m := asMap(item)
		scoreStr := formatVal(m["score"])
		if f, ok := m["score"].(float64); ok {
			scoreStr = strconv.FormatFloat(f, 'f', 4, 64)
		}
		rows = append(rows, []string{
			formatVal(m["doc_id"]),
			scoreStr,
			formatVal(m["fts_rank"]),
			formatVal(m["vector_rank"]),
		})
	}
	return writeTable(deps.Stdout, []string{"DOC ID", "SCORE", "FTS RANK", "VEC RANK"}, rows)
}

func runDBSearchTemplates(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("db search templates", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cf := bindCommonFlags(fs, deps)

	schemaName := fs.String("schema", "public", "Table schema name")
	tableName := fs.String("table", "", "Table name (required)")
	idCol := fs.String("id-column", "", "Primary key column name (required)")
	textColsRaw := fs.String("text-columns", "", "Text columns JSON or CSV title:A,body:B (required)")
	textConfig := fs.String("text-config", "english", "Text search configuration")
	vecCol := fs.String("vector-column", "", "Optional vector column name")
	vecDims := fs.Int("vector-dimensions", 0, "Optional vector dimensions (1..2000)")
	distMetric := fs.String("distance-metric", "cosine", "cosine, l2, or inner_product")
	hnswM := fs.Int("hnsw-m", 16, "HNSW m parameter")
	hnswEf := fs.Int("hnsw-ef-construction", 64, "HNSW ef_construction parameter")

	pos, err := parseFlagsInterleaved(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 || strings.TrimSpace(*tableName) == "" || strings.TrimSpace(*idCol) == "" || strings.TrimSpace(*textColsRaw) == "" {
		return errors.New("usage: aether db search templates <instance-id> --table <t> --id-column <c> --text-columns <cols> [flags]")
	}
	if err := validateID("instance-id", pos[0]); err != nil {
		return err
	}
	cols, err := parseSearchFields(*textColsRaw)
	if err != nil {
		return err
	}
	body := map[string]any{
		"schema_name":          strings.TrimSpace(*schemaName),
		"table_name":           strings.TrimSpace(*tableName),
		"id_column":            strings.TrimSpace(*idCol),
		"text_columns":         cols,
		"text_config":          strings.TrimSpace(*textConfig),
		"hnsw_m":               *hnswM,
		"hnsw_ef_construction": *hnswEf,
	}
	if strings.TrimSpace(*vecCol) != "" {
		body["vector_column"] = strings.TrimSpace(*vecCol)
		body["vector_dimensions"] = *vecDims
		body["distance_metric"] = strings.TrimSpace(*distMetric)
	}
	c, err := dbClient(fs, cf, deps, "db:search/*:read")
	if err != nil {
		return err
	}
	var resp map[string]any
	if err := c.DoJSON(ctx, http.MethodPost, "/v1/db/instances/"+url.PathEscape(pos[0])+"/search/templates", "", body, &resp); err != nil {
		return err
	}
	if *cf.JSON {
		return writeJSON(deps.Stdout, resp)
	}
	fmt.Fprintf(deps.Stdout, "-- Extensions\n%s\n\n-- Migration\n%s\n\n-- Indexes\n%s\n\n-- Query\n%s\n",
		formatVal(resp["extensions_sql"]),
		formatVal(resp["migration_sql"]),
		formatVal(resp["index_sql"]),
		formatVal(resp["query_sql"]),
	)
	return nil
}
