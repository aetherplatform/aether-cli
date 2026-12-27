package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDBSearchCLICommands(t *testing.T) {
	var seen []string
	var lastQueryBody map[string]any
	var lastUpsertBody map[string]any

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Method+" "+r.URL.RequestURI())
		bodyBytes, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/db/instances/dbi_1/search/indexes":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"id": "db_sidx_1", "name": "articles", "database_name": "app"}})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/db/instances/dbi_1/search/indexes":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []map[string]any{{"id": "db_sidx_1", "name": "articles", "database_name": "app", "text_config": "english", "vector_dimensions": 3, "distance_metric": "cosine", "reindex_required": false, "status": "active"}}})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/db/instances/dbi_1/search/indexes/db_sidx_1":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"id": "db_sidx_1", "name": "articles", "status": "active"}})
		case r.Method == http.MethodPatch && r.URL.Path == "/v1/db/instances/dbi_1/search/indexes/db_sidx_1":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"id": "db_sidx_1", "reindex_required": true}})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/db/instances/dbi_1/search/indexes/db_sidx_1/reindex":
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"id": "db_sidx_1"}, "operation": map[string]any{"id": "db_op_1", "status": "pending"}})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/db/instances/dbi_1/search/indexes/db_sidx_1/stats":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"index_id": "db_sidx_1", "estimated_doc_count": 42, "table_bytes": 1024, "index_bytes": 2048, "total_bytes": 3072, "reindex_required": false}})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/db/instances/dbi_1/search/indexes/db_sidx_1/documents":
			_ = json.Unmarshal(bodyBytes, &lastUpsertBody)
			_ = json.NewEncoder(w).Encode(map[string]any{"index_id": "db_sidx_1", "upserted": 1})
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/db/instances/dbi_1/search/indexes/db_sidx_1/documents/doc_1":
			_ = json.NewEncoder(w).Encode(map[string]any{"index_id": "db_sidx_1", "doc_id": "doc_1", "deleted": true})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/db/instances/dbi_1/search/indexes/db_sidx_1/query":
			_ = json.Unmarshal(bodyBytes, &lastQueryBody)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []map[string]any{{"doc_id": "doc_1", "score": 0.91, "fts_rank": 1, "vector_rank": 1}}, "meta": map[string]any{"mode": "hybrid"}})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/db/instances/dbi_1/search/templates":
			_ = json.NewEncoder(w).Encode(map[string]any{"extensions_sql": "CREATE EXTENSION pg_trgm;", "migration_sql": "ALTER TABLE articles;", "index_sql": "CREATE INDEX;", "query_sql": "SELECT 1;"})
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/db/instances/dbi_1/search/indexes/db_sidx_1":
			_ = json.NewEncoder(w).Encode(map[string]any{"deleted": true, "index_id": "db_sidx_1"})
		default:
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]any{})
		}
	}))
	defer server.Close()

	run := func(args ...string) string {
		t.Helper()
		var out, errBuf bytes.Buffer
		deps := Deps{
			Getenv:     func(string) string { return "" },
			Stdout:     &out,
			Stderr:     &errBuf,
			HTTPClient: server.Client(),
			NewKey:     func() (string, error) { return "idem-srch", nil },
		}
		full := append([]string{"db", "search"}, args...)
		full = append(full, "--api-url", server.URL, "--token", "tok", "--allow-insecure-http")
		if err := Run(context.Background(), full, deps); err != nil {
			t.Fatalf("aether %v failed: %v (stderr=%s)", full, err, errBuf.String())
		}
		return out.String()
	}

	if out := run("indexes", "create", "dbi_1", "--name", "articles", "--fields", "title:A,body:B", "--vector-dimensions", "3", "--distance-metric", "cosine"); !strings.Contains(out, "db_sidx_1") {
		t.Fatalf("unexpected create output: %s", out)
	}
	if out := run("indexes", "list", "dbi_1"); !strings.Contains(out, "articles") {
		t.Fatalf("unexpected list output: %s", out)
	}
	run("indexes", "get", "dbi_1", "db_sidx_1")
	if out := run("indexes", "update", "dbi_1", "db_sidx_1", "--text-config", "simple"); !strings.Contains(out, "reindex_required=true") {
		t.Fatalf("unexpected update output: %s", out)
	}
	if out := run("indexes", "reindex", "dbi_1", "db_sidx_1"); !strings.Contains(out, "db_op_1") {
		t.Fatalf("unexpected reindex output: %s", out)
	}
	if out := run("indexes", "stats", "dbi_1", "db_sidx_1"); !strings.Contains(out, "42") {
		t.Fatalf("unexpected stats output: %s", out)
	}

	tmp := filepath.Join(t.TempDir(), "docs.json")
	if err := os.WriteFile(tmp, []byte(`[{"doc_id":"doc_1","content":{"title":"Hybrid"},"embedding":[1,0,0]}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	if out := run("docs", "upsert", "dbi_1", "db_sidx_1", "--file", tmp); !strings.Contains(out, "Upserted 1") {
		t.Fatalf("unexpected upsert output: %s", out)
	}
	if len(asSlice(lastUpsertBody["documents"])) != 1 {
		t.Fatalf("expected 1 document in upsert payload, got %+v", lastUpsertBody)
	}
	if out := run("query", "dbi_1", "db_sidx_1", "--mode", "hybrid", "--query", "hybrid", "--vector", "[1,0,0]", "--filter", `{"field":"tag","op":"eq","value":"pg"}`, "--highlight"); !strings.Contains(out, "doc_1") {
		t.Fatalf("unexpected query output: %s", out)
	}
	if lastQueryBody["mode"] != "hybrid" || lastQueryBody["highlight"] != true {
		t.Fatalf("unexpected query body: %+v", lastQueryBody)
	}
	run("docs", "delete", "dbi_1", "db_sidx_1", "doc_1")
	if out := run("templates", "dbi_1", "--table", "articles", "--id-column", "id", "--text-columns", "title:A,body:B", "--vector-column", "embedding", "--vector-dimensions", "3"); !strings.Contains(out, "pg_trgm") {
		t.Fatalf("unexpected templates output: %s", out)
	}
	run("indexes", "delete", "dbi_1", "db_sidx_1")

	if len(seen) != 11 {
		t.Fatalf("expected 11 HTTP calls, got %d: %v", len(seen), seen)
	}
}
