package cli

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRealtimeCLICommands(t *testing.T) {
	var seenAuthHeader string
	var seenQuery string
	var seenLastEventID string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/realtime/namespaces":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"data":{"id":"rt_ns_01abc","name":"chat"}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/realtime/namespaces/rt_ns_01abc/tokens":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"data":{"jti":"rt_tok_01abcdef","token":"jwt_tok"}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/realtime/namespaces/rt_ns_01abc/publish":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"data":{"msg_id":"rt_msg_01abc","seq":1,"deduplicated":false}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/realtime/namespaces/rt_ns_01abc/channels/room:1/history":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"data":{"channel":"room:1","messages":[]}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/realtime/namespaces/rt_ns_01abc/bridges":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"data":{"id":"rt_brg_01abc","name":"deploys"}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/realtime/sse":
			seenAuthHeader = r.Header.Get("Authorization")
			seenQuery = r.URL.RawQuery
			seenLastEventID = r.Header.Get("Last-Event-ID")
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write([]byte(": connected\n\ndata: {\"type\":\"message\",\"seq\":5}\n\n"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	run := func(args ...string) string {
		t.Helper()
		var out, errBuf bytes.Buffer
		deps := DefaultDeps()
		deps.Stdout = &out
		deps.Stderr = &errBuf
		deps.HTTPClient = srv.Client()
		deps.Getenv = func(string) string { return "" }
		full := append([]string{"realtime"}, args...)
		full = append(full, "--api-url", srv.URL, "--token", "tok-test", "--allow-insecure-http")
		if err := Run(context.Background(), full, deps); err != nil {
			t.Fatalf("command %v failed: %v (stderr: %s)", args, err, errBuf.String())
		}
		return out.String()
	}

	if got := run("ns", "create", "--name", "chat"); !strings.Contains(got, "rt_ns_01abc") {
		t.Fatalf("unexpected ns create output: %s", got)
	}
	if got := run("tokens", "mint", "rt_ns_01abc", "--sub", "u1", "--channels", "room:*"); !strings.Contains(got, "rt_tok_01abcdef") {
		t.Fatalf("unexpected tokens mint output: %s", got)
	}
	if got := run("publish", "rt_ns_01abc", "--channel", "room:1", "--event", "hi", "--data", `{"ok":true}`); !strings.Contains(got, "rt_msg_01abc") {
		t.Fatalf("unexpected publish output: %s", got)
	}
	if got := run("history", "rt_ns_01abc", "room:1", "--since-seq", "0", "--limit", "10"); !strings.Contains(got, "room:1") {
		t.Fatalf("unexpected history output: %s", got)
	}
	if got := run("bridges", "create", "rt_ns_01abc", "--name", "deploys", "--event-pattern", "compute.*", "--channel-template", "deploys:{{id}}"); !strings.Contains(got, "rt_brg_01abc") {
		t.Fatalf("unexpected bridges create output: %s", got)
	}
	if got := run("subscribe", "room:1", "--channel-token", "ch_jwt_999", "--last-event-id", "4"); !strings.Contains(got, `"seq":5`) {
		t.Fatalf("unexpected subscribe output: %s", got)
	}
	if seenAuthHeader != "Bearer ch_jwt_999" {
		t.Fatalf("expected Authorization Bearer channel token, got %q", seenAuthHeader)
	}
	if seenLastEventID != "4" {
		t.Fatalf("expected Last-Event-ID 4, got %q", seenLastEventID)
	}
	if strings.Contains(seenQuery, "ch_jwt_999") || strings.Contains(seenQuery, "token") {
		t.Fatalf("token leaked into SSE query string: %q", seenQuery)
	}
}
