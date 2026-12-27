package cli

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNotificationsInboundCLI(t *testing.T) {
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Method+" "+r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/notifications/email/inbound/domains/sandbox":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":"dom_1","domain":"in-cli-a1b2.useaether.run","mx_status":"verified"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/notifications/email/inbound/routes":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"route":{"id":"iem_rte_1","status":"active"},"signing_secret":"iem_whsec_cli"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/notifications/email/inbound/messages/iem_msg_1/body/text":
			_, _ = w.Write([]byte(`{"message_id":"iem_msg_1","part":"text","content":"hi","size_bytes":2}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/notifications/email/inbound/messages/iem_msg_1/attachments/iem_att_1/download":
			_, _ = w.Write([]byte(`{"attachment_id":"iem_att_1","download_url":"https://storage.local/a"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/notifications/email/inbound/deliveries/iem_dlv_1/replay":
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"id":"iem_dlv_2","status":"pending"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"unexpected"}`))
		}
	}))
	defer srv.Close()

	run := func(args ...string) string {
		t.Helper()
		var out, errBuf bytes.Buffer
		deps := Deps{
			Stdout: &out,
			Stderr: &errBuf,
			Getenv: func(k string) string {
				if k == "AETHER_API_URL" {
					return srv.URL
				}
				if k == "AETHER_TOKEN" {
					return "tok_test"
				}
				return ""
			},
			HTTPClient: srv.Client(),
		}
		if err := Run(context.Background(), args, deps); err != nil {
			t.Fatalf("args %v failed: %v (stderr=%s)", args, err, errBuf.String())
		}
		return out.String()
	}

	if out := run("notifications", "inbound", "domains", "sandbox", "--slug", "cli", "--api-url", srv.URL, "--token", "tok_test"); !strings.Contains(out, "in-cli-a1b2.useaether.run") {
		t.Fatalf("unexpected domain output: %s", out)
	}
	if out := run("notifications", "inbound", "routes", "create", "--domain-id", "dom_1", "--name", "wh", "--action", "webhook", "--webhook-url", "https://example.test/hook", "--api-url", srv.URL, "--token", "tok_test"); !strings.Contains(out, "iem_rte_1") {
		t.Fatalf("unexpected route output: %s", out)
	}
	if out := run("notifications", "inbound", "messages", "body", "iem_msg_1", "--part", "text", "--api-url", srv.URL, "--token", "tok_test"); !strings.Contains(out, `"content": "hi"`) {
		t.Fatalf("unexpected body output: %s", out)
	}
	if out := run("notifications", "inbound", "messages", "attachment-download", "iem_msg_1", "iem_att_1", "--api-url", srv.URL, "--token", "tok_test"); !strings.Contains(out, "storage.local") {
		t.Fatalf("unexpected attachment output: %s", out)
	}
	if out := run("notifications", "inbound", "deliveries", "replay", "iem_dlv_1", "--api-url", srv.URL, "--token", "tok_test"); !strings.Contains(out, "iem_dlv_2") {
		t.Fatalf("unexpected replay output: %s", out)
	}
	if len(seen) != 5 {
		t.Fatalf("expected 5 HTTP calls, got %d: %v", len(seen), seen)
	}
}
