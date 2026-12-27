package cli

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestQueuesCommandsRoundTrip(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/queues":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"data":{"id":"que_1","name":"jobs"}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/queues":
			_, _ = w.Write([]byte(`{"data":[{"id":"que_1"}],"next_cursor":null}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/queues/que_1":
			_, _ = w.Write([]byte(`{"data":{"id":"que_1"}}`))
		case r.Method == http.MethodPatch && r.URL.Path == "/v1/queues/que_1":
			_, _ = w.Write([]byte(`{"data":{"id":"que_1"}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/queues/que_1/pause":
			_, _ = w.Write([]byte(`{"data":{"id":"que_1","status":"paused"}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/queues/que_1/resume":
			_, _ = w.Write([]byte(`{"data":{"id":"que_1","status":"active"}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/queues/que_1/purge":
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"data":{"id":"que_1","purge_generation":1}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/queues/que_1/rotate-secret":
			_, _ = w.Write([]byte(`{"data":{"queue_id":"que_1","signing_secret":"qsec_2"}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/queues/que_1/messages":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"data":{"id":"qmsg_1","deduplicated":false}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/queues/que_1/messages/batch":
			_, _ = w.Write([]byte(`{"data":[{"id":"qmsg_2","deduplicated":false}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/queues/que_1/messages/qmsg_1":
			_, _ = w.Write([]byte(`{"data":{"id":"qmsg_1"}}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/queues/que_1/messages/qmsg_1":
			_, _ = w.Write([]byte(`{"data":{"id":"qmsg_1","cancelled":true}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/queues/que_1/lease":
			_, _ = w.Write([]byte(`{"data":[{"id":"qmsg_1","lease_token":"qls_1"}]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/queues/que_1/messages/qmsg_1/ack":
			_, _ = w.Write([]byte(`{"data":{"id":"qmsg_1","state":"acked","already_acked":false}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/queues/que_1/messages/qmsg_1/nack":
			_, _ = w.Write([]byte(`{"data":{"id":"qmsg_1","state":"ready"}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/queues/que_1/messages/qmsg_1/touch":
			_, _ = w.Write([]byte(`{"data":{"id":"qmsg_1"}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/queues/que_1/dlq":
			_, _ = w.Write([]byte(`{"data":[{"id":"qdlq_1"}],"next_cursor":null}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/queues/que_1/dlq/qdlq_1":
			_, _ = w.Write([]byte(`{"data":{"id":"qdlq_1"}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/queues/que_1/dlq/qdlq_1/redrive":
			_, _ = w.Write([]byte(`{"data":{"dlq_id":"qdlq_1","message_id":"qmsg_3"}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/queues/que_1/dlq/redrive":
			_, _ = w.Write([]byte(`{"data":{"redriven_count":1,"message_ids":["qmsg_3"]}}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/queues/que_1/dlq/qdlq_1":
			_, _ = w.Write([]byte(`{"data":{"id":"qdlq_1","deleted":true}}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/queues/que_1":
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"data":{"id":"que_1","deleted":true}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":{"code":"not_found","message":"unexpected"}}`))
		}
	}))
	defer srv.Close()

	run := func(prefixLen int, args ...string) {
		t.Helper()
		var out, errBuf bytes.Buffer
		full := append([]string{}, args[:prefixLen]...)
		full = append(full, "--api-url", srv.URL, "--token", "tok_test", "--allow-insecure-http")
		full = append(full, args[prefixLen:]...)
		if err := Run(context.Background(), full, Deps{Stdout: &out, Stderr: &errBuf}); err != nil {
			t.Fatalf("aether %v failed: %v (stderr: %s)", args, err, errBuf.String())
		}
	}

	run(2, "queues", "create", "--name", "jobs", "--mode", "pull")
	run(2, "queues", "list", "--mode", "pull")
	run(2, "queues", "get", "que_1")
	run(2, "queues", "update", "--visibility", "60", "que_1")
	run(2, "queues", "pause", "que_1")
	run(2, "queues", "resume", "que_1")
	run(2, "queues", "purge", "que_1")
	run(2, "queues", "rotate-secret", "que_1")
	run(2, "queues", "enqueue", "--payload", `{"ok":true}`, "que_1")
	run(2, "queues", "enqueue-batch", "--messages", `[{"payload":{"ok":true}}]`, "que_1")
	run(3, "queues", "message", "get", "que_1", "qmsg_1")
	run(3, "queues", "message", "cancel", "que_1", "qmsg_1")
	run(2, "queues", "lease", "--batch-size", "1", "que_1")
	run(2, "queues", "ack", "--lease-token", "qls_1", "que_1", "qmsg_1")
	run(2, "queues", "nack", "--lease-token", "qls_1", "que_1", "qmsg_1")
	run(2, "queues", "touch", "--lease-token", "qls_1", "que_1", "qmsg_1")
	run(3, "queues", "dlq", "list", "que_1")
	run(3, "queues", "dlq", "get", "que_1", "qdlq_1")
	run(3, "queues", "dlq", "redrive", "que_1", "qdlq_1")
	run(3, "queues", "dlq", "redrive-batch", "--ids", "qdlq_1", "que_1")
	run(3, "queues", "dlq", "delete", "que_1", "qdlq_1")
	run(2, "queues", "delete", "que_1")
}
