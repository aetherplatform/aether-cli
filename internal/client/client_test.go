package client

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestValidateBaseURLAndRedirects(t *testing.T) {
	if _, err := ValidateBaseURL("http://api.useaether.co", false); err == nil {
		t.Fatal("expected remote http:// to be rejected")
	}
	if _, err := ValidateBaseURL("http://api.useaether.co", true); err != nil {
		t.Fatalf("expected --allow-insecure-http to allow remote http://: %v", err)
	}
	if _, err := ValidateBaseURL("http://127.0.0.1:4000", false); err != nil {
		t.Fatalf("expected loopback http:// to be allowed: %v", err)
	}
	if _, err := ValidateBaseURL("http://[::1]:4000", false); err != nil {
		t.Fatalf("expected IPv6 loopback http:// to be allowed: %v", err)
	}

	c := DefaultHTTPClient()
	req, _ := http.NewRequest(http.MethodGet, "https://api.useaether.co", nil)
	if err := c.CheckRedirect(req, []*http.Request{req}); err == nil {
		t.Fatal("expected redirects to be disabled")
	}
}

func TestClientCredentialsExchangeAndCaching(t *testing.T) {
	var tokenCalls int
	var seenAuth string

	c, err := New(Client{
		BaseURL:      "https://api.useaether.test",
		AuthURL:      "https://auth.useaether.test",
		ClientID:     "ac_live_1",
		ClientSecret: "sec_1",
		Audience:     "aether-compute",
		Scopes:       "compute:services/*:read",
		HTTPClient: &http.Client{Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
			if r.URL.Path == "/oauth/token" {
				tokenCalls++
				body, _ := io.ReadAll(r.Body)
				if !strings.Contains(string(body), "grant_type=client_credentials") ||
					!strings.Contains(string(body), "audience=aether-compute") {
					t.Fatalf("unexpected token form body: %s", string(body))
				}
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(strings.NewReader(`{"access_token":"exchanged-jwt","token_type":"Bearer","expires_in":300}`)),
				}, nil
			}
			seenAuth = r.Header.Get("Authorization")
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"data":[]}`)),
			}, nil
		})},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	var out map[string]any
	if err := c.DoJSON(context.Background(), http.MethodGet, "/v1/compute/services", "", nil, &out); err != nil {
		t.Fatalf("first DoJSON: %v", err)
	}
	if err := c.DoJSON(context.Background(), http.MethodGet, "/v1/compute/services", "", nil, &out); err != nil {
		t.Fatalf("second DoJSON: %v", err)
	}
	if tokenCalls != 1 {
		t.Fatalf("expected 1 cached token exchange, got %d", tokenCalls)
	}
	if seenAuth != "Bearer exchanged-jwt" {
		t.Fatalf("expected Bearer exchanged-jwt, got %q", seenAuth)
	}
}

func TestStreamSSEStopsOnDoneAndErrorsOnError(t *testing.T) {
	var out bytes.Buffer
	stream := ": keepalive\n\nevent: log\ndata: {\"timestamp\":\"t1\",\"stream\":\"stdout\",\"message\":\"ok\"}\n\nevent: done\ndata: {}\n\nevent: log\ndata: {\"timestamp\":\"t2\",\"stream\":\"stdout\",\"message\":\"ignored\"}\n\n"
	if err := StreamSSE(strings.NewReader(stream), &out); err != nil {
		t.Fatalf("StreamSSE done: %v", err)
	}
	if !strings.Contains(out.String(), "ok") || strings.Contains(out.String(), "ignored") {
		t.Fatalf("unexpected StreamSSE output: %q", out.String())
	}

	var errOut bytes.Buffer
	if err := StreamSSE(strings.NewReader("event: error\ndata: {\"message\":\"boom\"}\n\n"), &errOut); err == nil {
		t.Fatal("expected StreamSSE error")
	}
}
