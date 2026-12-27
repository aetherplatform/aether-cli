package client

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	DefaultHTTPTimeout   = 30 * time.Second
	MaxJSONResponseBytes = 10 * 1024 * 1024
	MaxErrorBodyBytes    = 64 * 1024
)

// DefaultHTTPClient returns a hardened HTTP client that disables redirects.
func DefaultHTTPClient() *http.Client {
	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	return &http.Client{
		Transport: &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			DialContext:           dialer.DialContext,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 30 * time.Second,
			IdleConnTimeout:       60 * time.Second,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("redirects are disabled for security")
		},
	}
}

// ValidateBaseURL enforces HTTPS for non-loopback hosts unless allowInsecureHTTP is set.
func ValidateBaseURL(rawURL string, allowInsecureHTTP bool) (string, error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return "", errors.New("URL must not be empty")
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Host == "" {
		return "", fmt.Errorf("invalid URL %q", rawURL)
	}
	switch strings.ToLower(parsed.Scheme) {
	case "https":
	case "http":
		if !allowInsecureHTTP && !IsLoopbackHostname(parsed.Hostname()) {
			return "", fmt.Errorf("refusing plaintext HTTP URL %q (pass --allow-insecure-http to override)", rawURL)
		}
	default:
		return "", fmt.Errorf("unsupported URL scheme %q (expected https)", parsed.Scheme)
	}
	return strings.TrimRight(trimmed, "/"), nil
}

// IsLoopbackHostname returns true for localhost, 127.0.0.1, ::1, and any loopback IP.
func IsLoopbackHostname(host string) bool {
	h := strings.Trim(strings.TrimSpace(host), "[]")
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// AutoIdempotencyKey creates a random prefixed Idempotency-Key header value.
func AutoIdempotencyKey(prefix string) string {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%s-%d", prefix, time.Now().UnixNano())
	}
	return fmt.Sprintf("%s-%s", prefix, hex.EncodeToString(b[:]))
}

// TokenResponse represents the OAuth2 /oauth/token JSON response.
type TokenResponse struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int64  `json:"expires_in"`
	Scope       string `json:"scope,omitempty"`
}

// Client handles authenticated requests across all Aether platforms.
type Client struct {
	BaseURL           string
	AuthURL           string
	Token             string
	ClientID          string
	ClientSecret      string
	Audience          string
	Scopes            string
	AllowInsecureHTTP bool
	HTTPClient        *http.Client

	mu          sync.Mutex
	cachedToken string
	cachedExp   time.Time
}

// APIError captures structured Aether JSON API errors.
type APIError struct {
	Status  int
	Code    string
	Message string
}

func (e *APIError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("api error (%d %s): %s", e.Status, e.Code, e.Message)
	}
	return fmt.Sprintf("api error (%d): %s", e.Status, e.Message)
}

// New constructs a validated Client instance.
func New(cfg Client) (*Client, error) {
	baseURL, err := ValidateBaseURL(cfg.BaseURL, cfg.AllowInsecureHTTP)
	if err != nil {
		return nil, err
	}
	cfg.BaseURL = baseURL
	if strings.TrimSpace(cfg.AuthURL) != "" {
		authURL, err := ValidateBaseURL(cfg.AuthURL, cfg.AllowInsecureHTTP)
		if err != nil {
			return nil, fmt.Errorf("auth url: %w", err)
		}
		cfg.AuthURL = authURL
	}
	cfg.Token = strings.TrimSpace(cfg.Token)
	cfg.ClientID = strings.TrimSpace(cfg.ClientID)
	cfg.Audience = strings.TrimSpace(cfg.Audience)
	cfg.Scopes = strings.TrimSpace(cfg.Scopes)
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = DefaultHTTPClient()
	}
	return &cfg, nil
}

// ResolveToken returns an explicit bearer token or exchanges client_credentials at AuthURL.
func (c *Client) ResolveToken(ctx context.Context) (string, error) {
	if c.Token != "" {
		return c.Token, nil
	}
	if c.ClientID == "" || c.ClientSecret == "" {
		return "", nil
	}
	c.mu.Lock()
	if c.cachedToken != "" && time.Now().Add(30*time.Second).Before(c.cachedExp) {
		tok := c.cachedToken
		c.mu.Unlock()
		return tok, nil
	}
	c.mu.Unlock()

	if c.AuthURL == "" {
		return "", errors.New("client_credentials auth requires auth_url")
	}
	tokResp, err := c.ExchangeClientCredentials(ctx, c.Audience, c.Scopes)
	if err != nil {
		return "", err
	}
	ttl := time.Duration(tokResp.ExpiresIn) * time.Second
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	c.mu.Lock()
	c.cachedToken = tokResp.AccessToken
	c.cachedExp = time.Now().Add(ttl)
	c.mu.Unlock()
	return tokResp.AccessToken, nil
}

// ExchangeClientCredentials performs a single-audience OAuth2 client_credentials exchange.
func (c *Client) ExchangeClientCredentials(ctx context.Context, audience, scope string) (TokenResponse, error) {
	if c.AuthURL == "" {
		return TokenResponse{}, errors.New("auth_url is required for token exchange")
	}
	if c.ClientID == "" || c.ClientSecret == "" {
		return TokenResponse{}, errors.New("client_id and client_secret are required for token exchange")
	}
	form := url.Values{}
	form.Set("grant_type", "client_credentials")
	form.Set("client_id", c.ClientID)
	form.Set("client_secret", c.ClientSecret)
	if strings.TrimSpace(audience) != "" {
		form.Set("audience", strings.TrimSpace(audience))
	}
	if strings.TrimSpace(scope) != "" {
		form.Set("scope", strings.TrimSpace(scope))
	}

	reqCtx, cancel := context.WithTimeout(ctx, DefaultHTTPTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, c.AuthURL+"/oauth/token", strings.NewReader(form.Encode()))
	if err != nil {
		return TokenResponse{}, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return TokenResponse{}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		rawErr, _ := io.ReadAll(io.LimitReader(resp.Body, MaxErrorBodyBytes))
		return TokenResponse{}, DecodeAPIError(resp.StatusCode, rawErr)
	}
	raw, err := ReadBoundedBody(resp.Body, MaxJSONResponseBytes)
	if err != nil {
		return TokenResponse{}, err
	}
	var tok TokenResponse
	if err := json.Unmarshal(raw, &tok); err != nil {
		return TokenResponse{}, fmt.Errorf("decode token response: %w", err)
	}
	if strings.TrimSpace(tok.AccessToken) == "" {
		return TokenResponse{}, errors.New("token endpoint returned an empty access_token")
	}
	return tok, nil
}

// DoJSON sends an authenticated JSON API request and decodes the response into out (if non-nil).
func (c *Client) DoJSON(ctx context.Context, method, path, idempotencyKey string, reqBody, out any) error {
	return c.DoJSONWithHeaders(ctx, method, path, idempotencyKey, nil, reqBody, out)
}

// DoJSONWithHeaders is like DoJSON with optional extra HTTP headers.
func (c *Client) DoJSONWithHeaders(ctx context.Context, method, path, idempotencyKey string, headers map[string]string, reqBody, out any) error {
	raw, err := c.DoRaw(ctx, method, path, idempotencyKey, headers, reqBody)
	if err != nil {
		return err
	}
	if out == nil {
		return nil
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return errors.New("empty response body")
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("decode response: %w", err)
	}
	return nil
}

// DoRaw sends an authenticated JSON API request and returns raw response bytes.
func (c *Client) DoRaw(ctx context.Context, method, path, idempotencyKey string, headers map[string]string, reqBody any) ([]byte, error) {
	reqCtx, cancel := context.WithTimeout(ctx, DefaultHTTPTimeout)
	defer cancel()

	var bodyReader io.Reader
	if reqBody != nil {
		switch v := reqBody.(type) {
		case json.RawMessage:
			bodyReader = bytes.NewReader(v)
		case []byte:
			bodyReader = bytes.NewReader(v)
		default:
			encoded, err := json.Marshal(reqBody)
			if err != nil {
				return nil, err
			}
			bodyReader = bytes.NewReader(encoded)
		}
	}

	target := c.BaseURL + path
	req, err := http.NewRequestWithContext(reqCtx, method, target, bodyReader)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	tok, err := c.ResolveToken(reqCtx)
	if err != nil {
		return nil, err
	}
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	if idempotencyKey != "" {
		req.Header.Set("Idempotency-Key", idempotencyKey)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		rawErr, err := io.ReadAll(io.LimitReader(resp.Body, MaxErrorBodyBytes))
		if err != nil {
			return nil, err
		}
		return nil, DecodeAPIError(resp.StatusCode, rawErr)
	}
	return ReadBoundedBody(resp.Body, MaxJSONResponseBytes)
}

// PutBinary uploads raw bytes to a presigned PUT URL with optional headers.
func (c *Client) PutBinary(ctx context.Context, uploadURL string, body []byte, contentType string, headers map[string]string) error {
	if _, err := ValidateBaseURL(uploadURL, c.AllowInsecureHTTP); err != nil {
		return err
	}
	reqCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPut, uploadURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.ContentLength = int64(len(body))
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		rawErr, _ := io.ReadAll(io.LimitReader(resp.Body, MaxErrorBodyBytes))
		return DecodeAPIError(resp.StatusCode, rawErr)
	}
	return nil
}

// GetBinary downloads bytes from a presigned GET URL directly into dst.
func (c *Client) GetBinary(ctx context.Context, downloadURL string, dst io.Writer) (int64, error) {
	if _, err := ValidateBaseURL(downloadURL, c.AllowInsecureHTTP); err != nil {
		return 0, err
	}
	reqCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, downloadURL, nil)
	if err != nil {
		return 0, err
	}
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		rawErr, _ := io.ReadAll(io.LimitReader(resp.Body, MaxErrorBodyBytes))
		return 0, DecodeAPIError(resp.StatusCode, rawErr)
	}
	return io.Copy(dst, resp.Body)
}

// LogLine represents a structured runtime or build log event.
type LogLine struct {
	Timestamp  string `json:"timestamp"`
	Stream     string `json:"stream"`
	Message    string `json:"message"`
	PodName    string `json:"pod_name,omitempty"`
	RevisionID string `json:"revision_id,omitempty"`
}

// StreamLogs fetches JSON logs or streams text/event-stream SSE log lines.
func (c *Client) StreamLogs(ctx context.Context, path string, follow bool, limit int, since string, out io.Writer) error {
	query := url.Values{}
	if follow {
		query.Set("follow", "true")
	}
	if limit > 0 {
		query.Set("limit", fmt.Sprintf("%d", limit))
	}
	if strings.TrimSpace(since) != "" {
		query.Set("since", strings.TrimSpace(since))
	}
	target := c.BaseURL + path
	if enc := query.Encode(); enc != "" {
		target += "?" + enc
	}

	reqCtx := ctx
	var cancel context.CancelFunc
	if !follow {
		reqCtx, cancel = context.WithTimeout(ctx, DefaultHTTPTimeout)
		defer cancel()
	}

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, target, nil)
	if err != nil {
		return err
	}
	tok, err := c.ResolveToken(reqCtx)
	if err != nil {
		return err
	}
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	if follow {
		req.Header.Set("Accept", "text/event-stream")
	} else {
		req.Header.Set("Accept", "application/json")
	}

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		rawErr, _ := io.ReadAll(io.LimitReader(resp.Body, MaxErrorBodyBytes))
		return DecodeAPIError(resp.StatusCode, rawErr)
	}

	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if strings.Contains(ct, "text/event-stream") {
		return StreamSSE(resp.Body, out)
	}

	body, err := ReadBoundedBody(resp.Body, MaxJSONResponseBytes)
	if err != nil {
		return err
	}
	var envelope struct {
		Data []LogLine `json:"data"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		return fmt.Errorf("decode logs response: %w", err)
	}
	for _, line := range envelope.Data {
		if err := writeLogLine(out, line); err != nil {
			return err
		}
	}
	return nil
}

// StreamSSE decodes Server-Sent Events log frames until event: done or EOF.
func StreamSSE(body io.Reader, out io.Writer) error {
	scanner := bufio.NewScanner(body)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	var dataLines []string
	var eventName string

	flushEvent := func() (bool, error) {
		ev := eventName
		eventName = ""
		if ev == "done" {
			dataLines = nil
			return true, nil
		}
		if len(dataLines) == 0 {
			return false, nil
		}
		payload := strings.Join(dataLines, "\n")
		dataLines = nil
		if ev == "error" {
			return true, fmt.Errorf("log stream error: %s", payload)
		}
		var line LogLine
		if err := json.Unmarshal([]byte(payload), &line); err == nil && (line.Message != "" || line.Timestamp != "") {
			return false, writeLogLine(out, line)
		}
		_, err := fmt.Fprintln(out, payload)
		return false, err
	}

	for scanner.Scan() {
		raw := scanner.Text()
		if raw == "" {
			stop, err := flushEvent()
			if err != nil {
				return err
			}
			if stop {
				return nil
			}
			continue
		}
		if strings.HasPrefix(raw, ":") {
			continue
		}
		if strings.HasPrefix(raw, "event:") {
			eventName = strings.TrimSpace(strings.TrimPrefix(raw, "event:"))
			continue
		}
		if strings.HasPrefix(raw, "data:") {
			dataLines = append(dataLines, strings.TrimSpace(strings.TrimPrefix(raw, "data:")))
		}
	}
	if err := scanner.Err(); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	_, err := flushEvent()
	return err
}

func writeLogLine(out io.Writer, line LogLine) error {
	stream := line.Stream
	if stream == "" {
		stream = "stdout"
	}
	if line.PodName != "" {
		_, err := fmt.Fprintf(out, "%s [%s] (%s) %s\n", line.Timestamp, stream, line.PodName, line.Message)
		return err
	}
	_, err := fmt.Fprintf(out, "%s [%s] %s\n", line.Timestamp, stream, line.Message)
	return err
}

// ReadBoundedBody reads up to limit bytes or returns an error.
func ReadBoundedBody(r io.Reader, limit int64) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, fmt.Errorf("response body exceeded %d bytes", limit)
	}
	return raw, nil
}

// DecodeAPIError parses standard Aether error envelopes or falls back to status text.
func DecodeAPIError(status int, raw []byte) error {
	var apiErr struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
		ErrorOAuth string `json:"error_description"`
		OAuthCode  string `json:"error"`
	}
	if err := json.Unmarshal(raw, &apiErr); err == nil {
		if apiErr.Error.Message != "" {
			return &APIError{Status: status, Code: apiErr.Error.Code, Message: apiErr.Error.Message}
		}
		if apiErr.ErrorOAuth != "" {
			return &APIError{Status: status, Code: apiErr.OAuthCode, Message: apiErr.ErrorOAuth}
		}
	}
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		trimmed = http.StatusText(status)
	}
	return &APIError{Status: status, Message: trimmed}
}
