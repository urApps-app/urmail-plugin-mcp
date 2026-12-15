package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestBridgeJSONSessionLifecycleAndDeleteOnEOF(t *testing.T) {
	const pat = "urp_super_secret_pat_token_12345"

	var (
		mu             sync.Mutex
		methods        []string
		sessionHeaders []string
		protoHeaders   []string
		authHeaders    []string
		acceptHeaders  []string
		deleteReceived bool
		deleteSession  string
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()

		methods = append(methods, r.Method)
		sessionHeaders = append(sessionHeaders, r.Header.Get("Mcp-Session-Id"))
		protoHeaders = append(protoHeaders, r.Header.Get("MCP-Protocol-Version"))
		authHeaders = append(authHeaders, r.Header.Get("Authorization"))
		acceptHeaders = append(acceptHeaders, r.Header.Get("Accept"))

		if r.Method == http.MethodDelete {
			deleteReceived = true
			deleteSession = r.Header.Get("Mcp-Session-Id")
			w.WriteHeader(http.StatusNoContent)
			return
		}

		body, _ := io.ReadAll(r.Body)
		var req map[string]any
		_ = json.Unmarshal(body, &req)
		method, _ := req["method"].(string)

		switch method {
		case "initialize":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Mcp-Session-Id", "sess-abc-999")
			w.Header().Set("MCP-Protocol-Version", "2025-03-26")
			w.WriteHeader(http.StatusOK)
			// Pretty-printed JSON to verify compaction to single line.
			_, _ = io.WriteString(w, "{\n  \"jsonrpc\": \"2.0\",\n  \"id\": 1,\n  \"result\": {\n    \"protocolVersion\": \"2025-03-26\"\n  }\n}\n")
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		case "tools/list":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"mail.list_folders"}]}}`)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer srv.Close()

	stdinData := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`,
		``,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
	}, "\n") + "\n"

	var stdout, stderr bytes.Buffer
	b := &Bridge{
		MCPURL:     srv.URL + "/mcp",
		HTTPClient: srv.Client(),
		Tokens:     &StaticTokenProvider{Token: pat},
		Stdin:      strings.NewReader(stdinData),
		Stdout:     &stdout,
		Stderr:     &stderr,
	}

	if err := b.Run(context.Background()); err != nil {
		t.Fatalf("Bridge.Run returned error: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 JSON-RPC response lines on stdout (notification must produce none), got %d: %q", len(lines), stdout.String())
	}

	var resp1, resp2 map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &resp1); err != nil {
		t.Fatalf("line 0 invalid JSON: %v (%q)", err, lines[0])
	}
	if err := json.Unmarshal([]byte(lines[1]), &resp2); err != nil {
		t.Fatalf("line 1 invalid JSON: %v (%q)", err, lines[1])
	}

	mu.Lock()
	defer mu.Unlock()
	if !deleteReceived {
		t.Fatalf("expected DELETE request on EOF to clean up session")
	}
	if deleteSession != "sess-abc-999" {
		t.Fatalf("expected DELETE Mcp-Session-Id=sess-abc-999, got %q", deleteSession)
	}
	if len(methods) != 4 || methods[0] != "POST" || methods[1] != "POST" || methods[2] != "POST" || methods[3] != "DELETE" {
		t.Fatalf("unexpected request method sequence: %v", methods)
	}
	if sessionHeaders[0] != "" || sessionHeaders[1] != "sess-abc-999" || sessionHeaders[2] != "sess-abc-999" {
		t.Fatalf("unexpected Mcp-Session-Id propagation: %v", sessionHeaders)
	}
	for i := 0; i < 3; i++ {
		if acceptHeaders[i] != "application/json, text/event-stream" {
			t.Fatalf("req %d Accept header mismatch: %q", i, acceptHeaders[i])
		}
		if protoHeaders[i] != "2025-03-26" {
			t.Fatalf("req %d MCP-Protocol-Version mismatch: %q", i, protoHeaders[i])
		}
		if authHeaders[i] != "Bearer "+pat {
			t.Fatalf("req %d Authorization mismatch", i)
		}
	}
	if strings.Contains(stderr.String(), pat) {
		t.Fatalf("stderr leaked bearer token: %q", stderr.String())
	}
}

func TestBridgeSSEResponseParsing(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
		w.Header().Set("Mcp-Session-Id", "sess-sse-1")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, ": keep-alive comment\n")
		_, _ = io.WriteString(w, "event: message\n")
		_, _ = io.WriteString(w, "id: 1\n")
		_, _ = io.WriteString(w, "data: {\"jsonrpc\":\"2.0\",\n")
		_, _ = io.WriteString(w, "data: \"method\":\"notifications/progress\",\"params\":{\"progress\":50}}\n\n")
		_, _ = io.WriteString(w, "event: message\n")
		_, _ = io.WriteString(w, "data: {\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{\"ok\":true}}\n\n")
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
	}))
	defer srv.Close()

	var stdout, stderr bytes.Buffer
	b := &Bridge{
		MCPURL:     srv.URL + "/mcp",
		HTTPClient: srv.Client(),
		Tokens:     &StaticTokenProvider{Token: "urp_sse_token"},
		Stdin:      strings.NewReader(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"mail.search_messages"}}` + "\n"),
		Stdout:     &stdout,
		Stderr:     &stderr,
	}

	if err := b.Run(context.Background()); err != nil {
		t.Fatalf("Bridge.Run failed: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 SSE JSON-RPC events on stdout, got %d: %q", len(lines), stdout.String())
	}
	var ev1, ev2 map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &ev1); err != nil {
		t.Fatalf("SSE event 1 invalid JSON: %v (%q)", err, lines[0])
	}
	if ev1["method"] != "notifications/progress" {
		t.Fatalf("unexpected SSE event 1: %v", ev1)
	}
	if err := json.Unmarshal([]byte(lines[1]), &ev2); err != nil {
		t.Fatalf("SSE event 2 invalid JSON: %v (%q)", err, lines[1])
	}
	if ev2["id"] != float64(7) {
		t.Fatalf("unexpected SSE event 2 id: %v", ev2["id"])
	}
}

func TestBridgeAutoRefreshesExpiredOAuthTokenAndRetries401(t *testing.T) {
	const (
		expiredAccess  = "oauth_expired_access_secret_aaa"
		freshAccess    = "oauth_fresh_access_secret_bbb"
		secondAccess   = "oauth_second_access_secret_ccc"
		initialRefresh = "oauth_refresh_secret_111"
		rotatedRefresh = "oauth_refresh_secret_222"
	)

	var (
		mu           sync.Mutex
		refreshCount int
		mcpCalls     int
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()

		switch r.URL.Path {
		case "/api/open/v1/oauth/token":
			_ = r.ParseForm()
			if r.Form.Get("grant_type") != "refresh_token" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			refreshCount++
			w.Header().Set("Content-Type", "application/json")
			if refreshCount == 1 {
				if r.Form.Get("refresh_token") != initialRefresh {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				_ = json.NewEncoder(w).Encode(OAuthTokenResponse{
					AccessToken:  freshAccess,
					RefreshToken: rotatedRefresh,
					TokenType:    "Bearer",
					ExpiresIn:    3600,
				})
				return
			}
			if r.Form.Get("refresh_token") != rotatedRefresh {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(OAuthTokenResponse{
				AccessToken:  secondAccess,
				RefreshToken: rotatedRefresh,
				TokenType:    "Bearer",
				ExpiresIn:    3600,
			})
		case "/mcp":
			if r.Method == http.MethodDelete {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			mcpCalls++
			auth := r.Header.Get("Authorization")
			// First call arrives with proactively refreshed freshAccess; simulate server revoking it with 401 once.
			if mcpCalls == 1 && auth == "Bearer "+freshAccess {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if auth != "Bearer "+secondAccess {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Mcp-Session-Id", "sess-refreshed")
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	credPath := filepath.Join(t.TempDir(), "credentials.json")
	initialCreds := &Credentials{
		MCPURL:        srv.URL + "/mcp",
		Issuer:        srv.URL,
		TokenEndpoint: srv.URL + "/api/open/v1/oauth/token",
		ClientID:      defaultOAuthClientID,
		AccessToken:   expiredAccess,
		RefreshToken:  initialRefresh,
		TokenType:     "Bearer",
		ExpiresAt:     time.Now().Add(-5 * time.Minute), // already expired
	}
	if err := SaveCredentials(credPath, initialCreds); err != nil {
		t.Fatalf("SaveCredentials: %v", err)
	}

	provider := NewOAuthTokenProvider(initialCreds, credPath, srv.Client())
	var stdout, stderr bytes.Buffer
	b := &Bridge{
		MCPURL:     srv.URL + "/mcp",
		HTTPClient: srv.Client(),
		Tokens:     provider,
		Stdin:      strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}` + "\n"),
		Stdout:     &stdout,
		Stderr:     &stderr,
	}

	if err := b.Run(context.Background()); err != nil {
		t.Fatalf("Bridge.Run: %v", err)
	}

	if !strings.Contains(stdout.String(), `"ok":true`) {
		t.Fatalf("expected successful response on stdout, got %q", stdout.String())
	}

	saved, err := LoadCredentials(credPath)
	if err != nil {
		t.Fatalf("LoadCredentials after refresh: %v", err)
	}
	if saved.AccessToken != secondAccess || saved.RefreshToken != rotatedRefresh {
		t.Fatalf("persisted credentials were not updated properly")
	}
	info, err := os.Stat(credPath)
	if err != nil {
		t.Fatalf("stat credentials: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected credentials file mode 0600, got %o", perm)
	}

	// Verify zero token leaks in stderr.
	errLog := stderr.String()
	for _, secret := range []string{expiredAccess, freshAccess, secondAccess, initialRefresh, rotatedRefresh} {
		if strings.Contains(errLog, secret) {
			t.Fatalf("stderr leaked secret token %q in log: %q", secret, errLog)
		}
	}
}

type failingRoundTripper struct {
	err error
}

func (f failingRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, f.err
}

func TestBridgeZeroTokenAndBodyLeakOnErrors(t *testing.T) {
	const (
		secretToken = "urp_ultra_secret_never_log_me_987654"
		secretBody  = "PRIVATE_EMAIL_SUBJECT_CONFIDENTIAL_XYZ"
	)

	// Case 1: Upstream HTTP 500 with sensitive body echo.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = io.WriteString(w, "internal error echoing "+secretBody+" and "+secretToken)
	}))
	defer srv.Close()

	var stdout, stderr bytes.Buffer
	b := &Bridge{
		MCPURL:     srv.URL + "/mcp",
		HTTPClient: srv.Client(),
		Tokens:     &StaticTokenProvider{Token: secretToken},
		Stdin: strings.NewReader(
			`{"jsonrpc":"2.0","id":42,"method":"mail.send_message","params":{"subject":"` + secretBody + `"}}` + "\n" +
				`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"reason":"` + secretBody + `"}}` + "\n",
		),
		Stdout: &stdout,
		Stderr: &stderr,
	}

	if err := b.Run(context.Background()); err != nil {
		t.Fatalf("Bridge.Run: %v", err)
	}

	// Only request with id=42 should receive a JSON-RPC error response.
	lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	if len(lines) != 1 {
		t.Fatalf("expected 1 JSON-RPC error response on stdout, got %d: %q", len(lines), stdout.String())
	}
	var rpcErr map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &rpcErr); err != nil {
		t.Fatalf("invalid JSON-RPC error on stdout: %v", err)
	}
	if rpcErr["id"] != float64(42) || rpcErr["error"] == nil {
		t.Fatalf("expected id=42 error response, got %v", rpcErr)
	}

	// Case 2: Transport error containing sensitive string.
	var stdout2, stderr2 bytes.Buffer
	b2 := &Bridge{
		MCPURL: "https://mail.example.test/mcp",
		HTTPClient: &http.Client{
			Transport: failingRoundTripper{err: errors.New("dial tcp: leak " + secretToken + " " + secretBody)},
		},
		Tokens: &StaticTokenProvider{Token: secretToken},
		Stdin:  strings.NewReader(`{"jsonrpc":"2.0","id":99,"method":"ping"}` + "\n"),
		Stdout: &stdout2,
		Stderr: &stderr2,
	}
	if err := b2.Run(context.Background()); err != nil {
		t.Fatalf("Bridge.Run transport error case: %v", err)
	}

	for name, logOut := range map[string]string{
		"http500_stderr":   stderr.String(),
		"http500_stdout":   stdout.String(),
		"transport_stderr": stderr2.String(),
		"transport_stdout": stdout2.String(),
	} {
		if strings.Contains(logOut, secretToken) {
			t.Fatalf("%s leaked secret token: %q", name, logOut)
		}
		if strings.Contains(logOut, secretBody) {
			t.Fatalf("%s leaked secret body: %q", name, logOut)
		}
	}
}

func TestRunCLIBridgeWithFlags(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"pong":true}}`)
	}))
	defer srv.Close()

	var stdout, stderr bytes.Buffer
	code := runCLI(
		[]string{"--url", srv.URL, "--token", "urp_cli_test_token"},
		strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`+"\n"),
		&stdout,
		&stderr,
	)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d (stderr=%q)", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), `"pong":true`) {
		t.Fatalf("unexpected stdout: %q", stdout.String())
	}
}

func TestBridgeDeleteSessionOnContextCancel(t *testing.T) {
	deleteCh := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			deleteCh <- r.Header.Get("Mcp-Session-Id")
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Mcp-Session-Id", "sess-cancel-777")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-03-26"}}`)
	}))
	defer srv.Close()

	pr, pw := io.Pipe()
	defer pr.Close()
	defer pw.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var stdout, stderr bytes.Buffer
	b := &Bridge{
		MCPURL:     srv.URL + "/mcp",
		HTTPClient: srv.Client(),
		Tokens:     &StaticTokenProvider{Token: "urp_cancel_test"},
		Stdin:      pr,
		Stdout:     &stdout,
		Stderr:     &stderr,
	}

	doneCh := make(chan error, 1)
	go func() {
		doneCh <- b.Run(ctx)
	}()

	_, _ = io.WriteString(pw, `{"jsonrpc":"2.0","id":1,"method":"initialize"}`+"\n")

	deadline := time.After(3 * time.Second)
	for b.SessionID() == "" {
		select {
		case <-deadline:
			t.Fatal("timed out waiting for session ID to be established")
		default:
			time.Sleep(10 * time.Millisecond)
		}
	}

	cancel()
	if err := <-doneCh; err != nil {
		t.Fatalf("Bridge.Run returned error on cancel: %v", err)
	}

	select {
	case sid := <-deleteCh:
		if sid != "sess-cancel-777" {
			t.Fatalf("expected DELETE with sess-cancel-777, got %q", sid)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for DELETE on context cancel")
	}
}
