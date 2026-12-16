package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestNormalizeEndpoints(t *testing.T) {
	cases := []struct {
		in      string
		wantMCP string
		wantB   string
		wantErr bool
	}{
		{"https://mail.example.com", "https://mail.example.com/mcp", "https://mail.example.com", false},
		{"https://mail.example.com/", "https://mail.example.com/mcp", "https://mail.example.com", false},
		{"https://mail.example.com/mcp", "https://mail.example.com/mcp", "https://mail.example.com", false},
		{"https://mail.example.com/mcp/", "https://mail.example.com/mcp", "https://mail.example.com", false},
		{"http://127.0.0.1:8080/sub/mcp", "http://127.0.0.1:8080/sub/mcp", "http://127.0.0.1:8080/sub", false},
		{"ftp://mail.example.com", "", "", true},
		{"", "", "", true},
		{"https://", "", "", true},
	}

	for _, tc := range cases {
		gotMCP, gotB, err := NormalizeEndpoints(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Errorf("NormalizeEndpoints(%q): expected error, got (%q, %q)", tc.in, gotMCP, gotB)
			}
			continue
		}
		if err != nil {
			t.Errorf("NormalizeEndpoints(%q): unexpected error: %v", tc.in, err)
			continue
		}
		if gotMCP != tc.wantMCP || gotB != tc.wantB {
			t.Errorf("NormalizeEndpoints(%q) = (%q, %q), want (%q, %q)", tc.in, gotMCP, gotB, tc.wantMCP, tc.wantB)
		}
	}
}

func TestDiscoverOAuthAndPKCELoginFlow(t *testing.T) {
	const (
		issuedAccess  = "oauth_pkce_access_token_secret_777"
		issuedRefresh = "oauth_pkce_refresh_token_secret_888"
		authCode      = "auth_code_xyz_123"
	)

	var (
		mu                sync.Mutex
		capturedChallenge string
		capturedMethod    string
		capturedRedirect  string
		capturedClientID  string
		tokenVerified     bool
	)

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/oauth-protected-resource/mcp":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(ProtectedResourceMetadata{
				Resource:             srv.URL + "/mcp",
				AuthorizationServers: []string{srv.URL},
				ScopesSupported:      []string{"mail:read", "offline_access"},
			})
		case "/.well-known/oauth-authorization-server":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(AuthorizationServerMetadata{
				Issuer:                      srv.URL,
				AuthorizationEndpoint:       srv.URL + "/oauth/authorize",
				TokenEndpoint:               srv.URL + "/api/open/v1/oauth/token",
				DeviceAuthorizationEndpoint: srv.URL + "/api/open/v1/oauth/device/code",
			})
		case "/api/open/v1/oauth/token":
			if err := r.ParseForm(); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			mu.Lock()
			defer mu.Unlock()
			if r.Form.Get("grant_type") != "authorization_code" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if r.Form.Get("code") != authCode {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if r.Form.Get("redirect_uri") != capturedRedirect {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if r.Form.Get("client_id") != capturedClientID {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			verifier := r.Form.Get("code_verifier")
			sum := sha256.Sum256([]byte(verifier))
			gotChallenge := base64.RawURLEncoding.EncodeToString(sum[:])
			if capturedMethod != "S256" || gotChallenge != capturedChallenge {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			tokenVerified = true
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(OAuthTokenResponse{
				AccessToken:  issuedAccess,
				RefreshToken: issuedRefresh,
				TokenType:    "Bearer",
				ExpiresIn:    1800,
				Scope:        "mail:read offline_access",
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	credPath := filepath.Join(t.TempDir(), "nested", "credentials.json")
	var stderr bytes.Buffer

	fixedNow := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	creds, err := Login(context.Background(), LoginOptions{
		URL:             srv.URL,
		CredentialsPath: credPath,
		HTTPClient:      srv.Client(),
		Stderr:          &stderr,
		Now:             func() time.Time { return fixedNow },
		OpenBrowser: func(authURLStr string) error {
			parsed, parseErr := url.Parse(authURLStr)
			if parseErr != nil {
				return parseErr
			}
			q := parsed.Query()
			mu.Lock()
			capturedChallenge = q.Get("code_challenge")
			capturedMethod = q.Get("code_challenge_method")
			capturedRedirect = q.Get("redirect_uri")
			capturedClientID = q.Get("client_id")
			mu.Unlock()

			cbURL, cbErr := url.Parse(q.Get("redirect_uri"))
			if cbErr != nil {
				return cbErr
			}
			cbQ := cbURL.Query()
			cbQ.Set("code", authCode)
			cbQ.Set("state", q.Get("state"))
			cbURL.RawQuery = cbQ.Encode()

			go func() {
				resp, getErr := http.Get(cbURL.String())
				if getErr == nil {
					_ = resp.Body.Close()
				}
			}()
			return nil
		},
	})
	if err != nil {
		t.Fatalf("Login PKCE failed: %v", err)
	}

	mu.Lock()
	verified := tokenVerified
	mu.Unlock()
	if !verified {
		t.Fatalf("expected PKCE S256 verifier to be validated by token server")
	}

	if creds.AccessToken != issuedAccess || creds.RefreshToken != issuedRefresh {
		t.Fatalf("returned credentials mismatch")
	}
	if creds.MCPURL != srv.URL+"/mcp" {
		t.Fatalf("expected MCPURL %q, got %q", srv.URL+"/mcp", creds.MCPURL)
	}
	if !creds.ExpiresAt.Equal(fixedNow.Add(1800 * time.Second)) {
		t.Fatalf("unexpected ExpiresAt: %v", creds.ExpiresAt)
	}

	info, err := os.Stat(credPath)
	if err != nil {
		t.Fatalf("stat credentials: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected file mode 0600, got %o", perm)
	}

	// Ensure neither token leaked into stderr.
	if strings.Contains(stderr.String(), issuedAccess) || strings.Contains(stderr.String(), issuedRefresh) {
		t.Fatalf("stderr leaked OAuth token during login")
	}
}

// F-624018d78e: a wrong-state (forged or stale) callback must NOT abort the
// pending login. The bridge ignores it and keeps waiting, then completes the
// login when the genuine authorization response (valid state) arrives.
func TestPKCELoginIgnoresStateMismatchAndCompletes(t *testing.T) {
	const (
		issuedAccess  = "oauth_state_fix_access_token"
		issuedRefresh = "oauth_state_fix_refresh_token"
		authCode      = "auth_code_state_fix"
	)

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/oauth-protected-resource/mcp":
			_ = json.NewEncoder(w).Encode(ProtectedResourceMetadata{
				Resource:             srv.URL + "/mcp",
				AuthorizationServers: []string{srv.URL},
			})
		case "/.well-known/oauth-authorization-server":
			_ = json.NewEncoder(w).Encode(AuthorizationServerMetadata{
				Issuer:                srv.URL,
				AuthorizationEndpoint: srv.URL + "/oauth/authorize",
				TokenEndpoint:         srv.URL + "/api/open/v1/oauth/token",
			})
		case "/api/open/v1/oauth/token":
			if err := r.ParseForm(); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if r.Form.Get("code") != authCode || r.Form.Get("grant_type") != "authorization_code" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(OAuthTokenResponse{
				AccessToken:  issuedAccess,
				RefreshToken: issuedRefresh,
				TokenType:    "Bearer",
				ExpiresIn:    1800,
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	firedProbe := false
	tok, err := Login(ctx, LoginOptions{
		URL:        srv.URL,
		HTTPClient: srv.Client(),
		OpenBrowser: func(authURLStr string) error {
			parsed, _ := url.Parse(authURLStr)
			cbURL, _ := url.Parse(parsed.Query().Get("redirect_uri"))
			realState := parsed.Query().Get("state")

			// 1. Forged callback with a wrong state (and an error parameter):
			// must be ignored without aborting the pending login.
			probeQ := cbURL.Query()
			probeQ.Set("code", "attacker-code")
			probeQ.Set("state", "wrong-state")
			probeQ.Set("error", "access_denied")
			cbURL.RawQuery = probeQ.Encode()
			go func() {
				resp, getErr := http.Get(cbURL.String())
				if getErr == nil {
					_ = resp.Body.Close()
				}
			}()
			firedProbe = true

			// 2. The genuine authorization response with the correct state.
			goodQ := url.Values{}
			goodQ.Set("code", authCode)
			goodQ.Set("state", realState)
			goodURL := *cbURL
			goodURL.RawQuery = goodQ.Encode()
			go func() {
				time.Sleep(300 * time.Millisecond)
				resp, getErr := http.Get(goodURL.String())
				if getErr == nil {
					_ = resp.Body.Close()
				}
			}()
			return nil
		},
	})
	if !firedProbe {
		t.Fatal("probe was not fired")
	}
	if err != nil {
		t.Fatalf("login should complete after ignoring the forged callback, got %v", err)
	}
	if tok.AccessToken != issuedAccess {
		t.Fatalf("unexpected access token %q", tok.AccessToken)
	}
}
func TestDeviceFlowLoginAndLogout(t *testing.T) {
	const (
		deviceAccess  = "oauth_device_access_secret_444"
		deviceRefresh = "oauth_device_refresh_secret_555"
	)

	var (
		mu        sync.Mutex
		pollCount int
		sleeps    []time.Duration
	)

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/oauth-protected-resource/mcp":
			_ = json.NewEncoder(w).Encode(ProtectedResourceMetadata{
				Resource:             srv.URL + "/mcp",
				AuthorizationServers: []string{srv.URL},
			})
		case "/.well-known/oauth-authorization-server":
			_ = json.NewEncoder(w).Encode(AuthorizationServerMetadata{
				Issuer:                      srv.URL,
				AuthorizationEndpoint:       srv.URL + "/oauth/authorize",
				TokenEndpoint:               srv.URL + "/api/open/v1/oauth/token",
				DeviceAuthorizationEndpoint: srv.URL + "/api/open/v1/oauth/device/code",
			})
		case "/api/open/v1/oauth/device/code":
			_ = r.ParseForm()
			if r.Form.Get("client_id") == "" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(DeviceAuthorizationResponse{
				DeviceCode:              "dev-code-123",
				UserCode:                "ABCD-EFGH",
				VerificationURI:         srv.URL + "/oauth/device",
				VerificationURIComplete: srv.URL + "/oauth/device?user_code=ABCD-EFGH",
				ExpiresIn:               300,
				Interval:                1,
			})
		case "/api/open/v1/oauth/token":
			_ = r.ParseForm()
			if r.Form.Get("grant_type") != grantTypeDeviceCode || r.Form.Get("device_code") != "dev-code-123" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			mu.Lock()
			pollCount++
			n := pollCount
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			switch n {
			case 1:
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(OAuthTokenResponse{Error: "authorization_pending"})
			case 2:
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(OAuthTokenResponse{Error: "slow_down"})
			default:
				_ = json.NewEncoder(w).Encode(OAuthTokenResponse{
					AccessToken:  deviceAccess,
					RefreshToken: deviceRefresh,
					TokenType:    "Bearer",
					ExpiresIn:    900,
				})
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	credPath := filepath.Join(t.TempDir(), "credentials.json")
	var stderr bytes.Buffer

	creds, err := Login(context.Background(), LoginOptions{
		URL:             srv.URL,
		DeviceFlow:      true,
		CredentialsPath: credPath,
		HTTPClient:      srv.Client(),
		Stderr:          &stderr,
		PollSleep: func(_ context.Context, d time.Duration) error {
			mu.Lock()
			sleeps = append(sleeps, d)
			mu.Unlock()
			return nil
		},
	})
	if err != nil {
		t.Fatalf("Device Flow login failed: %v", err)
	}
	if creds.AccessToken != deviceAccess || creds.RefreshToken != deviceRefresh {
		t.Fatalf("unexpected device flow tokens")
	}

	mu.Lock()
	gotSleeps := append([]time.Duration(nil), sleeps...)
	mu.Unlock()
	if len(gotSleeps) != 3 || gotSleeps[0] != 1*time.Second || gotSleeps[1] != 1*time.Second || gotSleeps[2] != 6*time.Second {
		t.Fatalf("expected slow_down backoff [1s, 1s, 6s], got %v", gotSleeps)
	}

	if !strings.Contains(stderr.String(), "ABCD-EFGH") {
		t.Fatalf("expected user_code to be printed to stderr, got %q", stderr.String())
	}
	if strings.Contains(stderr.String(), deviceAccess) || strings.Contains(stderr.String(), deviceRefresh) {
		t.Fatalf("stderr leaked OAuth token during device flow")
	}

	// Test logout subcommand removes file cleanly and is idempotent.
	var logoutStderr bytes.Buffer
	if code := runCLI([]string{"logout", "--credentials", credPath}, strings.NewReader(""), io.Discard, &logoutStderr); code != 0 {
		t.Fatalf("logout exited %d: %q", code, logoutStderr.String())
	}
	if _, statErr := os.Stat(credPath); !os.IsNotExist(statErr) {
		t.Fatalf("expected credentials file to be deleted, statErr=%v", statErr)
	}
	if code := runCLI([]string{"logout", "--credentials", credPath}, strings.NewReader(""), io.Discard, &logoutStderr); code != 0 {
		t.Fatalf("second logout should be idempotent, exited %d", code)
	}
}
