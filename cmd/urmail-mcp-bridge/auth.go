package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"
)

const (
	defaultOAuthClientID = "urmail-official-app"
	defaultOAuthScopes   = "mail:read mail:draft calendar:read contacts:read directory:read tasks:read notes:read apps:read offline_access"
	grantTypeDeviceCode  = "urn:ietf:params:oauth:grant-type:device_code"
	tokenExpirySkew      = 60 * time.Second
	maxOAuthRespBytes    = 1 << 20 // 1 MiB
)

// ProtectedResourceMetadata models RFC 9728 /.well-known/oauth-protected-resource/mcp.
type ProtectedResourceMetadata struct {
	Resource             string   `json:"resource"`
	AuthorizationServers []string `json:"authorization_servers"`
	ScopesSupported      []string `json:"scopes_supported"`
}

// AuthorizationServerMetadata models RFC 8414 /.well-known/oauth-authorization-server.
type AuthorizationServerMetadata struct {
	Issuer                      string   `json:"issuer"`
	AuthorizationEndpoint       string   `json:"authorization_endpoint"`
	TokenEndpoint               string   `json:"token_endpoint"`
	DeviceAuthorizationEndpoint string   `json:"device_authorization_endpoint"`
	RegistrationEndpoint        string   `json:"registration_endpoint"`
	ScopesSupported             []string `json:"scopes_supported"`
}

// DiscoveryResult combines PRM and AS metadata for an MCP endpoint.
type DiscoveryResult struct {
	MCPURL     string
	BaseURL    string
	Resource   ProtectedResourceMetadata
	AuthServer AuthorizationServerMetadata
}

// OAuthTokenResponse models an OAuth 2.1 token endpoint JSON response.
type OAuthTokenResponse struct {
	AccessToken      string `json:"access_token"`
	RefreshToken     string `json:"refresh_token"`
	TokenType        string `json:"token_type"`
	ExpiresIn        int64  `json:"expires_in"`
	Scope            string `json:"scope"`
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description"`
}

// DeviceAuthorizationResponse models an RFC 8628 device authorization response.
type DeviceAuthorizationResponse struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete"`
	ExpiresIn               int64  `json:"expires_in"`
	Interval                int64  `json:"interval"`
	Error                   string `json:"error"`
	ErrorDescription        string `json:"error_description"`
}

// isLoopbackHost reports whether the host is an explicit loopback development
// address where plaintext http is tolerated.
func isLoopbackHost(host string) bool {
	host = strings.ToLower(strings.Trim(host, "[]"))
	return host == "localhost" || strings.HasSuffix(host, ".localhost") || host == "::1" || strings.HasPrefix(host, "127.")
}

// secureHTTPClient returns a client that rejects redirects downgrading to
// plaintext http on non-loopback targets (F-03a9714979).
func secureHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if req.URL.Scheme == "http" && !isLoopbackHost(req.URL.Hostname()) {
				return fmt.Errorf("redirect downgrades to plaintext http: %s", req.URL)
			}
			return nil
		},
	}
}

// requireSecureOAuthEndpoint enforces https (or loopback http for local
// development) on every OAuth server endpoint learned from discovery, so a
// compromised metadata document cannot move token exchanges onto plaintext
// http (F-03a9714979).
func requireSecureOAuthEndpoint(raw, what string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return fmt.Errorf("invalid %s url: %w", what, err)
	}
	if u.Scheme == "http" && !isLoopbackHost(u.Hostname()) {
		return fmt.Errorf("%s must use https", what)
	}
	return nil
}

// NormalizeEndpoints normalizes a base URL or full /mcp URL into (mcpURL, baseURL).
func NormalizeEndpoints(raw string) (mcpURL string, baseURL string, err error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", "", errors.New("url is required")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", "", fmt.Errorf("invalid url: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", "", fmt.Errorf("unsupported url scheme %q (expected http or https)", u.Scheme)
	}
	if u.Host == "" {
		return "", "", errors.New("url host is required")
	}
	// MCP OAuth flows carry bearer tokens and credentials: plaintext http is
	// only acceptable for explicit loopback development addresses
	// (F-03a9714979).
	if u.Scheme == "http" && !isLoopbackHost(u.Hostname()) {
		return "", "", errors.New("https is required for non-loopback MCP endpoints")
	}
	u.Fragment = ""
	u.RawQuery = ""

	cleanPath := strings.TrimRight(u.Path, "/")
	baseCopy := *u
	mcpCopy := *u

	if cleanPath == "" {
		baseCopy.Path = ""
		mcpCopy.Path = "/mcp"
	} else if strings.HasSuffix(cleanPath, "/mcp") {
		baseCopy.Path = strings.TrimSuffix(cleanPath, "/mcp")
		mcpCopy.Path = cleanPath
	} else {
		baseCopy.Path = cleanPath
		mcpCopy.Path = cleanPath + "/mcp"
	}

	return mcpCopy.String(), strings.TrimRight(baseCopy.String(), "/"), nil
}

// DiscoverOAuth performs RFC 9728 -> RFC 8414 discovery for an urMail MCP server.
func DiscoverOAuth(ctx context.Context, client *http.Client, rawURL string) (*DiscoveryResult, error) {
	if client == nil {
		client = secureHTTPClient(15 * time.Second)
	}
	mcpURL, baseURL, err := NormalizeEndpoints(rawURL)
	if err != nil {
		return nil, err
	}

	prmURL := baseURL + "/.well-known/oauth-protected-resource/mcp"
	var prm ProtectedResourceMetadata
	if err := fetchJSON(ctx, client, prmURL, &prm); err != nil {
		return nil, fmt.Errorf("discover protected resource metadata: %w", err)
	}
	if len(prm.AuthorizationServers) == 0 || strings.TrimSpace(prm.AuthorizationServers[0]) == "" {
		return nil, errors.New("protected resource metadata missing authorization_servers")
	}
	if strings.TrimSpace(prm.Resource) != "" {
		if normMCP, _, normErr := NormalizeEndpoints(prm.Resource); normErr == nil {
			mcpURL = normMCP
		}
	}

	issuer := strings.TrimRight(strings.TrimSpace(prm.AuthorizationServers[0]), "/")
	asURL := issuer + "/.well-known/oauth-authorization-server"
	var asMeta AuthorizationServerMetadata
	if err := fetchJSON(ctx, client, asURL, &asMeta); err != nil {
		return nil, fmt.Errorf("discover authorization server metadata: %w", err)
	}
	if strings.TrimSpace(asMeta.TokenEndpoint) == "" {
		return nil, errors.New("authorization server metadata missing token_endpoint")
	}
	// OAuth endpoints learned from metadata carry credentials: require https
	// (or loopback http for local development) before they are used
	// (F-03a9714979).
	if err := requireSecureOAuthEndpoint(asMeta.TokenEndpoint, "token_endpoint"); err != nil {
		return nil, err
	}
	if strings.TrimSpace(asMeta.AuthorizationEndpoint) != "" {
		if err := requireSecureOAuthEndpoint(asMeta.AuthorizationEndpoint, "authorization_endpoint"); err != nil {
			return nil, err
		}
	}
	if strings.TrimSpace(asMeta.Issuer) == "" {
		asMeta.Issuer = issuer
	}

	return &DiscoveryResult{
		MCPURL:     mcpURL,
		BaseURL:    baseURL,
		Resource:   prm,
		AuthServer: asMeta,
	}, nil
}

func fetchJSON(ctx context.Context, client *http.Client, targetURL string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxOAuthRespBytes))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s returned HTTP %d", targetURL, resp.StatusCode)
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("decode %s: %w", targetURL, err)
	}
	return nil
}

// GeneratePKCE generates an RFC 7636 S256 verifier and challenge pair.
func GeneratePKCE() (verifier string, challenge string, err error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", "", fmt.Errorf("generate pkce verifier: %w", err)
	}
	verifier = base64.RawURLEncoding.EncodeToString(buf)
	sum := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(sum[:])
	return verifier, challenge, nil
}

// GenerateState generates a high-entropy random OAuth state parameter.
func GenerateState() (string, error) {
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate oauth state: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// LoginOptions configures interactive OAuth 2.1 login.
type LoginOptions struct {
	URL             string
	ClientID        string
	Scope           string
	DeviceFlow      bool
	NoBrowser       bool
	CredentialsPath string
	HTTPClient      *http.Client
	Stderr          io.Writer
	OpenBrowser     func(targetURL string) error
	Now             func() time.Time
	PollSleep       func(ctx context.Context, d time.Duration) error
}

// Login discovers the server's OAuth endpoints, authenticates, and saves credentials (0600).
func Login(ctx context.Context, opts LoginOptions) (*Credentials, error) {
	client := opts.HTTPClient
	if client == nil {
		client = secureHTTPClient(30 * time.Second)
	}
	stderr := opts.Stderr
	if stderr == nil {
		stderr = io.Discard
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	disc, err := DiscoverOAuth(ctx, client, opts.URL)
	if err != nil {
		return nil, err
	}

	clientID := strings.TrimSpace(opts.ClientID)
	if clientID == "" {
		clientID = defaultOAuthClientID
	}

	scope := strings.TrimSpace(opts.Scope)
	if scope == "" {
		scope = defaultOAuthScopes
	}

	var tokenResp *OAuthTokenResponse
	if opts.DeviceFlow {
		tokenResp, err = runDeviceFlow(ctx, client, disc, clientID, scope, stderr, opts.PollSleep)
	} else {
		tokenResp, err = runPKCEFlow(ctx, client, disc, clientID, scope, opts.NoBrowser, opts.OpenBrowser, stderr)
	}
	if err != nil {
		return nil, err
	}

	creds := buildCredentials(disc, clientID, scope, tokenResp, nowFn().UTC())
	if opts.CredentialsPath != "" {
		if err := SaveCredentials(opts.CredentialsPath, creds); err != nil {
			return nil, err
		}
	}
	return creds, nil
}

func buildCredentials(disc *DiscoveryResult, clientID, fallbackScope string, tok *OAuthTokenResponse, now time.Time) *Credentials {
	tokenType := strings.TrimSpace(tok.TokenType)
	if tokenType == "" {
		tokenType = "Bearer"
	}
	scope := strings.TrimSpace(tok.Scope)
	if scope == "" {
		scope = fallbackScope
	}
	var expiresAt time.Time
	if tok.ExpiresIn > 0 {
		expiresAt = now.Add(time.Duration(tok.ExpiresIn) * time.Second)
	}
	return &Credentials{
		MCPURL:        disc.MCPURL,
		Issuer:        disc.AuthServer.Issuer,
		TokenEndpoint: disc.AuthServer.TokenEndpoint,
		ClientID:      clientID,
		AccessToken:   tok.AccessToken,
		RefreshToken:  tok.RefreshToken,
		TokenType:     tokenType,
		Scope:         scope,
		ExpiresAt:     expiresAt,
	}
}

func runPKCEFlow(
	ctx context.Context,
	client *http.Client,
	disc *DiscoveryResult,
	clientID string,
	scope string,
	noBrowser bool,
	openBrowserFn func(string) error,
	stderr io.Writer,
) (*OAuthTokenResponse, error) {
	if strings.TrimSpace(disc.AuthServer.AuthorizationEndpoint) == "" {
		return nil, errors.New("authorization server metadata missing authorization_endpoint")
	}

	verifier, challenge, err := GeneratePKCE()
	if err != nil {
		return nil, err
	}
	state, err := GenerateState()
	if err != nil {
		return nil, err
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("bind loopback callback listener: %w", err)
	}
	defer ln.Close()

	redirectURI := fmt.Sprintf("http://%s/callback", ln.Addr().String())

	type cbResult struct {
		code string
		err  error
	}
	resultCh := make(chan cbResult, 1)

	mux := http.NewServeMux()
	mux.HandleFunc("/callback", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		// Validate state BEFORE handling any error parameter: an attacker who
		// can hit the loopback listener must not be able to abort a pending
		// login with a forged error or bogus-state request (F-624018d78e).
		gotState := q.Get("state")
		if gotState != state {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, "Invalid OAuth state parameter. You may close this window.\n")
			// Keep waiting for the genuine authorization response.
			return
		}
		if errCode := strings.TrimSpace(q.Get("error")); errCode != "" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, "Authorization failed. You may close this window.\n")
			select {
			case resultCh <- cbResult{err: fmt.Errorf("authorization server returned error %q", errCode)}:
			default:
			}
			return
		}
		code := strings.TrimSpace(q.Get("code"))
		if code == "" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, "Missing authorization code. You may close this window.\n")
			select {
			case resultCh <- cbResult{err: errors.New("callback missing authorization code")}:
			default:
			}
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "urMail MCP authorization complete. You may close this tab.\n")
		select {
		case resultCh <- cbResult{code: code}:
		default:
		}
	})

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		_ = srv.Serve(ln)
	}()
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()

	authURL, err := url.Parse(disc.AuthServer.AuthorizationEndpoint)
	if err != nil {
		return nil, fmt.Errorf("parse authorization_endpoint: %w", err)
	}
	q := authURL.Query()
	q.Set("response_type", "code")
	q.Set("client_id", clientID)
	q.Set("redirect_uri", redirectURI)
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "S256")
	q.Set("state", state)
	q.Set("scope", scope)
	q.Set("subject_type", "mailbox")
	if disc.Resource.Resource != "" {
		q.Set("resource", disc.Resource.Resource)
	}
	authURL.RawQuery = q.Encode()

	authURLStr := authURL.String()
	fmt.Fprintf(stderr, "[urmail-mcp-bridge] Open this URL in your browser to authorize:\n%s\n", authURLStr)

	if !noBrowser {
		opener := openBrowserFn
		if opener == nil {
			opener = openSystemBrowser
		}
		if err := opener(authURLStr); err != nil {
			fmt.Fprintf(stderr, "[urmail-mcp-bridge] Could not launch browser automatically: %v\n", err)
		}
	}

	var code string
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case res := <-resultCh:
		if res.err != nil {
			return nil, res.err
		}
		code = res.code
	}

	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", redirectURI)
	form.Set("client_id", clientID)
	form.Set("code_verifier", verifier)
	if disc.Resource.Resource != "" {
		form.Set("resource", disc.Resource.Resource)
	}

	return postTokenForm(ctx, client, disc.AuthServer.TokenEndpoint, form)
}

func runDeviceFlow(
	ctx context.Context,
	client *http.Client,
	disc *DiscoveryResult,
	clientID string,
	scope string,
	stderr io.Writer,
	sleepFn func(ctx context.Context, d time.Duration) error,
) (*OAuthTokenResponse, error) {
	if strings.TrimSpace(disc.AuthServer.DeviceAuthorizationEndpoint) == "" {
		return nil, errors.New("authorization server does not advertise device_authorization_endpoint")
	}
	if sleepFn == nil {
		sleepFn = sleepWithContext
	}

	form := url.Values{}
	form.Set("client_id", clientID)
	form.Set("scope", scope)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, disc.AuthServer.DeviceAuthorizationEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request device code: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxOAuthRespBytes))
	if err != nil {
		return nil, err
	}
	var devResp DeviceAuthorizationResponse
	if err := json.Unmarshal(body, &devResp); err != nil {
		return nil, fmt.Errorf("decode device authorization response (HTTP %d): %w", resp.StatusCode, err)
	}
	if resp.StatusCode != http.StatusOK || devResp.Error != "" {
		errCode := devResp.Error
		if errCode == "" {
			errCode = fmt.Sprintf("http_%d", resp.StatusCode)
		}
		return nil, fmt.Errorf("device authorization failed: %s", errCode)
	}
	if strings.TrimSpace(devResp.DeviceCode) == "" || strings.TrimSpace(devResp.UserCode) == "" {
		return nil, errors.New("device authorization response missing device_code or user_code")
	}

	verifyURL := devResp.VerificationURIComplete
	if verifyURL == "" {
		verifyURL = devResp.VerificationURI
	}
	fmt.Fprintf(stderr, "[urmail-mcp-bridge] Visit: %s\n", verifyURL)
	fmt.Fprintf(stderr, "[urmail-mcp-bridge] Enter code: %s\n", devResp.UserCode)

	interval := time.Duration(devResp.Interval) * time.Second
	if interval <= 0 {
		interval = 5 * time.Second
	}
	deadline := time.Now().Add(10 * time.Minute)
	if devResp.ExpiresIn > 0 {
		deadline = time.Now().Add(time.Duration(devResp.ExpiresIn) * time.Second)
	}

	for {
		if time.Now().After(deadline) {
			return nil, errors.New("device authorization timed out")
		}
		if err := sleepFn(ctx, interval); err != nil {
			return nil, err
		}

		pollForm := url.Values{}
		pollForm.Set("grant_type", grantTypeDeviceCode)
		pollForm.Set("device_code", devResp.DeviceCode)
		pollForm.Set("client_id", clientID)

		tok, pollErr := postTokenFormRaw(ctx, client, disc.AuthServer.TokenEndpoint, pollForm)
		if pollErr != nil {
			return nil, pollErr
		}
		if tok.Error == "" && tok.AccessToken != "" {
			return tok, nil
		}
		switch tok.Error {
		case "authorization_pending":
			continue
		case "slow_down":
			interval += 5 * time.Second
			continue
		case "access_denied":
			return nil, errors.New("device authorization denied by user")
		case "expired_token":
			return nil, errors.New("device code expired")
		default:
			if tok.Error != "" {
				return nil, fmt.Errorf("device token polling failed: %s", tok.Error)
			}
			return nil, errors.New("device token response missing access_token")
		}
	}
}

// RefreshAccessToken exchanges a refresh_token for a new access_token.
func RefreshAccessToken(ctx context.Context, client *http.Client, creds *Credentials, now time.Time) (*Credentials, error) {
	if client == nil {
		client = secureHTTPClient(15 * time.Second)
	}
	if creds == nil || strings.TrimSpace(creds.RefreshToken) == "" {
		return nil, errors.New("no refresh_token available")
	}
	if strings.TrimSpace(creds.TokenEndpoint) == "" {
		return nil, errors.New("credentials missing token_endpoint for refresh")
	}

	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", creds.RefreshToken)
	if strings.TrimSpace(creds.ClientID) != "" {
		form.Set("client_id", creds.ClientID)
	}

	tok, err := postTokenForm(ctx, client, creds.TokenEndpoint, form)
	if err != nil {
		return nil, err
	}

	updated := *creds
	updated.AccessToken = tok.AccessToken
	if strings.TrimSpace(tok.RefreshToken) != "" {
		updated.RefreshToken = tok.RefreshToken
	}
	if strings.TrimSpace(tok.TokenType) != "" {
		updated.TokenType = tok.TokenType
	}
	if strings.TrimSpace(tok.Scope) != "" {
		updated.Scope = tok.Scope
	}
	if tok.ExpiresIn > 0 {
		updated.ExpiresAt = now.UTC().Add(time.Duration(tok.ExpiresIn) * time.Second)
	} else {
		updated.ExpiresAt = time.Time{}
	}
	return &updated, nil
}

func postTokenForm(ctx context.Context, client *http.Client, tokenEndpoint string, form url.Values) (*OAuthTokenResponse, error) {
	tok, err := postTokenFormRaw(ctx, client, tokenEndpoint, form)
	if err != nil {
		return nil, err
	}
	if tok.Error != "" {
		return nil, fmt.Errorf("token endpoint error: %s", tok.Error)
	}
	if strings.TrimSpace(tok.AccessToken) == "" {
		return nil, errors.New("token endpoint response missing access_token")
	}
	return tok, nil
}

func postTokenFormRaw(ctx context.Context, client *http.Client, tokenEndpoint string, form url.Values) (*OAuthTokenResponse, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("token request failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxOAuthRespBytes))
	if err != nil {
		return nil, fmt.Errorf("read token response: %w", err)
	}

	var tok OAuthTokenResponse
	if err := json.Unmarshal(body, &tok); err != nil {
		return nil, fmt.Errorf("token endpoint returned HTTP %d (non-JSON body)", resp.StatusCode)
	}
	if resp.StatusCode >= 400 && tok.Error == "" {
		tok.Error = fmt.Sprintf("http_%d", resp.StatusCode)
	}
	return &tok, nil
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func openSystemBrowser(targetURL string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", targetURL)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", targetURL)
	default:
		cmd = exec.Command("xdg-open", targetURL)
	}
	return cmd.Start()
}

// TokenProvider supplies bearer tokens for MCP requests and refreshes OAuth tokens when needed.
type TokenProvider interface {
	AccessToken(ctx context.Context) (string, error)
	ForceRefresh(ctx context.Context) (string, error)
	CanRefresh() bool
}

// StaticTokenProvider returns a fixed PAT or bearer token.
type StaticTokenProvider struct {
	Token string
}

func (s *StaticTokenProvider) AccessToken(_ context.Context) (string, error) {
	if strings.TrimSpace(s.Token) == "" {
		return "", errors.New("bearer token is empty")
	}
	return s.Token, nil
}

func (s *StaticTokenProvider) ForceRefresh(_ context.Context) (string, error) {
	return "", errors.New("static token cannot be refreshed")
}

func (s *StaticTokenProvider) CanRefresh() bool { return false }

// OAuthTokenProvider manages OAuth credentials with automatic refresh and persistence.
type OAuthTokenProvider struct {
	mu              sync.Mutex
	creds           *Credentials
	credentialsPath string
	httpClient      *http.Client
	now             func() time.Time
}

// NewOAuthTokenProvider constructs a refreshable OAuthTokenProvider.
func NewOAuthTokenProvider(creds *Credentials, credentialsPath string, client *http.Client) *OAuthTokenProvider {
	return &OAuthTokenProvider{
		creds:           creds,
		credentialsPath: credentialsPath,
		httpClient:      client,
		now:             time.Now,
	}
}

func (p *OAuthTokenProvider) CanRefresh() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.creds != nil && strings.TrimSpace(p.creds.RefreshToken) != "" && strings.TrimSpace(p.creds.TokenEndpoint) != ""
}

func (p *OAuthTokenProvider) AccessToken(ctx context.Context) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.creds == nil {
		return "", errors.New("no saved credentials")
	}
	now := p.now()
	if !p.creds.IsExpired(now, tokenExpirySkew) {
		return p.creds.AccessToken, nil
	}
	if strings.TrimSpace(p.creds.RefreshToken) == "" {
		if strings.TrimSpace(p.creds.AccessToken) != "" && p.creds.ExpiresAt.IsZero() {
			return p.creds.AccessToken, nil
		}
		return "", errors.New("access token expired and no refresh_token is available; run urmail-mcp-bridge login")
	}
	return p.refreshLocked(ctx, now)
}

func (p *OAuthTokenProvider) ForceRefresh(ctx context.Context) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.creds == nil || strings.TrimSpace(p.creds.RefreshToken) == "" {
		return "", errors.New("cannot refresh token without refresh_token")
	}
	return p.refreshLocked(ctx, p.now())
}

func (p *OAuthTokenProvider) refreshLocked(ctx context.Context, now time.Time) (string, error) {
	updated, err := RefreshAccessToken(ctx, p.httpClient, p.creds, now)
	if err != nil {
		return "", err
	}
	p.creds = updated
	if p.credentialsPath != "" {
		// Persist refreshed token; failure is non-fatal for the active session.
		_ = SaveCredentials(p.credentialsPath, updated)
	}
	return updated.AccessToken, nil
}
