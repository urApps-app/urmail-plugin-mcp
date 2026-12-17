package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

var version = "1.2.0"

func main() {
	os.Exit(runCLI(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func runCLI(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if len(args) > 0 {
		switch args[0] {
		case "login":
			return runLoginCmd(ctx, args[1:], stderr)
		case "logout":
			return runLogoutCmd(args[1:], stderr)
		case "version", "--version", "-v":
			fmt.Fprintf(stderr, "urmail-mcp-bridge %s\n", version)
			return 0
		case "help", "-h", "--help":
			printUsage(stderr)
			return 0
		case "run":
			args = args[1:]
		}
	}

	return runBridgeCmd(ctx, args, stdin, stdout, stderr)
}

func runBridgeCmd(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("urmail-mcp-bridge", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		urlFlag         string
		tokenFlag       string
		credentialsFlag string
	)
	fs.StringVar(&urlFlag, "url", "", "MCP endpoint URL (or set URMAIL_MCP_URL)")
	fs.StringVar(&tokenFlag, "token", "", "Bearer PAT token (or set URMAIL_MCP_TOKEN)")
	fs.StringVar(&credentialsFlag, "credentials", "", "Path to saved OAuth credentials JSON")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	credPath, err := ResolveCredentialsPath(credentialsFlag)
	if err != nil {
		fmt.Fprintf(stderr, "[urmail-mcp-bridge] %v\n", err)
		return 1
	}

	rawURL := strings.TrimSpace(urlFlag)
	if rawURL == "" {
		rawURL = strings.TrimSpace(os.Getenv("URMAIL_MCP_URL"))
	}
	rawToken := strings.TrimSpace(tokenFlag)
	if rawToken == "" {
		rawToken = strings.TrimSpace(os.Getenv("URMAIL_MCP_TOKEN"))
	}

	httpClient := &http.Client{Timeout: 65 * time.Second}
	var tokenProvider TokenProvider
	if rawToken != "" {
		tokenProvider = &StaticTokenProvider{Token: rawToken}
	} else {
		creds, loadErr := LoadCredentials(credPath)
		if loadErr != nil {
			fmt.Fprintf(stderr, "[urmail-mcp-bridge] no token provided and failed to load credentials (%v); run `urmail-mcp-bridge login --url <site>` or set URMAIL_MCP_TOKEN\n", loadErr)
			return 1
		}
		if rawURL == "" {
			rawURL = strings.TrimSpace(creds.MCPURL)
		}
		tokenProvider = NewOAuthTokenProvider(creds, credPath, httpClient)
	}

	mcpURL, _, err := NormalizeEndpoints(rawURL)
	if err != nil {
		fmt.Fprintf(stderr, "[urmail-mcp-bridge] invalid MCP URL: %v\n", err)
		return 2
	}

	b := &Bridge{
		MCPURL:     mcpURL,
		HTTPClient: httpClient,
		Tokens:     tokenProvider,
		Stdin:      stdin,
		Stdout:     stdout,
		Stderr:     stderr,
	}
	if err := b.Run(ctx); err != nil {
		fmt.Fprintf(stderr, "[urmail-mcp-bridge] bridge stopped with error: %v\n", err)
		return 1
	}
	return 0
}

func runLoginCmd(ctx context.Context, args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("urmail-mcp-bridge login", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		urlFlag         string
		clientIDFlag    string
		scopeFlag       string
		deviceFlag      bool
		noBrowserFlag   bool
		credentialsFlag string
	)
	fs.StringVar(&urlFlag, "url", "", "urMail site URL or /mcp endpoint URL (required)")
	fs.StringVar(&clientIDFlag, "client-id", defaultOAuthClientID, "OAuth client_id")
	fs.StringVar(&scopeFlag, "scope", defaultOAuthScopes, "Space-separated OAuth scopes")
	fs.BoolVar(&deviceFlag, "device", false, "Use RFC 8628 Device Authorization Flow instead of local browser callback")
	fs.BoolVar(&noBrowserFlag, "no-browser", false, "Do not attempt to auto-open system browser")
	fs.StringVar(&credentialsFlag, "credentials", "", "Path to save credentials JSON")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	targetURL := strings.TrimSpace(urlFlag)
	if targetURL == "" {
		targetURL = strings.TrimSpace(os.Getenv("URMAIL_MCP_URL"))
	}
	if targetURL == "" {
		fmt.Fprintln(stderr, "[urmail-mcp-bridge] --url is required for login")
		return 2
	}

	credPath, err := ResolveCredentialsPath(credentialsFlag)
	if err != nil {
		fmt.Fprintf(stderr, "[urmail-mcp-bridge] %v\n", err)
		return 1
	}

	creds, err := Login(ctx, LoginOptions{
		URL:             targetURL,
		ClientID:        clientIDFlag,
		Scope:           scopeFlag,
		DeviceFlow:      deviceFlag,
		NoBrowser:       noBrowserFlag,
		CredentialsPath: credPath,
		Stderr:          stderr,
	})
	if err != nil {
		fmt.Fprintf(stderr, "[urmail-mcp-bridge] login failed: %v\n", err)
		return 1
	}

	fmt.Fprintf(stderr, "[urmail-mcp-bridge] Logged in successfully for %s (saved to %s)\n", creds.MCPURL, credPath)
	return 0
}

func runLogoutCmd(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("urmail-mcp-bridge logout", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var credentialsFlag string
	fs.StringVar(&credentialsFlag, "credentials", "", "Path to saved credentials JSON")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	credPath, err := ResolveCredentialsPath(credentialsFlag)
	if err != nil {
		fmt.Fprintf(stderr, "[urmail-mcp-bridge] %v\n", err)
		return 1
	}
	if err := DeleteCredentials(credPath); err != nil {
		fmt.Fprintf(stderr, "[urmail-mcp-bridge] logout failed: %v\n", err)
		return 1
	}
	fmt.Fprintf(stderr, "[urmail-mcp-bridge] Credentials removed (%s)\n", credPath)
	return 0
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "urmail-mcp-bridge — stdio to Streamable HTTP bridge for urMail MCP")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Usage:")
	fmt.Fprintln(w, "  urmail-mcp-bridge [--url <mcp_url>] [--token <pat>] [--credentials <path>]")
	fmt.Fprintln(w, "  urmail-mcp-bridge login --url <base_or_mcp_url> [--device] [--no-browser] [--client-id <id>] [--scope <scopes>]")
	fmt.Fprintln(w, "  urmail-mcp-bridge logout [--credentials <path>]")
	fmt.Fprintln(w, "  urmail-mcp-bridge version")
}
