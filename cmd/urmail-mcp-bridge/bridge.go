package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	defaultMCPProtocolVersion = "2025-03-26"
	maxJSONRPCFrameBytes      = 16 << 20 // 16 MiB
	defaultShutdownTimeout    = 5 * time.Second
)

// Bridge forwards line-delimited JSON-RPC 2.0 messages between stdio and an MCP Streamable HTTP endpoint.
type Bridge struct {
	MCPURL          string
	HTTPClient      *http.Client
	Tokens          TokenProvider
	Stdin           io.Reader
	Stdout          io.Writer
	Stderr          io.Writer
	ProtocolVersion string
	ShutdownTimeout time.Duration

	mu        sync.Mutex
	sessionID string
	outMu     sync.Mutex
}

// Run reads line-delimited JSON-RPC frames from Stdin until EOF or context cancellation,
// forwarding each to MCPURL and writing responses to Stdout. Sends DELETE on clean exit.
func (b *Bridge) Run(ctx context.Context) error {
	if strings.TrimSpace(b.MCPURL) == "" {
		return errors.New("mcp url is required")
	}
	if b.Tokens == nil {
		return errors.New("token provider is required")
	}
	if b.HTTPClient == nil {
		b.HTTPClient = &http.Client{Timeout: 65 * time.Second}
	}
	if b.Stderr == nil {
		b.Stderr = io.Discard
	}
	if strings.TrimSpace(b.ProtocolVersion) == "" {
		b.ProtocolVersion = defaultMCPProtocolVersion
	}
	if b.ShutdownTimeout <= 0 {
		b.ShutdownTimeout = defaultShutdownTimeout
	}

	defer b.closeSession()

	type readLine struct {
		data []byte
		err  error
	}
	lineCh := make(chan readLine, 1)
	go func() {
		reader := bufio.NewReaderSize(b.Stdin, 64*1024)
		for {
			line, err := readBoundedLine(reader, maxJSONRPCFrameBytes)
			if len(line) > 0 {
				lineCh <- readLine{data: line}
			}
			if err != nil {
				lineCh <- readLine{err: err}
				return
			}
		}
	}()

	for {
		select {
		case <-ctx.Done():
			b.logf("shutting down bridge (%v)", ctx.Err())
			return nil
		case item := <-lineCh:
			if item.err != nil {
				if errors.Is(item.err, io.EOF) {
					return nil
				}
				b.logf("stdin read error: %v", item.err)
				return item.err
			}
			trimmed := bytes.TrimSpace(item.data)
			if len(trimmed) == 0 {
				continue
			}
			b.handleMessage(ctx, trimmed)
		}
	}
}

func readBoundedLine(r *bufio.Reader, maxBytes int) ([]byte, error) {
	var buf bytes.Buffer
	for {
		chunk, isPrefix, err := r.ReadLine()
		if len(chunk) > 0 {
			if buf.Len()+len(chunk) > maxBytes {
				return nil, fmt.Errorf("json-rpc line exceeds maximum size (%d bytes)", maxBytes)
			}
			buf.Write(chunk)
		}
		if err != nil {
			if buf.Len() > 0 && errors.Is(err, io.EOF) {
				return buf.Bytes(), nil
			}
			return nil, err
		}
		if !isPrefix {
			return buf.Bytes(), nil
		}
	}
}

type jsonRPCEnvelope struct {
	ID     json.RawMessage `json:"id"`
	Method string          `json:"method"`
}

func (e jsonRPCEnvelope) hasID() bool {
	trimmed := bytes.TrimSpace(e.ID)
	return len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null"))
}

func (b *Bridge) handleMessage(ctx context.Context, payload []byte) {
	var env jsonRPCEnvelope
	_ = json.Unmarshal(payload, &env)

	token, err := b.Tokens.AccessToken(ctx)
	if err != nil {
		b.logf("authentication error: %v", err)
		if env.hasID() {
			b.writeJSONRPCError(env.ID, -32001, "authentication failed")
		}
		return
	}

	resp, err := b.postJSONRPC(ctx, payload, token)
	if err != nil {
		b.logf("http transport error: %s", sanitizeTransportError(err))
		if env.hasID() {
			b.writeJSONRPCError(env.ID, -32000, "upstream MCP request failed")
		}
		return
	}

	if resp.StatusCode == http.StatusUnauthorized && b.Tokens.CanRefresh() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		b.logf("received HTTP 401; attempting OAuth token refresh")
		refreshed, rErr := b.Tokens.ForceRefresh(ctx)
		if rErr != nil {
			b.logf("token refresh failed: %v", rErr)
			if env.hasID() {
				b.writeJSONRPCError(env.ID, -32001, "OAuth token refresh failed")
			}
			return
		}
		resp, err = b.postJSONRPC(ctx, payload, refreshed)
		if err != nil {
			b.logf("http transport error after refresh: %s", sanitizeTransportError(err))
			if env.hasID() {
				b.writeJSONRPCError(env.ID, -32000, "upstream MCP request failed after refresh")
			}
			return
		}
	}
	defer resp.Body.Close()

	b.captureResponseHeaders(resp.Header)

	if resp.StatusCode == http.StatusAccepted || resp.StatusCode == http.StatusNoContent {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		b.logf("upstream MCP endpoint returned HTTP %d", resp.StatusCode)
		if env.hasID() {
			b.writeJSONRPCError(env.ID, -32000, fmt.Sprintf("upstream MCP endpoint returned HTTP %d", resp.StatusCode))
		}
		return
	}

	mediaType, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	switch strings.ToLower(mediaType) {
	case "text/event-stream":
		if err := b.handleSSEResponse(resp.Body); err != nil {
			b.logf("SSE stream parse error: %v", err)
			if env.hasID() {
				b.writeJSONRPCError(env.ID, -32000, "failed to parse upstream SSE response")
			}
		}
	default:
		if err := b.handleJSONResponse(resp.Body, env.Method == "initialize"); err != nil {
			b.logf("JSON response error: %v", err)
			if env.hasID() {
				b.writeJSONRPCError(env.ID, -32000, "failed to read upstream JSON response")
			}
		}
	}
}

func (b *Bridge) postJSONRPC(ctx context.Context, payload []byte, token string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, b.MCPURL, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer "+token)

	b.mu.Lock()
	proto := b.ProtocolVersion
	sid := b.sessionID
	b.mu.Unlock()

	if proto != "" {
		req.Header.Set("MCP-Protocol-Version", proto)
	}
	if sid != "" {
		req.Header.Set("Mcp-Session-Id", sid)
	}
	return b.HTTPClient.Do(req)
}

func (b *Bridge) captureResponseHeaders(h http.Header) {
	sid := strings.TrimSpace(h.Get("Mcp-Session-Id"))
	proto := strings.TrimSpace(h.Get("MCP-Protocol-Version"))
	if sid == "" && proto == "" {
		return
	}
	b.mu.Lock()
	if sid != "" {
		b.sessionID = sid
	}
	if proto != "" {
		b.ProtocolVersion = proto
	}
	b.mu.Unlock()
}

func (b *Bridge) handleJSONResponse(body io.Reader, isInitialize bool) error {
	raw, err := io.ReadAll(io.LimitReader(body, maxJSONRPCFrameBytes+1))
	if err != nil {
		return err
	}
	if len(raw) > maxJSONRPCFrameBytes {
		return errors.New("response exceeds maximum frame size")
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil
	}
	if isInitialize {
		b.maybeUpdateProtocolVersionFromBody(trimmed)
	}
	return b.writeCompactJSONLine(trimmed)
}

func (b *Bridge) handleSSEResponse(body io.Reader) error {
	reader := bufio.NewReaderSize(body, 64*1024)
	var dataLines []string
	var dataBytes int

	flush := func() error {
		if len(dataLines) == 0 {
			return nil
		}
		joined := strings.TrimSpace(strings.Join(dataLines, "\n"))
		dataLines = dataLines[:0]
		dataBytes = 0
		if joined == "" || joined == "[DONE]" {
			return nil
		}
		b.maybeUpdateProtocolVersionFromBody([]byte(joined))
		return b.writeCompactJSONLine([]byte(joined))
	}

	for {
		lineBytes, err := readBoundedLine(reader, maxJSONRPCFrameBytes)
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		line := strings.TrimSuffix(string(lineBytes), "\r")
		if line == "" {
			if fErr := flush(); fErr != nil {
				return fErr
			}
			if errors.Is(err, io.EOF) {
				return nil
			}
			continue
		}
		if strings.HasPrefix(line, ":") {
			// SSE comment line
			if errors.Is(err, io.EOF) {
				return flush()
			}
			continue
		}
		if strings.HasPrefix(line, "data:") {
			val := strings.TrimPrefix(line, "data:")
			if strings.HasPrefix(val, " ") {
				val = val[1:]
			}
			// A single SSE event is one JSON-RPC frame at most: abort once the
			// accumulated data lines exceed the frame limit so a hostile
			// stream cannot exhaust memory (F-2a2e992cdc).
			dataBytes += len(val)
			if dataBytes > maxJSONRPCFrameBytes {
				return fmt.Errorf("sse event exceeds %d byte limit", maxJSONRPCFrameBytes)
			}
			dataLines = append(dataLines, val)
		}
		if errors.Is(err, io.EOF) {
			return flush()
		}
	}
}

func (b *Bridge) maybeUpdateProtocolVersionFromBody(raw []byte) {
	var initResp struct {
		Result struct {
			ProtocolVersion string `json:"protocolVersion"`
		} `json:"result"`
	}
	if err := json.Unmarshal(raw, &initResp); err != nil {
		return
	}
	if v := strings.TrimSpace(initResp.Result.ProtocolVersion); v != "" {
		b.mu.Lock()
		b.ProtocolVersion = v
		b.mu.Unlock()
	}
}

func (b *Bridge) writeCompactJSONLine(raw []byte) error {
	var compacted bytes.Buffer
	if err := json.Compact(&compacted, raw); err != nil {
		// Fall back to stripping embedded newlines if upstream sent non-standard payload.
		clean := bytes.ReplaceAll(bytes.ReplaceAll(raw, []byte("\r"), nil), []byte("\n"), []byte(" "))
		compacted.Reset()
		compacted.Write(clean)
	}
	compacted.WriteByte('\n')

	b.outMu.Lock()
	defer b.outMu.Unlock()
	_, err := b.Stdout.Write(compacted.Bytes())
	return err
}

func (b *Bridge) writeJSONRPCError(id json.RawMessage, code int, message string) {
	resp := struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Error   struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}{
		JSONRPC: "2.0",
		ID:      id,
	}
	resp.Error.Code = code
	resp.Error.Message = message

	raw, err := json.Marshal(resp)
	if err != nil {
		return
	}
	_ = b.writeCompactJSONLine(raw)
}

func (b *Bridge) closeSession() {
	b.mu.Lock()
	sid := b.sessionID
	proto := b.ProtocolVersion
	b.sessionID = ""
	b.mu.Unlock()

	if sid == "" {
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), b.ShutdownTimeout)
	defer cancel()

	token, err := b.Tokens.AccessToken(ctx)
	if err != nil {
		b.logf("skipping session DELETE: unable to obtain token")
		return
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, b.MCPURL, nil)
	if err != nil {
		return
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Mcp-Session-Id", sid)
	if proto != "" {
		req.Header.Set("MCP-Protocol-Version", proto)
	}

	resp, err := b.HTTPClient.Do(req)
	if err != nil {
		b.logf("session DELETE failed: %s", sanitizeTransportError(err))
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
	_ = resp.Body.Close()
}

// SessionID returns the currently tracked MCP session ID (used in tests/diagnostics).
func (b *Bridge) SessionID() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.sessionID
}

func (b *Bridge) logf(format string, args ...any) {
	if b.Stderr == nil {
		return
	}
	fmt.Fprintf(b.Stderr, "[urmail-mcp-bridge] "+format+"\n", args...)
}

func sanitizeTransportError(err error) string {
	if err == nil {
		return ""
	}
	var urlErr *http.MaxBytesError
	if errors.As(err, &urlErr) {
		return "response exceeded max size"
	}
	if errors.Is(err, context.Canceled) {
		return "request canceled"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "request timed out"
	}
	return "network or TLS error"
}
