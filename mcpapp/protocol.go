package mcpapp

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Supported MCP protocol versions.
const (
	ProtocolVersion20250326 = "2025-03-26"
	ProtocolVersion20241105 = "2024-11-05"

	sessionTTLSeconds = 86400 // 24h
	maxMCPBodyBytes   = 1 << 20
)

// JSON-RPC 2.0 standard error codes.
const (
	rpcParseError     = -32700
	rpcInvalidRequest = -32600
	rpcMethodNotFound = -32601
	rpcInvalidParams  = -32602
	rpcInternalError  = -32603
)

type jsonRPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type jsonRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

type jsonRPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *jsonRPCError   `json:"error,omitempty"`
}

type mcpSession struct {
	SessionID       string `json:"session_id"`
	MailboxID       int64  `json:"mailbox_id"`
	ProtocolVersion string `json:"protocol_version"`
	CreatedAt       int64  `json:"created_at"`
}

func sessionKVKey(sessionID string) string {
	return "mcp:sess:" + sessionID
}

func (p *WASMPlugin) newSessionID() string {
	b := p.plat.RandomBytes(24)
	if len(b) == 0 {
		return fmt.Sprintf("mcps_%d", p.plat.NowUnix())
	}
	return "mcps_" + hex.EncodeToString(b)
}

func (p *WASMPlugin) saveSession(ctx context.Context, s mcpSession) error {
	raw, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return p.plat.KVPut(ctx, sessionKVKey(s.SessionID), raw, sessionTTLSeconds)
}

func (p *WASMPlugin) loadSession(ctx context.Context, sessionID string) (*mcpSession, bool, error) {
	sessionID = strings.TrimSpace(sessionID)
	if sessionID == "" || len(sessionID) > 128 {
		return nil, false, nil
	}
	raw, found, err := p.plat.KVGet(ctx, sessionKVKey(sessionID))
	if err != nil || !found {
		return nil, false, err
	}
	var s mcpSession
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, false, nil
	}
	return &s, true, nil
}

func (p *WASMPlugin) deleteSession(ctx context.Context, sessionID string) {
	if s := strings.TrimSpace(sessionID); s != "" {
		_ = p.plat.KVDelete(ctx, sessionKVKey(s))
	}
}

func negotiateProtocolVersion(requested string) string {
	switch strings.TrimSpace(requested) {
	case ProtocolVersion20241105:
		return ProtocolVersion20241105
	case ProtocolVersion20250326, "":
		return ProtocolVersion20250326
	default:
		// Per MCP spec: if client requests an unknown version, server responds with its preferred supported version.
		return ProtocolVersion20250326
	}
}

func wantsSSEOnly(accept string) bool {
	if accept == "" {
		return false
	}
	lower := strings.ToLower(accept)
	hasSSE := strings.Contains(lower, "text/event-stream")
	hasJSON := strings.Contains(lower, "application/json") || strings.Contains(lower, "*/*")
	return hasSSE && !hasJSON
}

func formatMCPResponse(status int, payload any, accept string, extraHeaders map[string]string) MCPHTTPResponse {
	headers := map[string]string{
		"Cache-Control": "no-store",
	}
	for k, v := range extraHeaders {
		if v != "" {
			headers[k] = v
		}
	}
	if payload == nil {
		return MCPHTTPResponse{Status: status, Headers: headers}
	}
	raw, _ := json.Marshal(payload)
	if wantsSSEOnly(accept) {
		headers["Content-Type"] = "text/event-stream"
		return MCPHTTPResponse{
			Status:  status,
			Headers: headers,
			Body:    "event: message\ndata: " + string(raw) + "\n\n",
		}
	}
	headers["Content-Type"] = "application/json"
	return MCPHTTPResponse{
		Status:  status,
		Headers: headers,
		Body:    string(raw),
	}
}

func (p *WASMPlugin) allowCallRateLimit(ctx context.Context, mailboxID int64, limit int) bool {
	if limit <= 0 {
		limit = 120
	}
	minBucket := p.plat.NowUnix() / 60
	key := fmt.Sprintf("mcp:rl_min:%d:%d", mailboxID, minBucket)
	// Serialize the read-modify-write per key within this instance so that
	// concurrent calls cannot all pass on the same count. Cross-instance
	// serialization needs a host-level atomic increment primitive
	// (F-775a9e7c01).
	p.mu.Lock()
	defer p.mu.Unlock()
	var count int
	if raw, ok, err := p.plat.KVGet(ctx, key); err == nil && ok {
		if n, parseErr := strconv.Atoi(strings.TrimSpace(string(raw))); parseErr == nil {
			count = n
		}
	}
	if count >= limit {
		return false
	}
	_ = p.plat.KVPut(ctx, key, []byte(strconv.Itoa(count+1)), 120)
	return true
}

// HandleMCPHTTP implements MCP 2025-03-26 / 2024-11-05 Streamable HTTP for on_mcp_http.
func (p *WASMPlugin) HandleMCPHTTP(ctx context.Context, req MCPHTTPRequest) (resp MCPHTTPResponse) {
	defer func() {
		if r := recover(); r != nil {
			p.logPanic("on_mcp_http")
			resp = formatMCPResponse(http.StatusInternalServerError, jsonRPCResponse{
				JSONRPC: "2.0",
				ID:      json.RawMessage("null"),
				Error:   &jsonRPCError{Code: rpcInternalError, Message: "internal server error"},
			}, "", nil)
		}
	}()

	if req.Principal.MailboxID <= 0 {
		return formatMCPResponse(http.StatusForbidden, map[string]any{
			"error": map[string]string{"code": "FORBIDDEN", "message": "mailbox principal required"},
		}, "", nil)
	}

	cfg, policySnap, err := p.effectivePolicyFor(ctx, req.Principal.MailboxID)
	if err != nil {
		return formatMCPResponse(http.StatusServiceUnavailable, map[string]any{
			"error": map[string]string{"code": "UNAVAILABLE", "message": "policy unavailable"},
		}, "", nil)
	}
	if req.Principal.AuthType == "pat" && !cfg.PATAllowed() {
		return formatMCPResponse(http.StatusForbidden, map[string]any{
			"error": map[string]string{"code": "PAT_DISABLED", "message": "PAT authentication is disabled for MCP by organization policy"},
		}, "", nil)
	}

	method := strings.ToUpper(strings.TrimSpace(req.Method))
	switch method {
	case http.MethodDelete:
		sid := strings.TrimSpace(req.Headers.MCPSessionID)
		if sid == "" {
			return formatMCPResponse(http.StatusBadRequest, map[string]any{
				"error": map[string]string{"code": "MISSING_SESSION", "message": "Mcp-Session-Id header is required"},
			}, "", nil)
		}
		sess, found, _ := p.loadSession(ctx, sid)
		if !found || sess.MailboxID != req.Principal.MailboxID {
			return formatMCPResponse(http.StatusNotFound, map[string]any{
				"error": map[string]string{"code": "SESSION_NOT_FOUND", "message": "session not found"},
			}, "", nil)
		}
		p.deleteSession(ctx, sid)
		return formatMCPResponse(http.StatusNoContent, nil, "", nil)

	case http.MethodPost:
		// handled below
	default:
		return formatMCPResponse(http.StatusMethodNotAllowed, map[string]any{
			"error": map[string]string{"code": "METHOD_NOT_ALLOWED", "message": "use POST or DELETE"},
		}, "", map[string]string{"Allow": "POST, DELETE"})
	}

	if len(req.Body) > maxMCPBodyBytes {
		return formatMCPResponse(http.StatusRequestEntityTooLarge, jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      json.RawMessage("null"),
			Error:   &jsonRPCError{Code: rpcInvalidRequest, Message: "request body exceeds 1 MiB limit"},
		}, req.Headers.Accept, nil)
	}

	var rpcReq jsonRPCRequest
	if err := json.Unmarshal([]byte(req.Body), &rpcReq); err != nil {
		return formatMCPResponse(http.StatusBadRequest, jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      json.RawMessage("null"),
			Error:   &jsonRPCError{Code: rpcParseError, Message: "invalid JSON-RPC payload"},
		}, req.Headers.Accept, nil)
	}
	if rpcReq.JSONRPC != "2.0" || strings.TrimSpace(rpcReq.Method) == "" {
		return formatMCPResponse(http.StatusBadRequest, jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      defaultRPCID(rpcReq.ID),
			Error:   &jsonRPCError{Code: rpcInvalidRequest, Message: "jsonrpc must be '2.0' and method is required"},
		}, req.Headers.Accept, nil)
	}

	if !p.allowCallRateLimit(ctx, req.Principal.MailboxID, cfg.RateLimitPerMin) {
		return formatMCPResponse(http.StatusTooManyRequests, jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      defaultRPCID(rpcReq.ID),
			Error:   &jsonRPCError{Code: -32029, Message: "rate limit exceeded"},
		}, req.Headers.Accept, map[string]string{"Retry-After": "60"})
	}

	// Validate session header when supplied on non-initialize calls.
	negotiatedVersion := negotiateProtocolVersion(req.Headers.MCPProtocolVersion)
	respHeaders := map[string]string{
		"MCP-Protocol-Version": negotiatedVersion,
	}
	if rpcReq.Method != "initialize" && strings.TrimSpace(req.Headers.MCPSessionID) != "" {
		sess, found, _ := p.loadSession(ctx, req.Headers.MCPSessionID)
		if !found || sess.MailboxID != req.Principal.MailboxID {
			return formatMCPResponse(http.StatusNotFound, jsonRPCResponse{
				JSONRPC: "2.0",
				ID:      defaultRPCID(rpcReq.ID),
				Error:   &jsonRPCError{Code: -32001, Message: "MCP session not found or expired; re-initialize"},
			}, req.Headers.Accept, nil)
		}
		negotiatedVersion = sess.ProtocolVersion
		respHeaders["Mcp-Session-Id"] = sess.SessionID
		respHeaders["MCP-Protocol-Version"] = negotiatedVersion
	}

	// Notifications (no id) return 202 Accepted without body.
	isNotification := len(rpcReq.ID) == 0 || string(rpcReq.ID) == "null"
	if rpcReq.Method == "notifications/initialized" || (strings.HasPrefix(rpcReq.Method, "notifications/") && isNotification) {
		return formatMCPResponse(http.StatusAccepted, nil, "", respHeaders)
	}

	cc := callContext{
		mailboxID:      req.Principal.MailboxID,
		mailboxAddress: req.Principal.MailboxAddress,
		authType:       req.Principal.AuthType,
		source:         "mcp",
		scopes:         req.Principal.Scopes,
	}
	pol := policySnap.Effective

	switch rpcReq.Method {
	case "initialize":
		var initParams struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		if len(rpcReq.Params) > 0 {
			_ = json.Unmarshal(rpcReq.Params, &initParams)
		}
		ver := negotiateProtocolVersion(initParams.ProtocolVersion)
		sess := mcpSession{
			SessionID:       p.newSessionID(),
			MailboxID:       req.Principal.MailboxID,
			ProtocolVersion: ver,
			CreatedAt:       p.plat.NowUnix(),
		}
		_ = p.saveSession(ctx, sess)
		respHeaders["Mcp-Session-Id"] = sess.SessionID
		respHeaders["MCP-Protocol-Version"] = ver
		return formatMCPResponse(http.StatusOK, jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      defaultRPCID(rpcReq.ID),
			Result: map[string]any{
				"protocolVersion": ver,
				"capabilities": map[string]any{
					"tools":     map[string]any{"listChanged": false},
					"resources": map[string]any{"subscribe": false, "listChanged": false},
					"prompts":   map[string]any{"listChanged": false},
				},
				"serverInfo": map[string]any{
					"name":    pluginID,
					"version": pluginVersion,
				},
			},
		}, req.Headers.Accept, respHeaders)

	case "ping":
		return formatMCPResponse(http.StatusOK, jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      defaultRPCID(rpcReq.ID),
			Result:  map[string]any{},
		}, req.Headers.Accept, respHeaders)

	case "tools/list":
		specs := p.visibleTools(ctx, cc, pol)
		tools := make([]map[string]any, 0, len(specs))
		for _, t := range specs {
			tools = append(tools, map[string]any{
				"name":        t.Name,
				"description": t.Description,
				"inputSchema": t.InputSchema,
				"annotations": map[string]any{
					"readOnlyHint":    !t.IsWrite,
					"destructiveHint": t.Risk == RiskDestructive,
				},
			})
		}
		return formatMCPResponse(http.StatusOK, jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      defaultRPCID(rpcReq.ID),
			Result:  map[string]any{"tools": tools},
		}, req.Headers.Accept, respHeaders)

	case "tools/call":
		var params struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		if err := json.Unmarshal(rpcReq.Params, &params); err != nil || strings.TrimSpace(params.Name) == "" {
			return formatMCPResponse(http.StatusOK, jsonRPCResponse{
				JSONRPC: "2.0",
				ID:      defaultRPCID(rpcReq.ID),
				Error:   &jsonRPCError{Code: rpcInvalidParams, Message: "tool name is required"},
			}, req.Headers.Accept, respHeaders)
		}
		if params.Arguments == nil {
			params.Arguments = map[string]any{}
		}
		started := time.Now()
		outcome, risk := p.invokeTool(ctx, cc, cfg, pol, strings.TrimSpace(params.Name), params.Arguments, false)
		latencyMS := time.Since(started).Milliseconds()
		status := "ok"
		if outcome.RequiresConfirmation {
			status = "confirmation_required"
		} else if outcome.IsError {
			if outcome.ErrorCode == "SEND_RATE_LIMITED" || outcome.ErrorCode == "RATE_LIMITED" {
				status = "rate_limited"
			} else if isPolicyDeniedCode(outcome.ErrorCode) {
				status = "denied"
			} else {
				status = "error"
			}
		}
		p.RecordHistory(ctx, cc, HistoryEntryData{
			ToolName:  params.Name,
			Kind:      "tool",
			Risk:      risk,
			Status:    status,
			LatencyMS: latencyMS,
			AuthType:  cc.authType,
			Source:    cc.source,
			ErrorCode: outcome.ErrorCode,
		})
		rawText, _ := json.Marshal(outcome.Payload)
		return formatMCPResponse(http.StatusOK, jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      defaultRPCID(rpcReq.ID),
			Result: map[string]any{
				"content": []map[string]any{
					{"type": "text", "text": string(rawText)},
				},
				"isError": outcome.IsError,
			},
		}, req.Headers.Accept, respHeaders)

	case "resources/list":
		res := p.visibleResources(cc, pol)
		out := make([]map[string]any, 0, len(res))
		for _, r := range res {
			out = append(out, map[string]any{
				"uri":         r.URI,
				"name":        r.Name,
				"description": r.Description,
				"mimeType":    r.MimeType,
			})
		}
		return formatMCPResponse(http.StatusOK, jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      defaultRPCID(rpcReq.ID),
			Result:  map[string]any{"resources": out},
		}, req.Headers.Accept, respHeaders)

	case "resources/templates/list":
		tpls := p.visibleResourceTemplates(cc, pol)
		return formatMCPResponse(http.StatusOK, jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      defaultRPCID(rpcReq.ID),
			Result:  map[string]any{"resourceTemplates": tpls},
		}, req.Headers.Accept, respHeaders)

	case "resources/read":
		var params struct {
			URI string `json:"uri"`
		}
		if err := json.Unmarshal(rpcReq.Params, &params); err != nil || strings.TrimSpace(params.URI) == "" {
			return formatMCPResponse(http.StatusOK, jsonRPCResponse{
				JSONRPC: "2.0",
				ID:      defaultRPCID(rpcReq.ID),
				Error:   &jsonRPCError{Code: rpcInvalidParams, Message: "resource uri is required"},
			}, req.Headers.Accept, respHeaders)
		}
		started := time.Now()
		res, errCode, readErr := p.ReadResource(ctx, cc, pol, params.URI)
		latencyMS := time.Since(started).Milliseconds()
		histStatus := "ok"
		if readErr != nil {
			if errCode == "FORBIDDEN" {
				histStatus = "denied"
			} else {
				histStatus = "error"
			}
		}
		// Normalize resource URI template in history so IDs aren't leaked into metadata logs.
		p.RecordHistory(ctx, cc, HistoryEntryData{
			ToolName:  redactResourceURIForHistory(params.URI),
			Kind:      "resource",
			Risk:      RiskRead,
			Status:    histStatus,
			LatencyMS: latencyMS,
			AuthType:  cc.authType,
			Source:    cc.source,
			ErrorCode: errCode,
		})
		if readErr != nil {
			return formatMCPResponse(http.StatusOK, jsonRPCResponse{
				JSONRPC: "2.0",
				ID:      defaultRPCID(rpcReq.ID),
				Error:   &jsonRPCError{Code: rpcInvalidParams, Message: readErr.Error()},
			}, req.Headers.Accept, respHeaders)
		}
		return formatMCPResponse(http.StatusOK, jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      defaultRPCID(rpcReq.ID),
			Result:  res,
		}, req.Headers.Accept, respHeaders)

	case "prompts/list":
		return formatMCPResponse(http.StatusOK, jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      defaultRPCID(rpcReq.ID),
			Result:  map[string]any{"prompts": builtinPrompts()},
		}, req.Headers.Accept, respHeaders)

	case "prompts/get":
		var params struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		if err := json.Unmarshal(rpcReq.Params, &params); err != nil || strings.TrimSpace(params.Name) == "" {
			return formatMCPResponse(http.StatusOK, jsonRPCResponse{
				JSONRPC: "2.0",
				ID:      defaultRPCID(rpcReq.ID),
				Error:   &jsonRPCError{Code: rpcInvalidParams, Message: "prompt name is required"},
			}, req.Headers.Accept, respHeaders)
		}
		started := time.Now()
		res, perr := renderPrompt(params.Name, params.Arguments)
		latencyMS := time.Since(started).Milliseconds()
		histStatus := "ok"
		errCode := ""
		if perr != nil {
			histStatus = "error"
			errCode = "INVALID_PARAMS"
		}
		p.RecordHistory(ctx, cc, HistoryEntryData{
			ToolName:  params.Name,
			Kind:      "prompt",
			Risk:      RiskRead,
			Status:    histStatus,
			LatencyMS: latencyMS,
			AuthType:  cc.authType,
			Source:    cc.source,
			ErrorCode: errCode,
		})
		if perr != nil {
			return formatMCPResponse(http.StatusOK, jsonRPCResponse{
				JSONRPC: "2.0",
				ID:      defaultRPCID(rpcReq.ID),
				Error:   &jsonRPCError{Code: rpcInvalidParams, Message: perr.Error()},
			}, req.Headers.Accept, respHeaders)
		}
		return formatMCPResponse(http.StatusOK, jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      defaultRPCID(rpcReq.ID),
			Result:  res,
		}, req.Headers.Accept, respHeaders)
	}

	return formatMCPResponse(http.StatusOK, jsonRPCResponse{
		JSONRPC: "2.0",
		ID:      defaultRPCID(rpcReq.ID),
		Error:   &jsonRPCError{Code: rpcMethodNotFound, Message: fmt.Sprintf("method %q not found", rpcReq.Method)},
	}, req.Headers.Accept, respHeaders)
}

func defaultRPCID(id json.RawMessage) json.RawMessage {
	if len(id) == 0 {
		return json.RawMessage("null")
	}
	return id
}

func redactResourceURIForHistory(uri string) string {
	uri = strings.TrimSpace(uri)
	switch {
	case uri == "urmail://mailbox/folders",
		uri == "urmail://calendar/upcoming",
		uri == "urmail://tasks/open",
		uri == "urmail://directory/me":
		return uri
	case strings.HasPrefix(uri, "urmail://mailbox/messages/"):
		return "urmail://mailbox/messages/{uid}"
	case strings.HasPrefix(uri, "urmail://mailbox/threads/"):
		return "urmail://mailbox/threads/{thread_id}"
	case strings.HasPrefix(uri, "urmail://notes/"):
		return "urmail://notes/{note_id}"
	default:
		return "urmail://unknown"
	}
}

func (p *WASMPlugin) allBuiltinTools() []ToolSpec {
	mail := mailToolSpecs()
	ws := workspaceToolSpecs()
	out := make([]ToolSpec, 0, len(mail)+len(ws))
	out = append(out, mail...)
	out = append(out, ws...)
	return out
}

func (p *WASMPlugin) visibleTools(ctx context.Context, cc callContext, pol EffectivePolicy) []ToolSpec {
	builtins := p.allBuiltinTools()
	out := make([]ToolSpec, 0, len(builtins))
	for _, t := range builtins {
		if !pol.EnabledDomains.Enabled(t.Domain) {
			continue
		}
		if pol.Tier == TierReadOnly && t.IsWrite {
			continue
		}
		if t.Name == "mail.send_message" && pol.ForbidDirectSend {
			continue
		}
		if !hasAnyScope(cc, t.RequiredScopes...) {
			continue
		}
		out = append(out, t)
	}
	appTools := p.listAggregatedAppTools(ctx, cc, pol)
	out = append(out, appTools...)
	return out
}

func (p *WASMPlugin) findToolSpec(ctx context.Context, cc callContext, pol EffectivePolicy, name string) (ToolSpec, bool) {
	for _, t := range p.allBuiltinTools() {
		if t.Name == name {
			return t, true
		}
	}
	for _, t := range p.listAggregatedAppTools(ctx, cc, pol) {
		if t.Name == name {
			return t, true
		}
	}
	return ToolSpec{}, false
}

func (p *WASMPlugin) invokeTool(ctx context.Context, cc callContext, cfg AdminConfig, pol EffectivePolicy, name string, args map[string]any, skipConfirm bool) (ToolOutcome, string) {
	spec, found := p.findToolSpec(ctx, cc, pol, name)
	if !found {
		return toolErr("UNKNOWN_TOOL", fmt.Sprintf("tool %q not found or not available", name)), RiskRead
	}
	if !pol.EnabledDomains.Enabled(spec.Domain) {
		return toolErr("DOMAIN_DISABLED", fmt.Sprintf("domain %q is disabled by policy", spec.Domain)), spec.Risk
	}
	if pol.Tier == TierReadOnly && spec.IsWrite {
		return toolErr("READ_ONLY_POLICY", "write and destructive tools are blocked under read_only policy"), spec.Risk
	}
	if !hasAnyScope(cc, spec.RequiredScopes...) {
		return toolErr("INSUFFICIENT_SCOPE", fmt.Sprintf("missing required scope for %s", spec.Name)), spec.Risk
	}

	if spec.AppID != "" {
		return p.execAppTool(ctx, cc, cfg, pol, spec, args, skipConfirm), spec.Risk
	}
	if spec.Domain == "mail" {
		return p.execMailTool(ctx, cc, cfg, pol, spec.Name, args, skipConfirm), spec.Risk
	}
	return p.execWorkspaceTool(ctx, cc, cfg, pol, spec.Name, args, skipConfirm), spec.Risk
}
