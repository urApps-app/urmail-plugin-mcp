package mcpapp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// HandleHTTP serves the sandboxed iframe RPC bridge endpoints (/api/v1/mailbox/plugins/urmail-mcp/rpc/*).
// Every endpoint requires X-Urmail-Mailbox-ID injected by core's mailbox session auth middleware.
func (p *WASMPlugin) HandleHTTP(ctx context.Context, req PluginHTTPRequest) (resp PluginHTTPResponse) {
	defer func() {
		if r := recover(); r != nil {
			p.logPanic("handle_http")
			resp = rpcJSONError(http.StatusInternalServerError, "INTERNAL_ERROR", "internal error")
		}
	}()
	if len(req.BodyB64) > maxHTTPBodyB64 {
		return rpcJSONError(http.StatusRequestEntityTooLarge, "PAYLOAD_TOO_LARGE", "request body too large")
	}

	mailboxID, ok := mailboxIDFromHeaders(req.Headers)
	if !ok {
		return rpcJSONError(http.StatusUnauthorized, "MAILBOX_AUTHORIZATION_DENIED", "mailbox session required")
	}
	mailboxAddress := headerIgnoreCase(req.Headers, "X-Urmail-Mailbox-Email")
	if mailboxAddress == "" {
		mailboxAddress = headerIgnoreCase(req.Headers, "X-Urmail-Mailbox-Address")
	}

	method := strings.ToUpper(strings.TrimSpace(req.Method))
	path := normalizeRPCPath(req.Path)
	rawQuery := req.Query
	if rawQuery == "" {
		if _, q, found := strings.Cut(req.Path, "?"); found {
			rawQuery = q
		}
	}
	query, _ := url.ParseQuery(rawQuery)

	cc := callContext{
		mailboxID:       mailboxID,
		mailboxAddress:  mailboxAddress,
		authType:        "tester",
		source:          "tester",
		useAppInitiated: true,
		bypassScopes:    true,
	}

	switch {
	case method == http.MethodGet && path == "/connect-info":
		return p.rpcConnectInfo(ctx, cc)

	case method == http.MethodGet && path == "/confirmations":
		return p.rpcListConfirmations(ctx, cc)

	case method == http.MethodPost && strings.HasPrefix(path, "/confirmations/") && strings.HasSuffix(path, "/approve"):
		id := strings.TrimSuffix(strings.TrimPrefix(path, "/confirmations/"), "/approve")
		if dec, err := url.PathUnescape(id); err == nil {
			id = dec
		}
		return p.rpcDecideConfirmation(ctx, cc, id, req.BodyB64, true)

	case method == http.MethodPost && strings.HasPrefix(path, "/confirmations/") && strings.HasSuffix(path, "/deny"):
		id := strings.TrimSuffix(strings.TrimPrefix(path, "/confirmations/"), "/deny")
		if dec, err := url.PathUnescape(id); err == nil {
			id = dec
		}
		return p.rpcDecideConfirmation(ctx, cc, id, req.BodyB64, false)

	case method == http.MethodGet && path == "/policy":
		return p.rpcGetPolicy(ctx, cc)

	case method == http.MethodPut && path == "/policy":
		return p.rpcPutPolicy(ctx, cc, req.BodyB64)

	case method == http.MethodGet && path == "/history":
		return p.rpcGetHistory(ctx, cc, query)

	case method == http.MethodDelete && path == "/history":
		return p.rpcDeleteHistory(ctx, cc)

	case method == http.MethodGet && path == "/tester/catalog":
		return p.rpcTesterCatalog(ctx, cc)

	case method == http.MethodPost && path == "/tester/invoke":
		return p.rpcTesterInvoke(ctx, cc, req.BodyB64)
	}

	return rpcJSONError(http.StatusNotFound, "NOT_FOUND", "route not found")
}

func (p *WASMPlugin) rpcConnectInfo(ctx context.Context, cc callContext) PluginHTTPResponse {
	cfg, snap, err := p.effectivePolicyFor(ctx, cc.mailboxID)
	if err != nil {
		return rpcJSONError(http.StatusServiceUnavailable, "UNAVAILABLE", "policy unavailable")
	}
	siteBase := p.loadSiteBaseURL(ctx)
	mcpURL := "/mcp"
	if siteBase != "" {
		mcpURL = siteBase + "/mcp"
	}
	return rpcJSONResponse(http.StatusOK, map[string]any{
		"mcp_url":           mcpURL,
		"site_base_url":     siteBase,
		"mailbox_address":   cc.mailboxAddress,
		"allow_pat":         cfg.PATAllowed(),
		"enabled_domains":   snap.Effective.EnabledDomains,
		"effective_tier":    snap.Effective.Tier,
		"admin_floor":       snap.AdminFloor.Tier,
		"pat_settings_path": "/workspace/settings?tab=security",
	})
}

func (p *WASMPlugin) rpcListConfirmations(ctx context.Context, cc callContext) PluginHTTPResponse {
	items, pendingCount, err := p.ListConfirmationsForUI(ctx, cc)
	if err != nil {
		return rpcJSONError(http.StatusServiceUnavailable, "UNAVAILABLE", "failed to load confirmations")
	}
	if items == nil {
		items = []ConfirmationItem{}
	}
	return rpcJSONResponse(http.StatusOK, map[string]any{
		"items":         items,
		"pending_count": pendingCount,
	})
}

func (p *WASMPlugin) rpcDecideConfirmation(ctx context.Context, cc callContext, id, bodyB64 string, approve bool) PluginHTTPResponse {
	var body struct {
		Version int `json:"version"`
	}
	if bodyB64 != "" {
		if err := decodeB64JSON(bodyB64, &body); err != nil {
			return rpcJSONError(http.StatusBadRequest, "INVALID_PARAMS", "invalid json body")
		}
	}
	item, err := p.DecideConfirmation(ctx, cc, id, body.Version, approve)
	if err != nil {
		switch {
		case errors.Is(err, ErrConfirmationNotFound):
			return rpcJSONError(http.StatusNotFound, "CONFIRMATION_NOT_FOUND", "confirmation not found")
		case errors.Is(err, ErrConfirmationExpired):
			return rpcJSONError(http.StatusGone, "CONFIRMATION_EXPIRED", "confirmation expired")
		case errors.Is(err, ErrConfirmationConflict):
			return rpcJSONError(http.StatusConflict, "CONFIRMATION_CONFLICT", "confirmation already decided or version mismatch")
		default:
			return rpcJSONError(http.StatusServiceUnavailable, "UNAVAILABLE", "failed to update confirmation")
		}
	}
	return rpcJSONResponse(http.StatusOK, map[string]any{
		"item": item,
	})
}

func (p *WASMPlugin) rpcGetPolicy(ctx context.Context, cc callContext) PluginHTTPResponse {
	_, snap, err := p.effectivePolicyFor(ctx, cc.mailboxID)
	if err != nil {
		return rpcJSONError(http.StatusServiceUnavailable, "UNAVAILABLE", "policy unavailable")
	}
	return rpcJSONResponse(http.StatusOK, snap)
}

func (p *WASMPlugin) rpcPutPolicy(ctx context.Context, cc callContext, bodyB64 string) PluginHTTPResponse {
	var body struct {
		Tier           string         `json:"tier"`
		EnabledDomains *DomainToggles `json:"enabled_domains"`
	}
	if err := decodeB64JSON(bodyB64, &body); err != nil {
		return rpcJSONError(http.StatusBadRequest, "INVALID_PARAMS", "invalid json body")
	}
	cur, err := p.loadMemberPolicy(ctx, cc.mailboxID)
	if err != nil {
		return rpcJSONError(http.StatusServiceUnavailable, "UNAVAILABLE", "policy unavailable")
	}
	if body.Tier != "" {
		if !IsValidTier(body.Tier) {
			return rpcJSONError(http.StatusBadRequest, "INVALID_PARAMS", "tier must be balanced, strict, or read_only")
		}
		cur.Tier = body.Tier
	}
	if body.EnabledDomains != nil {
		cur.EnabledDomains = *body.EnabledDomains
	}
	if err := p.saveMemberPolicy(ctx, cc.mailboxID, cur); err != nil {
		return rpcJSONError(http.StatusServiceUnavailable, "UNAVAILABLE", "failed to save policy")
	}
	cfg := p.loadConfig(ctx)
	return rpcJSONResponse(http.StatusOK, ComputePolicy(cfg, cur))
}

func (p *WASMPlugin) rpcGetHistory(ctx context.Context, cc callContext, query url.Values) PluginHTTPResponse {
	limit, _ := strconv.Atoi(query.Get("limit"))
	offset, _ := strconv.Atoi(query.Get("offset"))
	status := strings.TrimSpace(query.Get("status"))
	tool := strings.TrimSpace(query.Get("tool"))
	items, total, err := p.ListHistory(ctx, cc, limit, offset, status, tool)
	if err != nil {
		return rpcJSONError(http.StatusServiceUnavailable, "UNAVAILABLE", "failed to load history")
	}
	if items == nil {
		items = []HistoryItem{}
	}
	return rpcJSONResponse(http.StatusOK, map[string]any{
		"items": items,
		"total": total,
	})
}

func (p *WASMPlugin) rpcDeleteHistory(ctx context.Context, cc callContext) PluginHTTPResponse {
	deleted, err := p.ClearHistory(ctx, cc)
	if err != nil {
		return rpcJSONError(http.StatusServiceUnavailable, "UNAVAILABLE", "failed to clear history")
	}
	return rpcJSONResponse(http.StatusOK, map[string]any{
		"deleted": deleted,
	})
}

func (p *WASMPlugin) rpcTesterCatalog(ctx context.Context, cc callContext) PluginHTTPResponse {
	_, snap, err := p.effectivePolicyFor(ctx, cc.mailboxID)
	if err != nil {
		return rpcJSONError(http.StatusServiceUnavailable, "UNAVAILABLE", "policy unavailable")
	}
	pol := snap.Effective
	tools := p.visibleTools(ctx, cc, pol)
	if tools == nil {
		tools = []ToolSpec{}
	}
	resources := p.visibleResources(cc, pol)
	for _, rt := range p.visibleResourceTemplates(cc, pol) {
		resources = append(resources, ResourceSpec{
			URI:         rt.URITemplate,
			Name:        rt.Name,
			Description: rt.Description,
			MimeType:    rt.MimeType,
		})
	}
	if resources == nil {
		resources = []ResourceSpec{}
	}
	return rpcJSONResponse(http.StatusOK, map[string]any{
		"tools":     tools,
		"resources": resources,
		"prompts":   builtinPrompts(),
	})
}

func (p *WASMPlugin) rpcTesterInvoke(ctx context.Context, cc callContext, bodyB64 string) PluginHTTPResponse {
	var body struct {
		Kind              string         `json:"kind"`
		Name              string         `json:"name"`
		Arguments         map[string]any `json:"arguments"`
		URI               string         `json:"uri"`
		ConfirmedHighRisk bool           `json:"confirmed_high_risk"`
	}
	if err := decodeB64JSON(bodyB64, &body); err != nil {
		return rpcJSONError(http.StatusBadRequest, "INVALID_PARAMS", "invalid json body")
	}
	if body.Arguments == nil {
		body.Arguments = map[string]any{}
	}
	cfg, snap, err := p.effectivePolicyFor(ctx, cc.mailboxID)
	if err != nil {
		return rpcJSONError(http.StatusServiceUnavailable, "UNAVAILABLE", "policy unavailable")
	}
	pol := snap.Effective
	started := time.Now()

	switch strings.ToLower(strings.TrimSpace(body.Kind)) {
	case "", "tool":
		name := strings.TrimSpace(body.Name)
		if name == "" {
			return rpcJSONError(http.StatusBadRequest, "INVALID_PARAMS", "tool name is required")
		}
		spec, found := p.findToolSpec(ctx, cc, pol, name)
		if !found {
			return rpcJSONResponse(http.StatusOK, map[string]any{
				"ok":         false,
				"error":      "tool not found or disabled",
				"latency_ms": time.Since(started).Milliseconds(),
			})
		}
		// Require explicit modal confirmation in Tester for destructive tools (or any write in strict tier).
		needsModal := spec.Risk == RiskDestructive || (pol.Tier == TierStrict && spec.IsWrite)
		if needsModal && !body.ConfirmedHighRisk {
			latency := time.Since(started).Milliseconds()
			p.RecordHistory(ctx, cc, HistoryEntryData{
				ToolName:  name,
				Kind:      "tool",
				Risk:      spec.Risk,
				Status:    "confirmation_required",
				LatencyMS: latency,
				AuthType:  "tester",
				Source:    "tester",
				ErrorCode: "CONFIRMATION_REQUIRED",
			})
			return rpcJSONResponse(http.StatusOK, map[string]any{
				"ok":                    false,
				"requires_confirmation": true,
				"error":                 "High-risk tool requires explicit confirmation in the Tester dialog.",
				"latency_ms":            latency,
			})
		}
		outcome, risk := p.invokeTool(ctx, cc, cfg, pol, name, body.Arguments, body.ConfirmedHighRisk)
		latency := time.Since(started).Milliseconds()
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
			ToolName:  name,
			Kind:      "tool",
			Risk:      risk,
			Status:    status,
			LatencyMS: latency,
			AuthType:  "tester",
			Source:    "tester",
			ErrorCode: outcome.ErrorCode,
		})
		res := map[string]any{
			"ok":                    !outcome.IsError && !outcome.RequiresConfirmation,
			"result":                outcome.Payload,
			"latency_ms":            latency,
			"requires_confirmation": outcome.RequiresConfirmation,
		}
		if outcome.IsError {
			res["error"] = formatToolErrorForTester(outcome)
		}
		return rpcJSONResponse(http.StatusOK, res)

	case "resource":
		uri := strings.TrimSpace(body.URI)
		if uri == "" {
			uri = strings.TrimSpace(body.Name)
		}
		if uri == "" {
			return rpcJSONError(http.StatusBadRequest, "INVALID_PARAMS", "resource uri is required")
		}
		out, errCode, readErr := p.ReadResource(ctx, cc, pol, uri)
		latency := time.Since(started).Milliseconds()
		status := "ok"
		if readErr != nil {
			status = "error"
		}
		p.RecordHistory(ctx, cc, HistoryEntryData{
			ToolName:  redactResourceURIForHistory(uri),
			Kind:      "resource",
			Risk:      RiskRead,
			Status:    status,
			LatencyMS: latency,
			AuthType:  "tester",
			Source:    "tester",
			ErrorCode: errCode,
		})
		if readErr != nil {
			return rpcJSONResponse(http.StatusOK, map[string]any{
				"ok":         false,
				"error":      readErr.Error(),
				"latency_ms": latency,
			})
		}
		return rpcJSONResponse(http.StatusOK, map[string]any{
			"ok":         true,
			"result":     out,
			"latency_ms": latency,
		})

	case "prompt":
		name := strings.TrimSpace(body.Name)
		if name == "" {
			return rpcJSONError(http.StatusBadRequest, "INVALID_PARAMS", "prompt name is required")
		}
		out, perr := renderPrompt(name, body.Arguments)
		latency := time.Since(started).Milliseconds()
		status := "ok"
		errCode := ""
		if perr != nil {
			status = "error"
			errCode = "INVALID_PARAMS"
		}
		p.RecordHistory(ctx, cc, HistoryEntryData{
			ToolName:  name,
			Kind:      "prompt",
			Risk:      RiskRead,
			Status:    status,
			LatencyMS: latency,
			AuthType:  "tester",
			Source:    "tester",
			ErrorCode: errCode,
		})
		if perr != nil {
			return rpcJSONResponse(http.StatusOK, map[string]any{
				"ok":         false,
				"error":      perr.Error(),
				"latency_ms": latency,
			})
		}
		return rpcJSONResponse(http.StatusOK, map[string]any{
			"ok":         true,
			"result":     out,
			"latency_ms": latency,
		})
	}

	return rpcJSONError(http.StatusBadRequest, "INVALID_PARAMS", "kind must be tool, resource, or prompt")
}

func normalizeRPCPath(raw string) string {
	p := strings.TrimSpace(raw)
	if before, _, ok := strings.Cut(p, "?"); ok {
		p = before
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	if len(p) > 1 {
		p = strings.TrimRight(p, "/")
	}
	return p
}

func headerIgnoreCase(headers map[string]string, name string) string {
	for k, v := range headers {
		if strings.EqualFold(k, name) {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func mailboxIDFromHeaders(headers map[string]string) (int64, bool) {
	v := headerIgnoreCase(headers, "X-Urmail-Mailbox-ID")
	if v == "" {
		return 0, false
	}
	id, err := strconv.ParseInt(v, 10, 64)
	if err != nil || id <= 0 {
		return 0, false
	}
	return id, true
}

func decodeB64JSON(bodyB64 string, dst any) error {
	if strings.TrimSpace(bodyB64) == "" {
		return errors.New("empty body")
	}
	raw, err := base64.StdEncoding.DecodeString(bodyB64)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, dst)
}

func rpcJSONResponse(status int, payload any) PluginHTTPResponse {
	raw, _ := json.Marshal(payload)
	return PluginHTTPResponse{
		Status:  status,
		Headers: map[string]string{"Content-Type": "application/json"},
		BodyB64: base64.StdEncoding.EncodeToString(raw),
	}
}

func rpcJSONError(status int, code, message string) PluginHTTPResponse {
	return rpcJSONResponse(status, map[string]any{
		"error": map[string]string{
			"code":    code,
			"message": message,
		},
	})
}
