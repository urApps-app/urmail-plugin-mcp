package mcpapp

import (
	"context"
	"crypto/subtle"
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

	// State-changing iframe RPC calls must prove they come from the member's
	// own UI, not from an ambient cross-site mailbox session. Run the check
	// before route dispatch so a future mutating route cannot forget it.
	if rpcIsStateChangingMethod(method) {
		if denied := p.rpcCheckStateChange(ctx, req, cc); denied != nil {
			return *denied
		}
	}

	switch {
	case method == http.MethodGet && path == "/csrf-token":
		return p.rpcCSRFToken(ctx, cc)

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
		return p.rpcDeleteHistory(ctx, cc, query.Get("snapshot"), false)
	case method == http.MethodPost && path == "/history/prepare":
		return p.rpcDeleteHistory(ctx, cc, query.Get("snapshot"), true)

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

func (p *WASMPlugin) rpcDeleteHistory(ctx context.Context, cc callContext, token string, prepare bool) PluginHTTPResponse {
	prefix := "mcp:clear:" + strconv.FormatInt(cc.mailboxID, 10) + ":"
	var ids historySnapshot
	resume := token != ""
	if resume {
		if decoded, err := base64.RawURLEncoding.DecodeString(token); err != nil || len(decoded) != 18 {
			return rpcJSONError(409, "SNAPSHOT_EXPIRED", "snapshot expired")
		}
	}
	if !resume {
		var err error
		ids, err = p.historySnapshot(ctx, cc)
		if err != nil {
			return rpcJSONError(503, "UNAVAILABLE", "history unavailable")
		}
		token = base64.RawURLEncoding.EncodeToString(p.plat.RandomBytes(18))
		raw, err := json.Marshal(ids)
		if err != nil || len(token) != 24 || p.plat.KVPut(ctx, prefix+token, raw, 3600) != nil {
			return rpcJSONError(503, "UNAVAILABLE", "snapshot unavailable")
		}
	} else {
		raw, ok, err := p.plat.KVGet(ctx, prefix+token)
		if err != nil {
			return rpcJSONError(503, "UNAVAILABLE", "snapshot unavailable")
		}
		if !ok || json.Unmarshal(raw, &ids) != nil || ids == nil {
			return rpcJSONError(409, "SNAPSHOT_EXPIRED", "snapshot expired")
		}
	}
	if prepare {
		left := len(ids)
		if resume {
			current, err := p.historySnapshot(ctx, cc)
			if err != nil {
				return rpcJSONError(503, "UNAVAILABLE", "history unavailable")
			}
			for id := range ids {
				if _, found := current[id]; !found {
					left--
				}
			}
		}
		return rpcJSONResponse(200, map[string]any{"snapshot": token, "count": len(ids), "deleted": len(ids) - left, "remaining": left})
	}
	n, left, failed, err := p.clearSnapshot(ctx, cc, ids)
	result := map[string]any{"snapshot": token, "deleted": n, "remaining": left, "failed": failed}
	if err != nil {
		result["error"] = map[string]any{"code": "HISTORY_PARTIAL", "message": "History clearance incomplete"}
		return rpcJSONResponse(503, result)
	}
	return rpcJSONResponse(200, result)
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

const (
	rpcCSRFTokenHeader = "X-Urmail-CSRF-Token"
	rpcCSRFKeyPrefix   = "mcp:csrf:"
)

func rpcIsStateChangingMethod(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}

func rpcCSRFTokenKVKey(mailboxID int64) string {
	return rpcCSRFKeyPrefix + strconv.FormatInt(mailboxID, 10)
}

// rpcCSRFToken returns the per-mailbox synchronizer token used by the sandboxed
// UI for state-changing RPC calls. Like every RPC route, it requires the
// core-injected X-Urmail-Mailbox-ID header. Cross-site pages cannot read the
// response body, so they cannot learn the token.
func (p *WASMPlugin) rpcCSRFToken(ctx context.Context, cc callContext) PluginHTTPResponse {
	token, err := p.ensureRPCCSRFToken(ctx, cc.mailboxID)
	if err != nil {
		return rpcJSONError(http.StatusServiceUnavailable, "UNAVAILABLE", "failed to issue csrf token")
	}
	resp := rpcJSONResponse(http.StatusOK, map[string]any{"csrf_token": token})
	resp.Headers["Cache-Control"] = "no-store"
	resp.Headers["Pragma"] = "no-cache"
	return resp
}

func (p *WASMPlugin) ensureRPCCSRFToken(ctx context.Context, mailboxID int64) (string, error) {
	key := rpcCSRFTokenKVKey(mailboxID)
	if raw, found, err := p.plat.KVGet(ctx, key); err != nil {
		return "", err
	} else if found {
		if token := strings.TrimSpace(string(raw)); token != "" {
			return token, nil
		}
	}
	random := p.plat.RandomBytes(24)
	if len(random) < 16 {
		return "", errors.New("mcpapp: insufficient entropy for csrf token")
	}
	token := base64.RawURLEncoding.EncodeToString(random)
	if err := p.plat.KVPut(ctx, key, []byte(token), 0); err != nil {
		return "", err
	}
	return token, nil
}

// rpcCheckStateChange applies Origin/Referer and CSRF validation before a
// mutating RPC route is dispatched. It returns nil when the request is allowed.
func (p *WASMPlugin) rpcCheckStateChange(ctx context.Context, req PluginHTTPRequest, cc callContext) *PluginHTTPResponse {
	if !p.rpcRequestOriginAllowed(ctx, req) {
		resp := rpcJSONError(http.StatusForbidden, "CSRF_CROSS_SITE_DENIED", "cross-site request denied")
		return &resp
	}
	if !p.rpcRequestHasValidCSRFToken(ctx, cc.mailboxID, req) {
		resp := rpcJSONError(http.StatusForbidden, "CSRF_INVALID", "missing or invalid csrf token")
		return &resp
	}
	return nil
}

// rpcRequestOriginAllowed validates Origin/Referer when the caller supplies
// them and rejects an explicitly cross-site Fetch Metadata request. The core
// iframe bridge currently forwards neither header, so the CSRF token below is
// the mandatory proof for those legitimate calls.
func (p *WASMPlugin) rpcRequestOriginAllowed(ctx context.Context, req PluginHTTPRequest) bool {
	if strings.EqualFold(strings.TrimSpace(headerIgnoreCase(req.Headers, "Sec-Fetch-Site")), "cross-site") {
		return false
	}
	origin := strings.TrimSpace(headerIgnoreCase(req.Headers, "Origin"))
	referer := strings.TrimSpace(headerIgnoreCase(req.Headers, "Referer"))
	if origin == "" && referer == "" {
		return true
	}
	siteRaw := strings.TrimSpace(p.loadSiteBaseURL(ctx))
	if siteRaw == "" {
		return false
	}
	siteURL, err := url.Parse(siteRaw)
	if err != nil || siteURL.Scheme == "" || siteURL.Host == "" {
		return false
	}
	for _, raw := range []string{origin, referer} {
		if raw == "" {
			continue
		}
		u, err := url.Parse(raw)
		if err != nil || u.User != nil || u.Host == "" || !strings.EqualFold(u.Scheme, siteURL.Scheme) || !strings.EqualFold(u.Host, siteURL.Host) {
			return false
		}
	}
	return true
}

func (p *WASMPlugin) rpcRequestHasValidCSRFToken(ctx context.Context, mailboxID int64, req PluginHTTPRequest) bool {
	raw, found, err := p.plat.KVGet(ctx, rpcCSRFTokenKVKey(mailboxID))
	if err != nil || !found {
		return false
	}
	want := strings.TrimSpace(string(raw))
	if want == "" {
		return false
	}
	for _, candidate := range rpcRequestCSRFTokenCandidates(req) {
		if subtle.ConstantTimeCompare([]byte(candidate), []byte(want)) == 1 {
			return true
		}
	}
	return false
}

// rpcRequestCSRFTokenCandidates accepts the token from a custom header or the
// JSON body. The core bridge forwards the request body to the plugin, while
// custom headers are currently stripped, so the UI uses the body field.
func rpcRequestCSRFTokenCandidates(req PluginHTTPRequest) []string {
	var candidates []string
	for _, header := range []string{rpcCSRFTokenHeader, "X-CSRF-Token"} {
		if token := strings.TrimSpace(headerIgnoreCase(req.Headers, header)); token != "" {
			candidates = append(candidates, token)
		}
	}
	if bodyB64 := strings.TrimSpace(req.BodyB64); bodyB64 != "" {
		if raw, err := base64.StdEncoding.DecodeString(bodyB64); err == nil {
			var body struct {
				CSRFToken string `json:"csrf_token"`
			}
			if json.Unmarshal(raw, &body) == nil {
				if token := strings.TrimSpace(body.CSRFToken); token != "" {
					candidates = append(candidates, token)
				}
			}
		}
	}
	return candidates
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
