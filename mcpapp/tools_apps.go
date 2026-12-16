package mcpapp

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

var reservedBuiltinPrefixes = []string{
	"mail.",
	"calendar.",
	"contacts.",
	"directory.",
	"tasks.",
	"notes.",
}

// AppToolDescriptor matches core:app_tools@1 tools.list items.
type AppToolDescriptor struct {
	AppID       string          `json:"app_id"`
	ToolID      string          `json:"tool_id"`
	FullName    string          `json:"full_name,omitempty"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"input_schema"`
	Risk        string          `json:"risk"`
}

func isReservedBuiltinToolName(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	for _, p := range reservedBuiltinPrefixes {
		if strings.HasPrefix(lower, p) {
			return true
		}
	}
	return false
}

func appToolRequiredScope(risk string) string {
	switch risk {
	case RiskWrite:
		return "apps:write"
	case RiskDestructive:
		return "apps:destructive"
	default:
		return "apps:read"
	}
}

func (p *WASMPlugin) listAggregatedAppTools(ctx context.Context, cc callContext, pol EffectivePolicy) []ToolSpec {
	if !pol.EnabledDomains.AppTools {
		return nil
	}
	if !cc.bypassScopes && !hasAnyScope(cc, "apps:read", "apps:write", "apps:destructive") {
		return nil
	}
	var resp struct {
		Tools []AppToolDescriptor `json:"tools"`
	}
	if err := p.callHost(ctx, cc, CapAppTools, "tools.list", map[string]any{}, &resp); err != nil {
		return nil
	}
	out := make([]ToolSpec, 0, len(resp.Tools))
	seen := make(map[string]bool, len(resp.Tools))
	for _, t := range resp.Tools {
		appID := strings.TrimSpace(t.AppID)
		toolID := strings.TrimSpace(t.ToolID)
		if appID == "" || toolID == "" {
			continue
		}
		fullName := appID + "." + toolID
		if isReservedBuiltinToolName(fullName) || seen[fullName] {
			// Guard against namespace collision with built-in tool prefixes.
			continue
		}
		risk := t.Risk
		// Fail closed: a descriptor with an unrecognized risk level is treated
		// as destructive so it requires apps:destructive scope and browser
		// confirmation, never silently downgraded to read (F-afa70d522a).
		if risk != RiskRead && risk != RiskWrite && risk != RiskDestructive {
			risk = RiskDestructive
		}
		isWrite := risk != RiskRead
		if pol.Tier == TierReadOnly && isWrite {
			continue
		}
		reqScope := appToolRequiredScope(risk)
		if !hasAnyScope(cc, reqScope) {
			continue
		}
		schema := t.InputSchema
		if len(schema) == 0 || !json.Valid(schema) {
			schema = rawSchema(`{"type":"object","properties":{}}`)
		}
		seen[fullName] = true
		out = append(out, ToolSpec{
			Name:           fullName,
			Description:    t.Description,
			InputSchema:    schema,
			Risk:           risk,
			Domain:         "app_tools",
			RequiredScopes: []string{reqScope},
			IsWrite:        isWrite,
			AppID:          appID,
			RemoteToolID:   toolID,
		})
	}
	return out
}

func (p *WASMPlugin) execAppTool(ctx context.Context, cc callContext, cfg AdminConfig, pol EffectivePolicy, spec ToolSpec, args map[string]any, skipConfirm bool) ToolOutcome {
	if !pol.EnabledDomains.AppTools {
		return toolErr("DOMAIN_DISABLED", "plugin app tools are disabled by policy")
	}
	if pol.Tier == TierReadOnly && spec.IsWrite {
		return toolErr("READ_ONLY_POLICY", "write and destructive tools are blocked under read_only policy")
	}
	if !hasAnyScope(cc, spec.RequiredScopes...) {
		return toolErr("INSUFFICIENT_SCOPE", fmt.Sprintf("missing required scope for %s", spec.Name))
	}
	if spec.Risk == RiskDestructive && !skipConfirm {
		if out, handled := p.enforceConfirmation(ctx, cc, cfg, spec.Name, RiskDestructive, args); handled {
			return out
		}
	}
	var resp struct {
		Text       string          `json:"text,omitempty"`
		Structured json.RawMessage `json:"structured,omitempty"`
		IsError    bool            `json:"is_error,omitempty"`
	}
	err := p.callHost(ctx, cc, CapAppTools, "tools.call", map[string]any{
		"app_id":  spec.AppID,
		"tool_id": spec.RemoteToolID,
		"args":    stripConfirmationKey(args),
	}, &resp)
	if err != nil {
		return toolHostErr(err)
	}
	cleanText, _ := SanitizeUntrustedText(resp.Text, MaxUntrustedTextBytes)
	payload := map[string]any{
		"text": cleanText,
	}
	if len(resp.Structured) > 0 {
		var parsed any
		if json.Unmarshal(resp.Structured, &parsed) == nil {
			// Aggregated app-tool output is untrusted: sanitize every string
			// recursively with a size cap instead of passing it through raw
			// (X-001e159975).
			payload["structured"] = sanitizeUntrustedValue(parsed, MaxUntrustedTextBytes)
		}
	}
	return ToolOutcome{
		IsError: resp.IsError,
		Payload: WrapUntrustedPayload(payload),
	}
}
