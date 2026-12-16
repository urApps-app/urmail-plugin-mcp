package mcpapp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// ToolSpec describes a single MCP tool exposed by urmail-mcp.
type ToolSpec struct {
	Name           string          `json:"name"`
	Description    string          `json:"description"`
	InputSchema    json.RawMessage `json:"input_schema"`
	Risk           string          `json:"risk"`   // "read" | "write" | "destructive"
	Domain         string          `json:"domain"` // "mail" | "calendar" | "contacts" | "tasks" | "notes" | "app_tools"
	RequiredScopes []string        `json:"-"`      // any-of calling token scopes
	IsWrite        bool            `json:"-"`
	AppID          string          `json:"-"` // non-empty for aggregated mcp.tool@1 tools
	RemoteToolID   string          `json:"-"`
}

// ToolOutcome is the result of executing one MCP tool.
type ToolOutcome struct {
	Payload              any
	IsError              bool
	ErrorCode            string
	RequiresConfirmation bool
	Confirmation         *ConfirmationItem
}

func rawSchema(s string) json.RawMessage {
	return json.RawMessage(strings.TrimSpace(s))
}

func mailToolSpecs() []ToolSpec {
	return []ToolSpec{
		{
			Name:           "mail.list_folders",
			Description:    "List all IMAP folders in the member's mailbox with total and unread counts.",
			Domain:         "mail",
			Risk:           RiskRead,
			RequiredScopes: []string{"mail:read"},
			InputSchema:    rawSchema(`{"type":"object","properties":{},"additionalProperties":false}`),
		},
		{
			Name:           "mail.search_messages",
			Description:    "Search or list emails in the member's mailbox. Supports query syntax (e.g. is:unread, from:alice) and folder filters.",
			Domain:         "mail",
			Risk:           RiskRead,
			RequiredScopes: []string{"mail:read"},
			InputSchema: rawSchema(`{
				"type":"object",
				"properties":{
					"query":{"type":"string","description":"Search query (e.g. is:unread, from:alice@example.com, invoice)"},
					"folder":{"type":"string","description":"Optional folder name (e.g. INBOX)"},
					"folders":{"type":"array","items":{"type":"string"},"description":"Optional list of folder names"},
					"limit":{"type":"integer","minimum":1,"maximum":50,"default":20},
					"offset":{"type":"integer","minimum":0,"default":0},
					"unread_only":{"type":"boolean"},
					"starred_only":{"type":"boolean"},
					"include_subfolders":{"type":"boolean"}
				},
				"additionalProperties":false
			}`),
		},
		{
			Name:           "mail.get_message",
			Description:    "Read a single email message by folder and UID. Returns sanitized text body and attachment metadata wrapped as untrusted content.",
			Domain:         "mail",
			Risk:           RiskRead,
			RequiredScopes: []string{"mail:read"},
			InputSchema: rawSchema(`{
				"type":"object",
				"required":["uid"],
				"properties":{
					"folder":{"type":"string","default":"INBOX"},
					"uid":{"type":"integer","minimum":1},
					"max_body_bytes":{"type":"integer","minimum":256,"maximum":65536}
				},
				"additionalProperties":false
			}`),
		},
		{
			Name:           "mail.read_thread",
			Description:    "Read all messages in an email conversation thread anchored by folder and UID, wrapped as untrusted content.",
			Domain:         "mail",
			Risk:           RiskRead,
			RequiredScopes: []string{"mail:read"},
			InputSchema: rawSchema(`{
				"type":"object",
				"required":["uid"],
				"properties":{
					"folder":{"type":"string","default":"INBOX"},
					"uid":{"type":"integer","minimum":1},
					"limit":{"type":"integer","minimum":1,"maximum":50,"default":20},
					"before":{"type":"string"},
					"max_body_bytes":{"type":"integer","minimum":256,"maximum":16384}
				},
				"additionalProperties":false
			}`),
		},
		{
			Name:           "mail.list_labels",
			Description:    "List custom mailbox labels and their IMAP keyword identifiers.",
			Domain:         "mail",
			Risk:           RiskRead,
			RequiredScopes: []string{"mail:read"},
			InputSchema:    rawSchema(`{"type":"object","properties":{},"additionalProperties":false}`),
		},
		{
			Name:           "mail.label_message",
			Description:    "Add or remove custom labels or standard IMAP flags (\\Seen, \\Flagged, \\Answered, $Forwarded) on messages.",
			Domain:         "mail",
			Risk:           RiskWrite,
			IsWrite:        true,
			RequiredScopes: []string{"mail:write"},
			InputSchema: rawSchema(`{
				"type":"object",
				"properties":{
					"folder":{"type":"string","default":"INBOX"},
					"uid":{"type":"integer","minimum":1},
					"uids":{"type":"array","items":{"type":"integer","minimum":1}},
					"add_labels":{"type":"array","items":{"type":"string"}},
					"remove_labels":{"type":"array","items":{"type":"string"}},
					"add_flags":{"type":"array","items":{"type":"string"}},
					"remove_flags":{"type":"array","items":{"type":"string"}}
				},
				"additionalProperties":false
			}`),
		},
		{
			Name:           "mail.move_message",
			Description:    "Move one or more messages to another folder (such as Archive or a custom folder).",
			Domain:         "mail",
			Risk:           RiskWrite,
			IsWrite:        true,
			RequiredScopes: []string{"mail:write"},
			InputSchema: rawSchema(`{
				"type":"object",
				"required":["target_folder"],
				"properties":{
					"folder":{"type":"string","default":"INBOX"},
					"uid":{"type":"integer","minimum":1},
					"uids":{"type":"array","items":{"type":"integer","minimum":1}},
					"target_folder":{"type":"string","minLength":1}
				},
				"additionalProperties":false
			}`),
		},
		{
			Name:           "mail.create_draft",
			Description:    "Save an email draft in the member's Drafts folder without sending it.",
			Domain:         "mail",
			Risk:           RiskWrite,
			IsWrite:        true,
			RequiredScopes: []string{"mail:draft", "mail:write"},
			InputSchema: rawSchema(`{
				"type":"object",
				"required":["subject"],
				"properties":{
					"to":{"type":"array","items":{"type":"string"}},
					"cc":{"type":"array","items":{"type":"string"}},
					"bcc":{"type":"array","items":{"type":"string"}},
					"subject":{"type":"string"},
					"text_body":{"type":"string"},
					"html_body":{"type":"string"},
					"in_reply_to":{"type":"string"},
					"references":{"type":"string"},
					"replace_uid":{"type":"integer","minimum":1},
					"replace_uid_validity":{"type":"integer","minimum":1}
				},
				"additionalProperties":false
			}`),
		},
		{
			Name:           "mail.send_message",
			Description:    "Send an email from the member's mailbox. May require browser confirmation depending on safety policy and whether recipients are known.",
			Domain:         "mail",
			Risk:           RiskDestructive,
			IsWrite:        true,
			RequiredScopes: []string{"mail:send"},
			InputSchema: rawSchema(`{
				"type":"object",
				"required":["to","subject"],
				"properties":{
					"to":{"type":"array","items":{"type":"string"},"minItems":1},
					"cc":{"type":"array","items":{"type":"string"}},
					"bcc":{"type":"array","items":{"type":"string"}},
					"subject":{"type":"string"},
					"text_body":{"type":"string"},
					"html_body":{"type":"string"},
					"in_reply_to":{"type":"string"},
					"references":{"type":"string"},
					"reply_to":{"type":"string"},
					"confirmation_id":{"type":"string","description":"Approved browser confirmation ID for retrying a high-risk send."}
				},
				"additionalProperties":false
			}`),
		},
		{
			Name:           "mail.delete_message",
			Description:    "Move messages to Trash (permanent=false) or permanently delete them (permanent=true). Permanent or batch deletes require browser confirmation.",
			Domain:         "mail",
			Risk:           RiskDestructive,
			IsWrite:        true,
			RequiredScopes: []string{"mail:delete"},
			InputSchema: rawSchema(`{
				"type":"object",
				"properties":{
					"folder":{"type":"string","default":"INBOX"},
					"uid":{"type":"integer","minimum":1},
					"uids":{"type":"array","items":{"type":"integer","minimum":1}},
					"permanent":{"type":"boolean","default":false},
					"confirmation_id":{"type":"string","description":"Approved browser confirmation ID for retrying a high-risk delete."}
				},
				"additionalProperties":false
			}`),
		},
	}
}

func extractUIDs(args map[string]any) []uint32 {
	raw := int64SliceArg(args, "uids")
	if len(raw) == 0 {
		if single := int64Arg(args, "uid"); single > 0 {
			raw = []int64{single}
		}
	}
	out := make([]uint32, 0, len(raw))
	for _, id := range raw {
		if id > 0 && id <= int64(^uint32(0)) {
			out = append(out, uint32(id))
		}
	}
	return out
}

// clampIntArg enforces the declared schema resource bounds before any
// pagination/size value is forwarded to the host (F-5aa509531c). Values
// outside [minVal,maxVal] fall back to def.
func clampIntArg(args map[string]any, key string, def, minVal, maxVal int) int {
	n := intArg(args, key)
	if n < minVal || n > maxVal {
		return def
	}
	return n
}

func (p *WASMPlugin) execMailTool(ctx context.Context, cc callContext, cfg AdminConfig, pol EffectivePolicy, name string, args map[string]any, skipConfirm bool) ToolOutcome {
	switch name {
	case "mail.list_folders":
		var out map[string]any
		if err := p.callHost(ctx, cc, CapMail, "folders.list", map[string]any{}, &out); err != nil {
			return toolHostErr(err)
		}
		return ToolOutcome{Payload: out}

	case "mail.search_messages":
		folder := stringArg(args, "folder")
		req := map[string]any{
			"query":              stringArg(args, "query"),
			"folder":             folder,
			"folders":            stringSliceArg(args, "folders"),
			"limit":              clampIntArg(args, "limit", 20, 1, 50),
			"offset":             clampIntArg(args, "offset", 0, 0, 100000),
			"unread_only":        boolArg(args, "unread_only"),
			"starred_only":       boolArg(args, "starred_only"),
			"include_subfolders": boolArg(args, "include_subfolders"),
		}
		var out map[string]any
		if err := p.callHost(ctx, cc, CapMail, "messages.search", req, &out); err != nil {
			return toolHostErr(err)
		}
		return ToolOutcome{Payload: WrapUntrustedPayload(sanitizeMailMap(out))}

	case "mail.get_message":
		uid := int64Arg(args, "uid")
		if uid <= 0 || uid > int64(^uint32(0)) {
			return toolErr("INVALID_PARAMS", "uid must be a positive integer")
		}
		folder := stringArg(args, "folder")
		if folder == "" {
			folder = "INBOX"
		}
		req := map[string]any{
			"folder":         folder,
			"uid":            uint32(uid),
			"max_body_bytes": clampIntArg(args, "max_body_bytes", 65536, 256, 65536),
		}
		var out map[string]any
		if err := p.callHost(ctx, cc, CapMail, "messages.get", req, &out); err != nil {
			return toolHostErr(err)
		}
		return ToolOutcome{Payload: WrapUntrustedPayload(sanitizeMailMap(out))}

	case "mail.read_thread":
		uid := int64Arg(args, "uid")
		if uid <= 0 || uid > int64(^uint32(0)) {
			return toolErr("INVALID_PARAMS", "uid must be a positive integer")
		}
		folder := stringArg(args, "folder")
		if folder == "" {
			folder = "INBOX"
		}
		req := map[string]any{
			"folder":         folder,
			"uid":            uint32(uid),
			"limit":          clampIntArg(args, "limit", 20, 1, 50),
			"before":         stringArg(args, "before"),
			"max_body_bytes": clampIntArg(args, "max_body_bytes", 16384, 256, 16384),
		}
		var out map[string]any
		if err := p.callHost(ctx, cc, CapMail, "threads.get", req, &out); err != nil {
			return toolHostErr(err)
		}
		return ToolOutcome{Payload: WrapUntrustedPayload(sanitizeMailMap(out))}

	case "mail.list_labels":
		var out map[string]any
		if err := p.callHost(ctx, cc, CapMail, "labels.list", map[string]any{}, &out); err != nil {
			return toolHostErr(err)
		}
		return ToolOutcome{Payload: out}

	case "mail.label_message":
		uids := extractUIDs(args)
		if len(uids) == 0 {
			return toolErr("INVALID_PARAMS", "uid or uids is required")
		}
		folder := stringArg(args, "folder")
		if folder == "" {
			folder = "INBOX"
		}
		req := map[string]any{
			"folder":        folder,
			"uids":          uids,
			"add_labels":    stringSliceArg(args, "add_labels"),
			"remove_labels": stringSliceArg(args, "remove_labels"),
			"add_flags":     stringSliceArg(args, "add_flags"),
			"remove_flags":  stringSliceArg(args, "remove_flags"),
		}
		var out map[string]any
		if err := p.callHost(ctx, cc, CapMail, "labels.apply", req, &out); err != nil {
			return toolHostErr(err)
		}
		return ToolOutcome{Payload: out}

	case "mail.move_message":
		uids := extractUIDs(args)
		target := stringArg(args, "target_folder")
		if len(uids) == 0 || target == "" {
			return toolErr("INVALID_PARAMS", "uids and target_folder are required")
		}
		folder := stringArg(args, "folder")
		if folder == "" {
			folder = "INBOX"
		}
		req := map[string]any{
			"folder":        folder,
			"uids":          uids,
			"target_folder": target,
		}
		var out map[string]any
		if err := p.callHost(ctx, cc, CapMail, "messages.move", req, &out); err != nil {
			return toolHostErr(err)
		}
		return ToolOutcome{Payload: out}

	case "mail.create_draft":
		subj := stringArg(args, "subject")
		req := map[string]any{
			"to":          stringSliceArg(args, "to"),
			"cc":          stringSliceArg(args, "cc"),
			"bcc":         stringSliceArg(args, "bcc"),
			"subject":     subj,
			"text_body":   stringArg(args, "text_body"),
			"html_body":   stringArg(args, "html_body"),
			"in_reply_to": stringArg(args, "in_reply_to"),
			"references":  stringArg(args, "references"),
		}
		if ruid := int64Arg(args, "replace_uid"); ruid > 0 && ruid <= int64(^uint32(0)) {
			req["replace_uid"] = uint32(ruid)
		}
		if ruv := int64Arg(args, "replace_uid_validity"); ruv > 0 && ruv <= int64(^uint32(0)) {
			req["replace_uid_validity"] = uint32(ruv)
		}
		var out map[string]any
		if err := p.callHost(ctx, cc, CapMail, "drafts.create", req, &out); err != nil {
			return toolHostErr(err)
		}
		return ToolOutcome{Payload: out}

	case "mail.send_message":
		if pol.ForbidDirectSend {
			return toolErr("FORBID_DIRECT_SEND", "direct sending is disabled by organization policy; use mail.create_draft instead")
		}
		to := stringSliceArg(args, "to")
		ccList := stringSliceArg(args, "cc")
		bcc := stringSliceArg(args, "bcc")
		if len(to) == 0 {
			return toolErr("INVALID_PARAMS", "at least one recipient in 'to' is required")
		}
		allRecipients := make([]string, 0, len(to)+len(ccList)+len(bcc))
		allRecipients = append(allRecipients, to...)
		allRecipients = append(allRecipients, ccList...)
		allRecipients = append(allRecipients, bcc...)

		needConfirm := pol.Tier == TierStrict
		if !needConfirm && pol.Tier == TierBalanced {
			unknown, err := p.hasUnknownRecipient(ctx, cc, allRecipients)
			if err != nil {
				// Fail closed: require confirmation if known-recipient lookup fails.
				needConfirm = true
			} else if unknown {
				needConfirm = true
			}
		}
		if needConfirm && !skipConfirm {
			if out, handled := p.enforceConfirmation(ctx, cc, cfg, name, RiskDestructive, args); handled {
				return out
			}
		}
		if !p.allowSendQuota(ctx, cc.mailboxID, cfg.Normalized().SendLimitPerHour) {
			return toolErr("SEND_RATE_LIMITED", "hourly email send limit reached for this mailbox")
		}
		req := map[string]any{
			"to":          to,
			"cc":          ccList,
			"bcc":         bcc,
			"subject":     stringArg(args, "subject"),
			"text_body":   stringArg(args, "text_body"),
			"html_body":   stringArg(args, "html_body"),
			"in_reply_to": stringArg(args, "in_reply_to"),
			"references":  stringArg(args, "references"),
			"reply_to":    stringArg(args, "reply_to"),
		}
		var out map[string]any
		if err := p.callHost(ctx, cc, CapMail, "messages.send", req, &out); err != nil {
			return toolHostErr(err)
		}
		return ToolOutcome{Payload: out}

	case "mail.delete_message":
		uids := extractUIDs(args)
		if len(uids) == 0 {
			return toolErr("INVALID_PARAMS", "uid or uids is required")
		}
		permanent := boolArg(args, "permanent")
		if permanent && pol.ForbidPermanentDelete {
			return toolErr("FORBID_PERMANENT_DELETE", "permanent deletion is disabled by organization policy; omit permanent or set permanent=false to move messages to Trash")
		}
		needConfirm := pol.Tier == TierStrict || permanent || len(uids) > 1
		if needConfirm && !skipConfirm {
			if out, handled := p.enforceConfirmation(ctx, cc, cfg, name, RiskDestructive, args); handled {
				return out
			}
		}
		folder := stringArg(args, "folder")
		if folder == "" {
			folder = "INBOX"
		}
		req := map[string]any{
			"folder":    folder,
			"uids":      uids,
			"permanent": permanent,
		}
		var out map[string]any
		if err := p.callHost(ctx, cc, CapMail, "messages.delete", req, &out); err != nil {
			return toolHostErr(err)
		}
		return ToolOutcome{Payload: out}
	}

	return toolErr("UNKNOWN_TOOL", fmt.Sprintf("unknown mail tool %q", name))
}

func (p *WASMPlugin) hasUnknownRecipient(ctx context.Context, cc callContext, addresses []string) (bool, error) {
	var resp struct {
		Results []struct {
			Address string `json:"address"`
			Known   bool   `json:"known"`
		} `json:"results"`
	}
	if err := p.callHost(ctx, cc, CapMail, "recipients.check_known", map[string]any{
		"addresses": addresses,
	}, &resp); err != nil {
		return true, err
	}
	if len(resp.Results) < len(addresses) {
		return true, nil
	}
	for _, r := range resp.Results {
		if !r.Known {
			return true, nil
		}
	}
	return false, nil
}

func (p *WASMPlugin) allowSendQuota(ctx context.Context, mailboxID int64, limit int) bool {
	if limit <= 0 {
		limit = 30
	}
	hourBucket := p.plat.NowUnix() / 3600
	key := fmt.Sprintf("mcp:rl_send:%d:%d", mailboxID, hourBucket)
	// Serialize read-modify-write per key within this instance so concurrent
	// sends cannot all observe the same count. A host-level atomic increment
	// would close the cross-instance window entirely (F-7118b91b4c).
	p.mu.Lock()
	defer p.mu.Unlock()
	var count int
	raw, ok, err := p.plat.KVGet(ctx, key)
	if err != nil {
		// Fail closed: an unreadable counter must not open an unlimited
		// sending window.
		return false
	}
	if ok {
		if n, parseErr := strconv.Atoi(strings.TrimSpace(string(raw))); parseErr == nil {
			count = n
		} else {
			return false
		}
	}
	if count >= limit {
		return false
	}
	if err := p.plat.KVPut(ctx, key, []byte(strconv.Itoa(count+1)), 3700); err != nil {
		return false
	}
	return true
}

func sanitizeMailMap(m map[string]any) map[string]any {
	if m == nil {
		return map[string]any{}
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		switch k {
		case "text_body", "snippet", "subject":
			if s, ok := v.(string); ok {
				clean, _ := SanitizeUntrustedText(s, MaxUntrustedTextBytes)
				out[k] = clean
				continue
			}
		case "messages":
			if arr, ok := v.([]any); ok {
				cleaned := make([]any, 0, len(arr))
				for _, item := range arr {
					if mm, ok := item.(map[string]any); ok {
						cleaned = append(cleaned, sanitizeMailMap(mm))
					} else {
						cleaned = append(cleaned, item)
					}
				}
				out[k] = cleaned
				continue
			}
		}
		out[k] = v
	}
	return out
}

func (p *WASMPlugin) enforceConfirmation(ctx context.Context, cc callContext, cfg AdminConfig, toolName, risk string, args map[string]any) (ToolOutcome, bool) {
	confirmID := stringArg(args, "confirmation_id")
	if confirmID == "" {
		// Tester calls do not create pending confirmations unless explicitly requested;
		// they return requires_confirmation so the iframe can show its modal.
		if cc.source == "tester" {
			return ToolOutcome{
				RequiresConfirmation: true,
				IsError:              true,
				ErrorCode:            "CONFIRMATION_REQUIRED",
				Payload: map[string]any{
					"confirmation_required": true,
					"tool_name":             toolName,
					"message":               "High-risk operation requires explicit confirmation before execution.",
				},
			}, true
		}
		item, err := p.CreateConfirmation(ctx, cc, cfg, toolName, risk, args)
		if err != nil {
			if errors.Is(err, ErrConfirmationLimitReached) {
				return toolErr("CONFIRMATION_LIMIT_REACHED", "too many pending confirmations (max 10); please approve or deny existing items in urMail Webmail"), true
			}
			return toolHostErr(err), true
		}
		return ToolOutcome{
			RequiresConfirmation: true,
			Confirmation:         &item,
			Payload: map[string]any{
				"confirmation_required": true,
				"confirmation_id":       item.ID,
				"tool_name":             toolName,
				"expires_at":            item.ExpiresAt,
				"instructions":          "This high-risk operation requires your approval in urMail Webmail (Workspace -> MCP Server -> Confirmations). Once approved, retry this exact tool call with confirmation_id.",
			},
		}, true
	}

	if err := p.ConsumeApprovedConfirmation(ctx, cc, confirmID, toolName, args); err != nil {
		switch {
		case errors.Is(err, ErrConfirmationNotFound):
			return toolErr("CONFIRMATION_NOT_FOUND", "confirmation_id not found"), true
		case errors.Is(err, ErrConfirmationExpired):
			return toolErr("CONFIRMATION_EXPIRED", "confirmation has expired; call the tool without confirmation_id to create a new request"), true
		case errors.Is(err, ErrConfirmationNotApproved):
			return toolErr("CONFIRMATION_NOT_APPROVED", "confirmation has not been approved yet in urMail Webmail"), true
		case errors.Is(err, ErrConfirmationArgsMismatch):
			return toolErr("CONFIRMATION_ARGS_MISMATCH", "arguments do not match the approved confirmation request"), true
		case errors.Is(err, ErrConfirmationConflict):
			return toolErr("CONFIRMATION_CONFLICT", "confirmation was already consumed or concurrently modified"), true
		default:
			return toolHostErr(err), true
		}
	}
	return ToolOutcome{}, false
}

func isPolicyDeniedCode(code string) bool {
	switch code {
	case "FORBIDDEN", "INSUFFICIENT_SCOPE", "READ_ONLY_POLICY", "DOMAIN_DISABLED",
		"FORBID_DIRECT_SEND", "FORBID_PERMANENT_DELETE":
		return true
	}
	return false
}

func formatToolErrorForTester(outcome ToolOutcome) string {
	if m, ok := outcome.Payload.(map[string]any); ok {
		if em, ok := m["error"].(map[string]string); ok {
			if em["message"] != "" && em["code"] != "" {
				return em["code"] + ": " + em["message"]
			}
			if em["message"] != "" {
				return em["message"]
			}
		}
	}
	if outcome.ErrorCode != "" {
		return outcome.ErrorCode
	}
	return "TOOL_ERROR"
}

func toolErr(code, message string) ToolOutcome {
	return ToolOutcome{
		IsError:   true,
		ErrorCode: code,
		Payload: map[string]any{
			"error": map[string]string{
				"code":    code,
				"message": message,
			},
		},
	}
}

func toolHostErr(err error) ToolOutcome {
	code := HostCallErrorCode(err)
	if code == "" {
		code = "INTERNAL_ERROR"
	}
	var he *HostCallError
	if errors.As(err, &he) && he != nil && code == "FORBIDDEN" {
		switch strings.TrimSpace(he.Message) {
		case "READ_ONLY_SOURCE", "SYNC_ITEM_LOCKED":
			code = strings.TrimSpace(he.Message)
		}
	}
	msg := err.Error()
	// Map M5 calendar sync guards to actionable user guidance.
	switch code {
	case "SYNC_CONFIRM_REQUIRED":
		msg = "This synced calendar event involves external attendees and requires explicit scheduling confirmation in urMail Webmail (enforced by server-side M5 sync guard). Open urMail Calendar in your browser to create, edit, or cancel this meeting."
	case "READ_ONLY_SOURCE":
		msg = "This calendar or address book belongs to a read-only external source. Enable writable sync in urMail Webmail or edit it at the source provider."
	case "SYNC_ITEM_LOCKED":
		msg = "This synced item is locked against automated plugin edits (e.g. foreign organizer or attendee scheduling item). Edit it directly in urMail Webmail."
	case "SYNC_SCHEDULING_LOCKED":
		msg = "Scheduling edits on this synced calendar are currently locked or paused. Check sync settings in urMail Webmail."
	}
	return toolErr(code, msg)
}
