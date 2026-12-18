package mcpapp

import (
	"context"
	"fmt"
	"strings"
	"time"
)

func workspaceToolSpecs() []ToolSpec {
	return []ToolSpec{
		// --- Calendar (6) ---
		{
			Name:           "calendar.list_calendars",
			Description:    "List available calendars for the member (including the Default mailbox calendar).",
			Domain:         "calendar",
			Risk:           RiskRead,
			RequiredScopes: []string{"calendar:read"},
			InputSchema:    rawSchema(`{"type":"object","properties":{},"additionalProperties":false}`),
		},
		{
			Name:           "calendar.list_events",
			Description:    "List calendar events within an RFC3339 time range.",
			Domain:         "calendar",
			Risk:           RiskRead,
			RequiredScopes: []string{"calendar:read"},
			InputSchema: rawSchema(`{
				"type":"object",
				"properties":{
					"start":{"type":"string","description":"RFC3339 start timestamp"},
					"end":{"type":"string","description":"RFC3339 end timestamp"},
					"calendar_id":{"type":"integer","minimum":1},
					"cursor":{"type":"integer","minimum":0},
					"limit":{"type":"integer","minimum":1,"maximum":200}
				},
				"additionalProperties":false
			}`),
		},
		{
			Name:           "calendar.get_event",
			Description:    "Get full details of a calendar event by ID.",
			Domain:         "calendar",
			Risk:           RiskRead,
			RequiredScopes: []string{"calendar:read"},
			InputSchema: rawSchema(`{
				"type":"object",
				"required":["id"],
				"properties":{"id":{"type":"integer","minimum":1}},
				"additionalProperties":false
			}`),
		},
		{
			Name:           "calendar.create_event",
			Description:    "Create a calendar event. Adding external attendees requires browser confirmation on local calendars, and synced calendars with external attendees must be confirmed in Webmail.",
			Domain:         "calendar",
			Risk:           RiskWrite,
			IsWrite:        true,
			RequiredScopes: []string{"calendar:write"},
			InputSchema: rawSchema(`{
				"type":"object",
				"required":["summary","starts_at","ends_at"],
				"properties":{
					"calendar_id":{"type":"integer","minimum":1},
					"uid":{"type":"string"},
					"summary":{"type":"string","minLength":1},
					"description":{"type":"string"},
					"location":{"type":"string"},
					"starts_at":{"type":"string","description":"RFC3339 timestamp"},
					"ends_at":{"type":"string","description":"RFC3339 timestamp"},
					"all_day":{"type":"boolean"},
					"timezone":{"type":"string"},
					"rrule":{"type":"string"},
					"status":{"type":"string"},
					"reminders":{"type":"array","items":{"type":"integer"}},
					"attendees":{"type":"array","items":{"type":"string"}},
					"confirmation_id":{"type":"string"}
				},
				"additionalProperties":false
			}`),
		},
		{
			Name:           "calendar.update_event",
			Description:    "Update an existing calendar event by ID and version.",
			Domain:         "calendar",
			Risk:           RiskWrite,
			IsWrite:        true,
			RequiredScopes: []string{"calendar:write"},
			InputSchema: rawSchema(`{
				"type":"object",
				"required":["id","version"],
				"properties":{
					"id":{"type":"integer","minimum":1},
					"version":{"type":"integer","minimum":1},
					"summary":{"type":"string"},
					"description":{"type":"string"},
					"location":{"type":"string"},
					"starts_at":{"type":"string"},
					"ends_at":{"type":"string"},
					"all_day":{"type":"boolean"},
					"timezone":{"type":"string"},
					"rrule":{"type":"string"},
					"status":{"type":"string"},
					"reminders":{"type":"array","items":{"type":"integer"}},
					"attendees":{"type":"array","items":{"type":"string"}},
					"confirmation_id":{"type":"string"}
				},
				"additionalProperties":false
			}`),
		},
		{
			Name:           "calendar.delete_event",
			Description:    "Delete a calendar event by ID and version.",
			Domain:         "calendar",
			Risk:           RiskDestructive,
			IsWrite:        true,
			RequiredScopes: []string{"calendar:delete"},
			InputSchema: rawSchema(`{
				"type":"object",
				"required":["id","version"],
				"properties":{
					"id":{"type":"integer","minimum":1},
					"version":{"type":"integer","minimum":1},
					"confirmation_id":{"type":"string"}
				},
				"additionalProperties":false
			}`),
		},

		// --- Contacts (6) ---
		{
			Name:           "contacts.list",
			Description:    "List personal contacts with cursor pagination.",
			Domain:         "contacts",
			Risk:           RiskRead,
			RequiredScopes: []string{"contacts:read"},
			InputSchema: rawSchema(`{
				"type":"object",
				"properties":{
					"cursor":{"type":"integer","minimum":0},
					"limit":{"type":"integer","minimum":1,"maximum":200}
				},
				"additionalProperties":false
			}`),
		},
		{
			Name:           "contacts.search",
			Description:    "Search personal contacts by name, email, phone, or organization.",
			Domain:         "contacts",
			Risk:           RiskRead,
			RequiredScopes: []string{"contacts:read"},
			InputSchema: rawSchema(`{
				"type":"object",
				"required":["query"],
				"properties":{
					"query":{"type":"string","minLength":1,"maxLength":100},
					"limit":{"type":"integer","minimum":1,"maximum":200}
				},
				"additionalProperties":false
			}`),
		},
		{
			Name:           "contacts.get",
			Description:    "Get a single contact by ID.",
			Domain:         "contacts",
			Risk:           RiskRead,
			RequiredScopes: []string{"contacts:read"},
			InputSchema: rawSchema(`{
				"type":"object",
				"required":["id"],
				"properties":{"id":{"type":"integer","minimum":1}},
				"additionalProperties":false
			}`),
		},
		{
			Name:           "contacts.create",
			Description:    "Create a new personal contact.",
			Domain:         "contacts",
			Risk:           RiskWrite,
			IsWrite:        true,
			RequiredScopes: []string{"contacts:write"},
			InputSchema: rawSchema(`{
				"type":"object",
				"properties":{
					"display_name":{"type":"string"},
					"given_name":{"type":"string"},
					"family_name":{"type":"string"},
					"emails":{"type":"array","items":{"type":"object"}},
					"phones":{"type":"array","items":{"type":"object"}},
					"note":{"type":"string"},
					"organization":{"type":"string"},
					"department":{"type":"string"},
					"job_title":{"type":"string"},
					"birthday":{"type":"string"}
				},
				"additionalProperties":false
			}`),
		},
		{
			Name:           "contacts.update",
			Description:    "Update an existing personal contact by ID and version.",
			Domain:         "contacts",
			Risk:           RiskWrite,
			IsWrite:        true,
			RequiredScopes: []string{"contacts:write"},
			InputSchema: rawSchema(`{
				"type":"object",
				"required":["id","version"],
				"properties":{
					"id":{"type":"integer","minimum":1},
					"version":{"type":"integer","minimum":1},
					"display_name":{"type":"string"},
					"given_name":{"type":"string"},
					"family_name":{"type":"string"},
					"emails":{"type":"array","items":{"type":"object"}},
					"phones":{"type":"array","items":{"type":"object"}},
					"note":{"type":"string"},
					"organization":{"type":"string"},
					"department":{"type":"string"},
					"job_title":{"type":"string"},
					"birthday":{"type":"string"}
				},
				"additionalProperties":false
			}`),
		},
		{
			Name:           "contacts.delete",
			Description:    "Delete a personal contact by ID and version.",
			Domain:         "contacts",
			Risk:           RiskDestructive,
			IsWrite:        true,
			RequiredScopes: []string{"contacts:delete"},
			InputSchema: rawSchema(`{
				"type":"object",
				"required":["id","version"],
				"properties":{
					"id":{"type":"integer","minimum":1},
					"version":{"type":"integer","minimum":1},
					"confirmation_id":{"type":"string"}
				},
				"additionalProperties":false
			}`),
		},

		// --- Directory (2) ---
		{
			Name:           "directory.search",
			Description:    "Search visible members in the organization directory.",
			Domain:         "contacts",
			Risk:           RiskRead,
			RequiredScopes: []string{"directory:read"},
			InputSchema: rawSchema(`{
				"type":"object",
				"properties":{
					"query":{"type":"string","maxLength":100},
					"department_id":{"type":"integer","minimum":1},
					"group_id":{"type":"integer","minimum":1},
					"cursor":{"type":"integer","minimum":0},
					"limit":{"type":"integer","minimum":1,"maximum":200}
				},
				"additionalProperties":false
			}`),
		},
		{
			Name:           "directory.get_member",
			Description:    "Get details for a visible organization directory member by mailbox ID.",
			Domain:         "contacts",
			Risk:           RiskRead,
			RequiredScopes: []string{"directory:read"},
			InputSchema: rawSchema(`{
				"type":"object",
				"required":["mailbox_id"],
				"properties":{"mailbox_id":{"type":"integer","minimum":1}},
				"additionalProperties":false
			}`),
		},

		// --- Tasks (6) ---
		{
			Name:           "tasks.list_projects",
			Description:    "List task scopes/projects visible to the member.",
			Domain:         "tasks",
			Risk:           RiskRead,
			RequiredScopes: []string{"tasks:read"},
			InputSchema:    rawSchema(`{"type":"object","properties":{},"additionalProperties":false}`),
		},
		{
			Name:           "tasks.list",
			Description:    "List tasks with optional status, scope, and pagination filters.",
			Domain:         "tasks",
			Risk:           RiskRead,
			RequiredScopes: []string{"tasks:read"},
			InputSchema: rawSchema(`{
				"type":"object",
				"properties":{
					"status":{"type":"string"},
					"scope_type":{"type":"string"},
					"scope_id":{"type":"integer","minimum":1},
					"cursor":{"type":"integer","minimum":0},
					"limit":{"type":"integer","minimum":1,"maximum":200}
				},
				"additionalProperties":false
			}`),
		},
		{
			Name:           "tasks.get",
			Description:    "Get full details of a task by ID.",
			Domain:         "tasks",
			Risk:           RiskRead,
			RequiredScopes: []string{"tasks:read"},
			InputSchema: rawSchema(`{
				"type":"object",
				"required":["id"],
				"properties":{"id":{"type":"integer","minimum":1}},
				"additionalProperties":false
			}`),
		},
		{
			Name:           "tasks.create",
			Description:    "Create a new task.",
			Domain:         "tasks",
			Risk:           RiskWrite,
			IsWrite:        true,
			RequiredScopes: []string{"tasks:write"},
			InputSchema: rawSchema(`{
				"type":"object",
				"required":["title"],
				"properties":{
					"title":{"type":"string","minLength":1},
					"description":{"type":"string"},
					"status":{"type":"string"},
					"priority":{"type":"string"},
					"due_at":{"type":"string","description":"Exact RFC3339 instant. Omit for a calendar date."},
                    "due_date":{"type":"string","description":"YYYY-MM-DD calendar date. Requires due_timezone and excludes due_at."},
                    "due_timezone":{"type":"string","description":"IANA time zone for due_date, such as Asia/Shanghai."},
					"scope_type":{"type":"string"},
					"scope_id":{"type":"integer","minimum":1}
				},
				"additionalProperties":false
			}`),
		},
		{
			Name:           "tasks.update",
			Description:    "Update an existing task by ID.",
			Domain:         "tasks",
			Risk:           RiskWrite,
			IsWrite:        true,
			RequiredScopes: []string{"tasks:write"},
			InputSchema: rawSchema(`{
				"type":"object",
				"required":["id"],
				"properties":{
					"id":{"type":"integer","minimum":1},
					"title":{"type":"string"},
					"description":{"type":"string"},
					"status":{"type":"string"},
					"priority":{"type":"string"},
					"due_at":{"type":"string","description":"Exact RFC3339 instant. Omit for a calendar date."},
                    "due_date":{"type":"string","description":"YYYY-MM-DD calendar date. Requires due_timezone and excludes due_at."},
                    "due_timezone":{"type":"string","description":"IANA time zone for due_date, such as Asia/Shanghai."},
					"clear_due_at":{"type":"boolean","description":"Remove the deadline without supplying a replacement timestamp or date."},
					"clear_assignee":{"type":"boolean"}
				},
				"additionalProperties":false
			}`),
		},
		{
			Name:           "tasks.delete",
			Description:    "Delete a task by ID.",
			Domain:         "tasks",
			Risk:           RiskDestructive,
			IsWrite:        true,
			RequiredScopes: []string{"tasks:delete"},
			InputSchema: rawSchema(`{
				"type":"object",
				"required":["id"],
				"properties":{
					"id":{"type":"integer","minimum":1},
					"confirmation_id":{"type":"string"}
				},
				"additionalProperties":false
			}`),
		},

		// --- Notes (6) ---
		{
			Name:           "notes.list",
			Description:    "List notes in a note space (or the member's default personal space if space_id is omitted).",
			Domain:         "notes",
			Risk:           RiskRead,
			RequiredScopes: []string{"notes:read"},
			InputSchema: rawSchema(`{
				"type":"object",
				"properties":{
					"space_id":{"type":"integer","minimum":1},
					"cursor":{"type":"integer","minimum":0},
					"limit":{"type":"integer","minimum":1,"maximum":200}
				},
				"additionalProperties":false
			}`),
		},
		{
			Name:           "notes.search",
			Description:    "Search notes across visible spaces by title keyword.",
			Domain:         "notes",
			Risk:           RiskRead,
			RequiredScopes: []string{"notes:read"},
			InputSchema: rawSchema(`{
				"type":"object",
				"required":["query"],
				"properties":{
					"query":{"type":"string","minLength":1,"maxLength":100},
					"space_id":{"type":"integer","minimum":1},
					"limit":{"type":"integer","minimum":1,"maximum":100}
				},
				"additionalProperties":false
			}`),
		},
		{
			Name:           "notes.get",
			Description:    "Get full details and markdown content of a note by ID, wrapped as untrusted content.",
			Domain:         "notes",
			Risk:           RiskRead,
			RequiredScopes: []string{"notes:read"},
			InputSchema: rawSchema(`{
				"type":"object",
				"required":["id"],
				"properties":{"id":{"type":"integer","minimum":1}},
				"additionalProperties":false
			}`),
		},
		{
			Name:           "notes.create",
			Description:    "Create a new note in a note space (defaults to the first available personal space if space_id is omitted).",
			Domain:         "notes",
			Risk:           RiskWrite,
			IsWrite:        true,
			RequiredScopes: []string{"notes:write"},
			InputSchema: rawSchema(`{
				"type":"object",
				"required":["title"],
				"properties":{
					"space_id":{"type":"integer","minimum":1},
					"title":{"type":"string","minLength":1},
					"content_md":{"type":"string"},
					"linked_task_ids":{"type":"array","items":{"type":"integer"}}
				},
				"additionalProperties":false
			}`),
		},
		{
			Name:           "notes.update",
			Description:    "Update an existing note by ID.",
			Domain:         "notes",
			Risk:           RiskWrite,
			IsWrite:        true,
			RequiredScopes: []string{"notes:write"},
			InputSchema: rawSchema(`{
				"type":"object",
				"required":["id"],
				"properties":{
					"id":{"type":"integer","minimum":1},
					"title":{"type":"string"},
					"content_md":{"type":"string"},
					"linked_task_ids":{"type":"array","items":{"type":"integer"}}
				},
				"additionalProperties":false
			}`),
		},
		{
			Name:           "notes.delete",
			Description:    "Delete a note by ID.",
			Domain:         "notes",
			Risk:           RiskDestructive,
			IsWrite:        true,
			RequiredScopes: []string{"notes:delete"},
			InputSchema: rawSchema(`{
				"type":"object",
				"required":["id"],
				"properties":{
					"id":{"type":"integer","minimum":1},
					"confirmation_id":{"type":"string"}
				},
				"additionalProperties":false
			}`),
		},
	}
}

func stripConfirmationKey(args map[string]any) map[string]any {
	out := make(map[string]any, len(args))
	for k, v := range args {
		if k == "confirmation_id" {
			continue
		}
		out[k] = v
	}
	return out
}

func hasExternalAttendees(attendees []string, selfEmail string) bool {
	self := strings.ToLower(strings.TrimSpace(selfEmail))
	for _, a := range attendees {
		addr := strings.ToLower(strings.TrimSpace(a))
		if addr != "" && addr != self {
			return true
		}
	}
	return false
}

func (p *WASMPlugin) execWorkspaceTool(ctx context.Context, cc callContext, cfg AdminConfig, pol EffectivePolicy, name string, args map[string]any, skipConfirm bool) ToolOutcome {
	switch name {
	// --- Calendar ---
	case "calendar.list_calendars":
		var evResp struct {
			Items []struct {
				CalendarID int64 `json:"calendar_id"`
			} `json:"items"`
		}
		// Discover observed calendar IDs from events; always include Default.
		_ = p.callHost(ctx, cc, CapWorkspace, "calendar.events.list", map[string]any{"limit": 50}, &evResp)
		seen := map[int64]bool{}
		cals := []map[string]any{}
		for _, it := range evResp.Items {
			if it.CalendarID > 0 && !seen[it.CalendarID] {
				seen[it.CalendarID] = true
				cals = append(cals, map[string]any{"id": it.CalendarID, "name": fmt.Sprintf("Calendar #%d", it.CalendarID)})
			}
		}
		if len(cals) == 0 {
			cals = append(cals, map[string]any{"id": 0, "name": "Default", "is_default": true})
		}
		return ToolOutcome{Payload: map[string]any{"calendars": cals}}

	case "calendar.list_events":
		var out map[string]any
		if err := p.callHost(ctx, cc, CapWorkspace, "calendar.events.list", stripConfirmationKey(args), &out); err != nil {
			return toolHostErr(err)
		}
		return ToolOutcome{Payload: WrapUntrustedPayload(sanitizeWorkspaceItems(out))}

	case "calendar.get_event":
		if int64Arg(args, "id") <= 0 {
			return toolErr("INVALID_PARAMS", "id must be a positive integer")
		}
		var out map[string]any
		if err := p.callHost(ctx, cc, CapWorkspace, "calendar.events.get", map[string]any{"id": int64Arg(args, "id")}, &out); err != nil {
			return toolHostErr(err)
		}
		return ToolOutcome{Payload: WrapUntrustedPayload(sanitizeWorkspaceRecord(out))}

	case "calendar.create_event":
		attendees := stringSliceArg(args, "attendees")
		if hasExternalAttendees(attendees, cc.mailboxAddress) && !skipConfirm {
			if out, handled := p.enforceConfirmation(ctx, cc, cfg, name, RiskWrite, args); handled {
				return out
			}
		}
		var out map[string]any
		if err := p.callHost(ctx, cc, CapWorkspace, "calendar.events.create", stripConfirmationKey(args), &out); err != nil {
			return toolHostErr(err)
		}
		return ToolOutcome{Payload: out}

	case "calendar.update_event":
		if int64Arg(args, "id") <= 0 || int64Arg(args, "version") <= 0 {
			return toolErr("INVALID_PARAMS", "id and version are required")
		}
		attendees := stringSliceArg(args, "attendees")
		needConfirm := hasExternalAttendees(attendees, cc.mailboxAddress)
		if !needConfirm && pol.Tier == TierStrict && len(attendees) > 0 {
			needConfirm = true
		}
		if needConfirm && !skipConfirm {
			if out, handled := p.enforceConfirmation(ctx, cc, cfg, name, RiskWrite, args); handled {
				return out
			}
		}
		var out map[string]any
		if err := p.callHost(ctx, cc, CapWorkspace, "calendar.events.update", stripConfirmationKey(args), &out); err != nil {
			return toolHostErr(err)
		}
		return ToolOutcome{Payload: out}

	case "calendar.delete_event":
		if int64Arg(args, "id") <= 0 || int64Arg(args, "version") <= 0 {
			return toolErr("INVALID_PARAMS", "id and version are required")
		}
		// Destructive deletes require browser confirmation in every tier
		// (F-23c672b1e2).
		if !skipConfirm {
			if out, handled := p.enforceConfirmation(ctx, cc, cfg, name, RiskDestructive, args); handled {
				return out
			}
		}
		var out map[string]any
		if err := p.callHost(ctx, cc, CapWorkspace, "calendar.events.delete", map[string]any{
			"id":      int64Arg(args, "id"),
			"version": int64Arg(args, "version"),
		}, &out); err != nil {
			return toolHostErr(err)
		}
		return ToolOutcome{Payload: out}

	// --- Contacts ---
	case "contacts.list":
		var out map[string]any
		if err := p.callHost(ctx, cc, CapWorkspace, "contacts.list", map[string]any{
			"cursor": int64Arg(args, "cursor"),
			"limit":  intArg(args, "limit"),
		}, &out); err != nil {
			return toolHostErr(err)
		}
		// Synced/imported contact text is untrusted (X-898795b0a1).
		return ToolOutcome{Payload: WrapUntrustedPayload(sanitizeWorkspaceItems(out))}

	case "contacts.search":
		q := stringArg(args, "query")
		if q == "" {
			return toolErr("INVALID_PARAMS", "query is required")
		}
		var out map[string]any
		if err := p.callHost(ctx, cc, CapWorkspace, "contacts.list", map[string]any{
			"q":     q,
			"limit": intArg(args, "limit"),
		}, &out); err != nil {
			return toolHostErr(err)
		}
		return ToolOutcome{Payload: WrapUntrustedPayload(sanitizeWorkspaceItems(out))}

	case "contacts.get":
		if int64Arg(args, "id") <= 0 {
			return toolErr("INVALID_PARAMS", "id must be a positive integer")
		}
		var out map[string]any
		if err := p.callHost(ctx, cc, CapWorkspace, "contacts.get", map[string]any{"id": int64Arg(args, "id")}, &out); err != nil {
			return toolHostErr(err)
		}
		return ToolOutcome{Payload: WrapUntrustedPayload(sanitizeWorkspaceRecord(out))}

	case "contacts.create":
		var out map[string]any
		if err := p.callHost(ctx, cc, CapWorkspace, "contacts.create", stripConfirmationKey(args), &out); err != nil {
			return toolHostErr(err)
		}
		return ToolOutcome{Payload: out}

	case "contacts.update":
		if int64Arg(args, "id") <= 0 || int64Arg(args, "version") <= 0 {
			return toolErr("INVALID_PARAMS", "id and version are required")
		}
		var out map[string]any
		if err := p.callHost(ctx, cc, CapWorkspace, "contacts.update", stripConfirmationKey(args), &out); err != nil {
			return toolHostErr(err)
		}
		return ToolOutcome{Payload: out}

	case "contacts.delete":
		if int64Arg(args, "id") <= 0 || int64Arg(args, "version") <= 0 {
			return toolErr("INVALID_PARAMS", "id and version are required")
		}
		// Destructive deletes require browser confirmation in every tier
		// (F-23c672b1e2).
		if !skipConfirm {
			if out, handled := p.enforceConfirmation(ctx, cc, cfg, name, RiskDestructive, args); handled {
				return out
			}
		}
		var out map[string]any
		if err := p.callHost(ctx, cc, CapWorkspace, "contacts.delete", map[string]any{
			"id":      int64Arg(args, "id"),
			"version": int64Arg(args, "version"),
		}, &out); err != nil {
			return toolHostErr(err)
		}
		return ToolOutcome{Payload: out}

	// --- Directory ---
	case "directory.search":
		req := map[string]any{
			"q":      stringArg(args, "query"),
			"cursor": int64Arg(args, "cursor"),
			"limit":  intArg(args, "limit"),
		}
		if d := int64Arg(args, "department_id"); d > 0 {
			req["department_id"] = d
		}
		if g := int64Arg(args, "group_id"); g > 0 {
			req["group_id"] = g
		}
		var out map[string]any
		if err := p.callHost(ctx, cc, CapWorkspace, "directory.people.list", req, &out); err != nil {
			return toolHostErr(err)
		}
		// Other members' profile fields are untrusted (X-e4b12a87fe).
		return ToolOutcome{Payload: WrapUntrustedPayload(sanitizeWorkspaceItems(out))}

	case "directory.get_member":
		mb := int64Arg(args, "mailbox_id")
		if mb <= 0 {
			return toolErr("INVALID_PARAMS", "mailbox_id must be a positive integer")
		}
		var out map[string]any
		if err := p.callHost(ctx, cc, CapWorkspace, "directory.people.get", map[string]any{
			"person_mailbox_id": mb,
		}, &out); err != nil {
			return toolHostErr(err)
		}
		return ToolOutcome{Payload: WrapUntrustedPayload(sanitizeWorkspaceRecord(out))}

	// --- Tasks ---
	case "tasks.list_projects":
		var resp struct {
			Items []struct {
				ScopeType string `json:"scope_type"`
				ScopeID   *int64 `json:"scope_id,omitempty"`
			} `json:"items"`
		}
		if err := p.callHost(ctx, cc, CapWorkspace, "tasks.list", map[string]any{"limit": 200}, &resp); err != nil {
			return toolHostErr(err)
		}
		projects := []map[string]any{
			{"scope_type": "personal", "label": "Personal Tasks"},
		}
		seen := map[string]bool{"personal:0": true}
		for _, it := range resp.Items {
			st := it.ScopeType
			if st == "" {
				st = "personal"
			}
			var sid int64
			if it.ScopeID != nil {
				sid = *it.ScopeID
			}
			key := fmt.Sprintf("%s:%d", st, sid)
			if !seen[key] {
				seen[key] = true
				projects = append(projects, map[string]any{"scope_type": st, "scope_id": sid})
			}
		}
		return ToolOutcome{Payload: map[string]any{"projects": projects}}

	case "tasks.list":
		var out map[string]any
		if err := p.callHost(ctx, cc, CapWorkspace, "tasks.list", stripConfirmationKey(args), &out); err != nil {
			return toolHostErr(err)
		}
		// Task titles/descriptions from shared scopes are untrusted
		// (X-e2f50390d1).
		return ToolOutcome{Payload: WrapUntrustedPayload(sanitizeWorkspaceItems(out))}

	case "tasks.get":
		if int64Arg(args, "id") <= 0 {
			return toolErr("INVALID_PARAMS", "id must be a positive integer")
		}
		var out map[string]any
		if err := p.callHost(ctx, cc, CapWorkspace, "tasks.get", map[string]any{"id": int64Arg(args, "id")}, &out); err != nil {
			return toolHostErr(err)
		}
		return ToolOutcome{Payload: WrapUntrustedPayload(sanitizeWorkspaceRecord(out))}

	case "tasks.create":
		if !validTaskDeadline(args) {
			return toolErr("INVALID_PARAMS", "Supply either due_at or a YYYY-MM-DD due_date with due_timezone. Clear a deadline separately.")
		}
		if stringArg(args, "title") == "" {
			return toolErr("INVALID_PARAMS", "title is required")
		}
		var out map[string]any
		if err := p.callHost(ctx, cc, CapWorkspace, "tasks.create", stripConfirmationKey(args), &out); err != nil {
			return toolHostErr(err)
		}
		return ToolOutcome{Payload: out}

	case "tasks.update":
		if !validTaskDeadline(args) {
			return toolErr("INVALID_PARAMS", "Supply either due_at or a YYYY-MM-DD due_date with due_timezone. Clear a deadline separately.")
		}
		if int64Arg(args, "id") <= 0 {
			return toolErr("INVALID_PARAMS", "id must be a positive integer")
		}
		var out map[string]any
		if err := p.callHost(ctx, cc, CapWorkspace, "tasks.update", stripConfirmationKey(args), &out); err != nil {
			return toolHostErr(err)
		}
		return ToolOutcome{Payload: out}

	case "tasks.delete":
		if int64Arg(args, "id") <= 0 {
			return toolErr("INVALID_PARAMS", "id must be a positive integer")
		}
		// Destructive deletes require browser confirmation in every tier
		// (F-23c672b1e2).
		if !skipConfirm {
			if out, handled := p.enforceConfirmation(ctx, cc, cfg, name, RiskDestructive, args); handled {
				return out
			}
		}
		var out map[string]any
		if err := p.callHost(ctx, cc, CapWorkspace, "tasks.delete", map[string]any{"id": int64Arg(args, "id")}, &out); err != nil {
			return toolHostErr(err)
		}
		return ToolOutcome{Payload: out}

	// --- Notes ---
	case "notes.list":
		spaceID := int64Arg(args, "space_id")
		if spaceID <= 0 {
			var err error
			spaceID, err = p.resolveDefaultNoteSpace(ctx, cc)
			if err != nil {
				return toolHostErr(err)
			}
			if spaceID <= 0 {
				return ToolOutcome{Payload: map[string]any{"items": []any{}, "next_cursor": 0}}
			}
		}
		var out map[string]any
		if err := p.callHost(ctx, cc, CapWorkspace, "notes.list", map[string]any{
			"space_id": spaceID,
			"cursor":   int64Arg(args, "cursor"),
			"limit":    intArg(args, "limit"),
		}, &out); err != nil {
			return toolHostErr(err)
		}
		// Shared-space note titles are untrusted (X-165fc8e900).
		return ToolOutcome{Payload: WrapUntrustedPayload(sanitizeWorkspaceItems(out))}

	case "notes.search":
		q := strings.ToLower(stringArg(args, "query"))
		if q == "" {
			return toolErr("INVALID_PARAMS", "query is required")
		}
		limit := intArg(args, "limit")
		if limit <= 0 || limit > 100 {
			limit = 20
		}
		var spaceIDs []int64
		if sid := int64Arg(args, "space_id"); sid > 0 {
			spaceIDs = []int64{sid}
		} else {
			var spResp struct {
				Items []struct {
					ID int64 `json:"id"`
				} `json:"items"`
			}
			if err := p.callHost(ctx, cc, CapWorkspace, "notes.spaces.list", map[string]any{}, &spResp); err != nil {
				return toolHostErr(err)
			}
			for _, sp := range spResp.Items {
				spaceIDs = append(spaceIDs, sp.ID)
			}
		}
		matches := make([]map[string]any, 0)
		for _, sid := range spaceIDs {
			var listResp struct {
				Items []map[string]any `json:"items"`
			}
			if err := p.callHost(ctx, cc, CapWorkspace, "notes.list", map[string]any{
				"space_id": sid,
				"limit":    200,
			}, &listResp); err != nil {
				continue
			}
			for _, item := range listResp.Items {
				title, _ := item["title"].(string)
				if strings.Contains(strings.ToLower(title), q) {
					matches = append(matches, item)
					if len(matches) >= limit {
						break
					}
				}
			}
			if len(matches) >= limit {
				break
			}
		}
		// Shared-space note titles are untrusted and must be sanitized and
		// wrapped like notes.list (F-1f27b39318).
		return ToolOutcome{Payload: WrapUntrustedPayload(map[string]any{"items": matches, "total": len(matches)})}

	case "notes.get":
		if int64Arg(args, "id") <= 0 {
			return toolErr("INVALID_PARAMS", "id must be a positive integer")
		}
		var out map[string]any
		if err := p.callHost(ctx, cc, CapWorkspace, "notes.get", map[string]any{"id": int64Arg(args, "id")}, &out); err != nil {
			return toolHostErr(err)
		}
		return ToolOutcome{Payload: WrapUntrustedPayload(sanitizeWorkspaceRecord(out))}

	case "notes.create":
		if stringArg(args, "title") == "" {
			return toolErr("INVALID_PARAMS", "title is required")
		}
		req := stripConfirmationKey(args)
		if int64Arg(args, "space_id") <= 0 {
			sid, err := p.resolveDefaultNoteSpace(ctx, cc)
			if err != nil {
				return toolHostErr(err)
			}
			if sid <= 0 {
				return toolErr("NOT_FOUND", "no note space available; create a note space in urMail Notes first")
			}
			req["space_id"] = sid
		}
		var out map[string]any
		if err := p.callHost(ctx, cc, CapWorkspace, "notes.create", req, &out); err != nil {
			return toolHostErr(err)
		}
		return ToolOutcome{Payload: out}

	case "notes.update":
		if int64Arg(args, "id") <= 0 {
			return toolErr("INVALID_PARAMS", "id must be a positive integer")
		}
		var out map[string]any
		if err := p.callHost(ctx, cc, CapWorkspace, "notes.update", stripConfirmationKey(args), &out); err != nil {
			return toolHostErr(err)
		}
		return ToolOutcome{Payload: out}

	case "notes.delete":
		if int64Arg(args, "id") <= 0 {
			return toolErr("INVALID_PARAMS", "id must be a positive integer")
		}
		// Destructive deletes require browser confirmation in every tier
		// (F-23c672b1e2).
		if !skipConfirm {
			if out, handled := p.enforceConfirmation(ctx, cc, cfg, name, RiskDestructive, args); handled {
				return out
			}
		}
		var out map[string]any
		if err := p.callHost(ctx, cc, CapWorkspace, "notes.delete", map[string]any{"id": int64Arg(args, "id")}, &out); err != nil {
			return toolHostErr(err)
		}
		return ToolOutcome{Payload: out}
	}

	return toolErr("UNKNOWN_TOOL", fmt.Sprintf("unknown workspace tool %q", name))
}

func (p *WASMPlugin) resolveDefaultNoteSpace(ctx context.Context, cc callContext) (int64, error) {
	var resp struct {
		Items []struct {
			ID int64 `json:"id"`
		} `json:"items"`
	}
	if err := p.callHost(ctx, cc, CapWorkspace, "notes.spaces.list", map[string]any{}, &resp); err != nil {
		return 0, err
	}
	if len(resp.Items) == 0 {
		return 0, nil
	}
	return resp.Items[0].ID, nil
}

// sanitizeUntrustedValue recursively sanitizes every string in a decoded JSON
// value (maps, slices, nested structures) so response sanitizers cannot be
// bypassed by an unexpected field name or nesting depth
// (F-ad0bb445d5 / X-001e159975). Non-string scalars pass through untouched.
func sanitizeUntrustedValue(v any, maxBytes int) any {
	switch x := v.(type) {
	case string:
		clean, _ := SanitizeUntrustedText(x, maxBytes)
		return clean
	case []any:
		out := make([]any, len(x))
		for i, it := range x {
			out[i] = sanitizeUntrustedValue(it, maxBytes)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			out[k] = sanitizeUntrustedValue(val, maxBytes)
		}
		return out
	default:
		return v
	}
}

// sanitizeWorkspaceRecord sanitizes every text field of a host record (and
// any nested values), not just a hard-coded key subset (F-ad0bb445d5).
func sanitizeWorkspaceRecord(m map[string]any) map[string]any {
	if m == nil {
		return map[string]any{}
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = sanitizeUntrustedValue(v, MaxUntrustedTextBytes)
	}
	return out
}

// sanitizeWorkspaceItems sanitizes any array-valued field of a host response
// (items, contacts, people, tasks, notes, ...) plus every other value.
func sanitizeWorkspaceItems(m map[string]any) map[string]any {
	if m == nil {
		return map[string]any{}
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = sanitizeUntrustedValue(v, MaxUntrustedTextBytes)
	}
	return out
}

// Keep calendar dates intact. The core resolves and validates IANA zones
// against its own tzdata, independent of the WASM runtime's locale.
func validTaskDeadline(args map[string]any) bool {
	_, instant := args["due_at"]
	_, day := args["due_date"]
	_, zone := args["due_timezone"]
	clear, _ := args["clear_due_at"].(bool)
	if clear && (instant || day || zone) || instant && (day || zone) || day != zone {
		return false
	}
	if !day {
		return true
	}
	date, _ := args["due_date"].(string)
	name, _ := args["due_timezone"].(string)
	parsed, err := time.Parse(time.DateOnly, date)
	return err == nil && parsed.Year() > 0 && strings.TrimSpace(name) != "" && name != "Local" && len(name) <= 128
}
