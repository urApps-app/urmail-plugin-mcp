package mcpapp

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// ResourceSpec describes a concrete read-only MCP Resource.
type ResourceSpec struct {
	URI            string   `json:"uri"`
	Name           string   `json:"name"`
	Description    string   `json:"description"`
	MimeType       string   `json:"mime_type"`
	Domain         string   `json:"-"`
	RequiredScopes []string `json:"-"`
}

// ResourceTemplateSpec describes a parameterized MCP Resource URI template.
type ResourceTemplateSpec struct {
	URITemplate    string   `json:"uriTemplate"`
	Name           string   `json:"name"`
	Description    string   `json:"description"`
	MimeType       string   `json:"mimeType"`
	Domain         string   `json:"-"`
	RequiredScopes []string `json:"-"`
}

func staticResources() []ResourceSpec {
	return []ResourceSpec{
		{
			URI:            "urmail://mailbox/folders",
			Name:           "Mailbox Folders",
			Description:    "List of IMAP folders with total and unread message counts.",
			MimeType:       "application/json",
			Domain:         "mail",
			RequiredScopes: []string{"mail:read"},
		},
		{
			URI:            "urmail://calendar/upcoming",
			Name:           "Upcoming Calendar Events",
			Description:    "Calendar events scheduled over the next 7 days.",
			MimeType:       "application/json",
			Domain:         "calendar",
			RequiredScopes: []string{"calendar:read"},
		},
		{
			URI:            "urmail://tasks/open",
			Name:           "Open Tasks",
			Description:    "Incomplete workspace tasks visible to the member.",
			MimeType:       "application/json",
			Domain:         "tasks",
			RequiredScopes: []string{"tasks:read"},
		},
		{
			URI:            "urmail://directory/me",
			Name:           "Current Member Profile",
			Description:    "Directory profile of the authenticated mailbox member.",
			MimeType:       "application/json",
			Domain:         "contacts",
			RequiredScopes: []string{"directory:read", "mail:read"},
		},
	}
}

func resourceTemplates() []ResourceTemplateSpec {
	return []ResourceTemplateSpec{
		{
			URITemplate:    "urmail://mailbox/messages/{uid}",
			Name:           "Mailbox Message",
			Description:    "Read a specific INBOX message by UID (untrusted content sanitized).",
			MimeType:       "application/json",
			Domain:         "mail",
			RequiredScopes: []string{"mail:read"},
		},
		{
			URITemplate:    "urmail://mailbox/threads/{thread_id}",
			Name:           "Mailbox Thread",
			Description:    "Read all messages in a conversation thread by anchor UID (untrusted content sanitized).",
			MimeType:       "application/json",
			Domain:         "mail",
			RequiredScopes: []string{"mail:read"},
		},
		{
			URITemplate:    "urmail://notes/{note_id}",
			Name:           "Workspace Note",
			Description:    "Read a workspace note by numeric note ID (untrusted content sanitized).",
			MimeType:       "application/json",
			Domain:         "notes",
			RequiredScopes: []string{"notes:read"},
		},
	}
}

func (p *WASMPlugin) visibleResources(cc callContext, pol EffectivePolicy) []ResourceSpec {
	var out []ResourceSpec
	for _, r := range staticResources() {
		if r.URI == "urmail://directory/me" {
			if !(pol.EnabledDomains.Contacts || pol.EnabledDomains.Mail) {
				continue
			}
		} else if !pol.EnabledDomains.Enabled(r.Domain) {
			continue
		}
		if !hasAnyScope(cc, r.RequiredScopes...) {
			continue
		}
		out = append(out, r)
	}
	return out
}

func (p *WASMPlugin) visibleResourceTemplates(cc callContext, pol EffectivePolicy) []ResourceTemplateSpec {
	var out []ResourceTemplateSpec
	for _, rt := range resourceTemplates() {
		if !pol.EnabledDomains.Enabled(rt.Domain) {
			continue
		}
		if !hasAnyScope(cc, rt.RequiredScopes...) {
			continue
		}
		out = append(out, rt)
	}
	return out
}

// ReadResource reads one of the 7 supported urmail:// read-only resources.
func (p *WASMPlugin) ReadResource(ctx context.Context, cc callContext, pol EffectivePolicy, uri string) (map[string]any, string, error) {
	uri = strings.TrimSpace(uri)
	switch {
	case uri == "urmail://mailbox/folders":
		if !pol.EnabledDomains.Mail || !hasAnyScope(cc, "mail:read") {
			return nil, "FORBIDDEN", fmt.Errorf("mail:read scope and enabled mail domain required")
		}
		var out map[string]any
		if err := p.callHost(ctx, cc, CapMail, "folders.list", map[string]any{}, &out); err != nil {
			return nil, HostCallErrorCode(err), err
		}
		return resourceJSONContent(uri, out), "", nil

	case strings.HasPrefix(uri, "urmail://mailbox/messages/"):
		if !pol.EnabledDomains.Mail || !hasAnyScope(cc, "mail:read") {
			return nil, "FORBIDDEN", fmt.Errorf("mail:read scope and enabled mail domain required")
		}
		uidStr := strings.TrimPrefix(uri, "urmail://mailbox/messages/")
		uid, err := strconv.ParseUint(uidStr, 10, 32)
		if err != nil || uid == 0 {
			return nil, "INVALID_PARAMS", fmt.Errorf("invalid message uid %q", uidStr)
		}
		var out map[string]any
		if err := p.callHost(ctx, cc, CapMail, "messages.get", map[string]any{
			"folder": "INBOX",
			"uid":    uint32(uid),
		}, &out); err != nil {
			return nil, HostCallErrorCode(err), err
		}
		return resourceJSONContent(uri, WrapUntrustedPayload(sanitizeMailMap(out))), "", nil

	case strings.HasPrefix(uri, "urmail://mailbox/threads/"):
		if !pol.EnabledDomains.Mail || !hasAnyScope(cc, "mail:read") {
			return nil, "FORBIDDEN", fmt.Errorf("mail:read scope and enabled mail domain required")
		}
		tidStr := strings.TrimPrefix(uri, "urmail://mailbox/threads/")
		tid, err := strconv.ParseUint(tidStr, 10, 32)
		if err != nil || tid == 0 {
			return nil, "INVALID_PARAMS", fmt.Errorf("invalid thread_id %q", tidStr)
		}
		var out map[string]any
		if err := p.callHost(ctx, cc, CapMail, "threads.get", map[string]any{
			"folder": "INBOX",
			"uid":    uint32(tid),
		}, &out); err != nil {
			return nil, HostCallErrorCode(err), err
		}
		return resourceJSONContent(uri, WrapUntrustedPayload(sanitizeMailMap(out))), "", nil

	case uri == "urmail://calendar/upcoming":
		if !pol.EnabledDomains.Calendar || !hasAnyScope(cc, "calendar:read") {
			return nil, "FORBIDDEN", fmt.Errorf("calendar:read scope and enabled calendar domain required")
		}
		now := p.nowUTC()
		var out map[string]any
		if err := p.callHost(ctx, cc, CapWorkspace, "calendar.events.list", map[string]any{
			"start": now.Format(time.RFC3339),
			"end":   now.Add(7 * 24 * time.Hour).Format(time.RFC3339),
			"limit": 100,
		}, &out); err != nil {
			return nil, HostCallErrorCode(err), err
		}
		return resourceJSONContent(uri, WrapUntrustedPayload(sanitizeWorkspaceItems(out))), "", nil

	case uri == "urmail://tasks/open":
		if !pol.EnabledDomains.Tasks || !hasAnyScope(cc, "tasks:read") {
			return nil, "FORBIDDEN", fmt.Errorf("tasks:read scope and enabled tasks domain required")
		}
		var out map[string]any
		if err := p.callHost(ctx, cc, CapWorkspace, "tasks.list", map[string]any{
			"status": "todo",
			"limit":  100,
		}, &out); err != nil {
			return nil, HostCallErrorCode(err), err
		}
		// Task titles/descriptions from shared scopes are untrusted and must be
		// sanitized and wrapped like the calendar resource (F-5b727fc41b).
		return resourceJSONContent(uri, WrapUntrustedPayload(sanitizeWorkspaceItems(out))), "", nil

	case strings.HasPrefix(uri, "urmail://notes/"):
		if !pol.EnabledDomains.Notes || !hasAnyScope(cc, "notes:read") {
			return nil, "FORBIDDEN", fmt.Errorf("notes:read scope and enabled notes domain required")
		}
		idStr := strings.TrimPrefix(uri, "urmail://notes/")
		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil || id <= 0 {
			return nil, "INVALID_PARAMS", fmt.Errorf("invalid note_id %q", idStr)
		}
		var out map[string]any
		if err := p.callHost(ctx, cc, CapWorkspace, "notes.get", map[string]any{
			"id": id,
		}, &out); err != nil {
			return nil, HostCallErrorCode(err), err
		}
		return resourceJSONContent(uri, WrapUntrustedPayload(sanitizeWorkspaceRecord(out))), "", nil

	case uri == "urmail://directory/me":
		if !(pol.EnabledDomains.Contacts || pol.EnabledDomains.Mail) || !hasAnyScope(cc, "directory:read", "mail:read") {
			return nil, "FORBIDDEN", fmt.Errorf("directory:read or mail:read scope required")
		}
		if pol.EnabledDomains.Contacts && hasAnyScope(cc, "directory:read") && cc.mailboxID > 0 {
			var out map[string]any
			if err := p.callHost(ctx, cc, CapWorkspace, "directory.people.get", map[string]any{
				"person_mailbox_id": cc.mailboxID,
			}, &out); err == nil {
				return resourceJSONContent(uri, out), "", nil
			}
		}
		return resourceJSONContent(uri, map[string]any{
			"mailbox_id": cc.mailboxID,
			"email":      cc.mailboxAddress,
		}), "", nil
	}

	return nil, "NOT_FOUND", fmt.Errorf("unknown resource uri %q", uri)
}

func resourceJSONContent(uri string, payload any) map[string]any {
	raw, _ := json.Marshal(payload)
	return map[string]any{
		"contents": []map[string]any{
			{
				"uri":      uri,
				"mimeType": "application/json",
				"text":     string(raw),
			},
		},
	}
}
