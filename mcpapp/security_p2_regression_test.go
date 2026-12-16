package mcpapp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

// Regression tests for the P2 Medium/Low hardening batch.

func TestBuildRedactedSummaryIncludesDecisionContext(t *testing.T) {
	// mail.send_message: BCC and reply_to must be visible before approval
	// (F-6e45986ef4).
	s := BuildRedactedSummary("mail.send_message", map[string]any{
		"to":       []any{"alice@example.com"},
		"cc":       []any{"bob@example.com", "carol@example.com"},
		"bcc":      []any{"hidden@example.com"},
		"reply_to": "reply@example.com",
		"subject":  "Quarterly numbers",
	})
	for _, want := range []string{"bcc=1", "cc=2", "reply_to="} {
		if !strings.Contains(s, want) {
			t.Errorf("mail.send_message summary missing %q: %s", want, s)
		}
	}

	// mail.delete_message: concrete target UIDs must be shown
	// (X-f922e5e588).
	s = BuildRedactedSummary("mail.delete_message", map[string]any{
		"folder":    "INBOX",
		"uids":      []any{float64(10), float64(11), float64(12)},
		"permanent": true,
	})
	for _, want := range []string{"uids=10,11,12", "count=3"} {
		if !strings.Contains(s, want) {
			t.Errorf("mail.delete_message summary missing %q: %s", want, s)
		}
	}

	// calendar event: time, location, target calendar and attendees shown
	// (X-98c5e311fc / F-6e45986ef4).
	s = BuildRedactedSummary("calendar.create_event", map[string]any{
		"calendar_id": "cal-42",
		"starts_at":   "2026-12-17T09:00:00Z",
		"ends_at":     "2026-12-17T10:00:00Z",
		"location":    "Room 4",
		"summary":     "Budget review",
		"attendees":   []any{"external@vendor.com"},
	})
	for _, want := range []string{"calendar=cal-42", "starts=2026-12-17T09:00:00Z", "ends=", "location=", "attendee="} {
		if !strings.Contains(s, want) {
			t.Errorf("calendar summary missing %q: %s", want, s)
		}
	}

	// Default branch renders bounded scalar values, not bare key names
	// (X-6d7b23246e).
	s = BuildRedactedSummary("crm.wipe", map[string]any{
		"customer_id": "C-123",
		"dry_run":     false,
	})
	if !strings.Contains(s, "customer_id=\"C-123\"") {
		t.Errorf("default summary must render scalar values: %s", s)
	}
}

func TestSanitizeUntrustedValueRecursive(t *testing.T) {
	in := map[string]any{
		"title": "evil\u200btitle\x07",
		"meta":  map[string]any{"nested": []any{"deep\u0007inject", float64(5), true}},
		"count": float64(3),
	}
	out := sanitizeUntrustedValue(in, MaxUntrustedTextBytes).(map[string]any)
	if strings.ContainsAny(out["title"].(string), "\u200b\x07") {
		t.Fatalf("top-level string not sanitized: %q", out["title"])
	}
	meta := out["meta"].(map[string]any)["nested"].([]any)
	if strings.ContainsRune(meta[0].(string), 0x07) {
		t.Fatalf("nested string not sanitized: %q", meta[0])
	}
	if meta[1] != float64(5) || meta[2] != true {
		t.Fatalf("non-string scalars must pass through: %v", meta)
	}
	if out["count"] != float64(3) {
		t.Fatalf("scalar passthrough failed: %v", out["count"])
	}
}

func TestUnknownAppToolRiskDefaultsDestructive(t *testing.T) {
	plat := newMockPlatform()
	plat.appTools = []AppToolDescriptor{
		{AppID: "crm", ToolID: "sketchy", Description: "Unknown risk", Risk: "totally_new", InputSchema: rawSchema(`{"type":"object"}`)},
	}
	app, err := NewWASMPlugin(plat)
	if err != nil {
		t.Fatal(err)
	}
	principal := MCPPrincipal{MailboxID: 1, MailboxAddress: "alice@example.com", AuthType: "oauth", Scopes: allMemberScopes()}
	listResp := callMCP(t, app, http.MethodPost, MCPHTTPHeaders{}, map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/list",
	}, principal)
	var listEnv struct {
		Result struct {
			Tools []struct {
				Name        string `json:"name"`
				Annotations struct {
					ReadOnlyHint    bool `json:"readOnlyHint"`
					DestructiveHint bool `json:"destructiveHint"`
				} `json:"annotations"`
			} `json:"tools"`
		} `json:"result"`
	}
	_ = json.Unmarshal([]byte(listResp.Body), &listEnv)
	found := false
	for _, tl := range listEnv.Result.Tools {
		if tl.Name == "crm.sketchy" {
			found = true
			if !tl.Annotations.DestructiveHint || tl.Annotations.ReadOnlyHint {
				t.Fatalf("unknown risk must fail closed to destructive, got %+v", tl.Annotations)
			}
		}
	}
	if !found {
		t.Fatal("crm.sketchy missing from tools/list; unknown-risk descriptor must not be dropped")
	}
}

type failingKVPlatform struct {
	*mockPlatform
}

func (f *failingKVPlatform) KVGet(_ context.Context, _ string) ([]byte, bool, error) {
	return nil, false, errors.New("kv unavailable")
}

func (f *failingKVPlatform) KVPut(_ context.Context, _ string, _ []byte, _ int64) error {
	return errors.New("kv unavailable")
}

func TestAllowSendQuotaFailsClosedOnKVErrors(t *testing.T) {
	plat := &failingKVPlatform{mockPlatform: newMockPlatform()}
	app, err := NewWASMPlugin(plat)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for i := 0; i < 5; i++ {
		if app.allowSendQuota(ctx, 1, 3) {
			t.Fatal("quota must fail closed when the counter cannot be read or written")
		}
	}
}

type failingHostAPIPlatform struct {
	*mockPlatform
	failSelfConfig bool
}

func (f *failingHostAPIPlatform) HostAPICall(ctx context.Context, req HostAPICallRequest) (HostAPICallResponse, error) {
	if f.failSelfConfig && req.Path == "/api/plugin/v1/self/config" {
		return HostAPICallResponse{}, errors.New("host unavailable")
	}
	return f.mockPlatform.HostAPICall(ctx, req)
}

func TestLoadConfigKeepsLastGoodConfigOnFailure(t *testing.T) {
	plat := &failingHostAPIPlatform{mockPlatform: newMockPlatform()}
	plat.adminCfg = defaultAdminConfig()
	plat.adminCfg.ForbidDirectSend = true
	app, err := NewWASMPlugin(plat)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	first := app.loadConfig(ctx)
	if !first.ForbidDirectSend {
		t.Fatal("expected ForbidDirectSend=true from mock admin config")
	}

	// Break the config endpoint: loadConfig must keep the last known-good
	// config instead of falling back to permissive defaults
	// (F-ceb4f7ddd8).
	plat.mu.Lock()
	plat.failSelfConfig = true
	plat.mu.Unlock()
	plat.Advance(31 * time.Second)
	second := app.loadConfig(ctx)
	if !second.ForbidDirectSend {
		t.Fatal("config fetch failure must keep the last good config (ForbidDirectSend)")
	}

	// Recover the endpoint with an explicitly empty config: defaults become
	// legitimate because the host answered that no config is set.
	plat.mu.Lock()
	plat.failSelfConfig = false
	plat.adminCfg = AdminConfig{}
	plat.mu.Unlock()
	plat.Advance(31 * time.Second)
	third := app.loadConfig(ctx)
	if third.ForbidDirectSend {
		t.Fatal("an explicit empty config must reset to defaults")
	}
}

func TestPurgeAllDataOverHundredMailboxes(t *testing.T) {
	plat := newMockPlatform()
	app, err := NewWASMPlugin(plat)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	const totalMailboxes = 135
	for id := int64(1); id <= totalMailboxes; id++ {
		if err := plat.KVPut(ctx, fmt.Sprintf("mcp:active_mb:%d", id), []byte("1"), 0); err != nil {
			t.Fatal(err)
		}
		if err := plat.KVPut(ctx, fmt.Sprintf("mcp:sess:s-%d", id), []byte("{}"), 0); err != nil {
			t.Fatal(err)
		}
		if err := plat.KVPut(ctx, fmt.Sprintf("mcp:policy:%d", id), []byte("{}"), 0); err != nil {
			t.Fatal(err)
		}
		// Seed confirmation & call_history records across both early and >100 mailboxes.
		if id == 1 || id == 50 || id == 100 || id == 120 || id == totalMailboxes {
			cc := callContext{mailboxID: id, authType: "oauth", source: "mcp", useAppInitiated: true, bypassScopes: true}
			var out any
			if err := app.callHost(ctx, cc, CapCollections, "insert", map[string]any{
				"collection": collectionConfirmations,
				"data": map[string]any{
					"confirmation_id": fmt.Sprintf("c-%d", id),
					"tool_name":       "mail.send_message",
					"risk":            "destructive",
					"args_sha256":     "deadbeef",
					"status":          "pending",
					"auth_type":       "oauth",
					"created_at":      "2026-12-16T00:00:00Z",
					"expires_at":      "2026-12-16T01:00:00Z",
				},
			}, &out); err != nil {
				t.Fatalf("seed confirmation for mailbox %d: %v", id, err)
			}
			if err := app.callHost(ctx, cc, CapCollections, "insert", map[string]any{
				"collection": collectionCallHistory,
				"data": map[string]any{
					"ts":         "2026-12-16T00:00:00Z",
					"tool_name":  "mail.list_folders",
					"kind":       "tool",
					"risk":       "read",
					"status":     "ok",
					"latency_ms": 5,
					"auth_type":  "oauth",
					"source":     "mcp",
				},
			}, &out); err != nil {
				t.Fatalf("seed call_history for mailbox %d: %v", id, err)
			}
		}
	}

	if err := app.purgeAllData(ctx); err != nil {
		t.Fatalf("purgeAllData returned unexpected error: %v", err)
	}

	plat.mu.Lock()
	defer plat.mu.Unlock()
	if len(plat.kv) != 0 {
		t.Fatalf("expected all KV keys purged, %d remaining", len(plat.kv))
	}
	if got := len(plat.cols[collectionConfirmations]); got != 0 {
		t.Fatalf("expected all confirmations purged, %d remaining", got)
	}
	if got := len(plat.cols[collectionCallHistory]); got != 0 {
		t.Fatalf("expected all call_history purged, %d remaining", got)
	}
}

type failingDeleteKVPlatform struct {
	*mockPlatform
	listCalls int
}

func (f *failingDeleteKVPlatform) KVList(ctx context.Context, prefix string, limit int) ([]string, error) {
	f.mu.Lock()
	f.listCalls++
	f.mu.Unlock()
	return f.mockPlatform.KVList(ctx, prefix, limit)
}

func (f *failingDeleteKVPlatform) KVDelete(_ context.Context, _ string) error {
	return errors.New("kv delete failed")
}

func TestPurgeAllDataBreaksOnKVDeleteError(t *testing.T) {
	plat := &failingDeleteKVPlatform{mockPlatform: newMockPlatform()}
	app, err := NewWASMPlugin(plat)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// Seed >= 100 keys in both mcp:active_mb: and mcp:sess: so an unguarded
	// loop would spin forever when KVDelete fails.
	for i := 1; i <= 110; i++ {
		if err := plat.KVPut(ctx, fmt.Sprintf("mcp:active_mb:%d", i), []byte("1"), 0); err != nil {
			t.Fatal(err)
		}
		if err := plat.KVPut(ctx, fmt.Sprintf("mcp:sess:s-%d", i), []byte("{}"), 0); err != nil {
			t.Fatal(err)
		}
	}

	err = app.purgeAllData(ctx)
	if err == nil {
		t.Fatal("expected purgeAllData to report KVDelete error")
	}
	// 1 list for mcp:active_mb: + 1 list per prefix in mcpKVPrefixes (6 prefixes) = 7 total.
	wantMaxLists := 1 + len(mcpKVPrefixes)
	if plat.listCalls != wantMaxLists {
		t.Fatalf("KVList called %d times, want %d (must break immediately when deletedCount == 0)", plat.listCalls, wantMaxLists)
	}
}
