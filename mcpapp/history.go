package mcpapp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const collectionCallHistory = "call_history"

// HistoryEntryData is strictly metadata-only — NEVER store message/event/note bodies,
// recipient addresses, tokens, or raw tool arguments.
type HistoryEntryData struct {
	TS        string `json:"ts"`
	ToolName  string `json:"tool_name"`
	Kind      string `json:"kind"`   // "tool" | "resource" | "prompt"
	Risk      string `json:"risk"`   // "read" | "write" | "destructive"
	Status    string `json:"status"` // "ok" | "error" | "denied" | "confirmation_required" | "rate_limited"
	LatencyMS int64  `json:"latency_ms"`
	AuthType  string `json:"auth_type"` // "oauth" | "pat" | "tester"
	Source    string `json:"source"`    // "mcp" | "tester"
	ErrorCode string `json:"error_code,omitempty"`
}

// HistoryItem is the frozen UI RPC representation of one call_history entry.
type HistoryItem struct {
	ID        string `json:"id"`
	TS        string `json:"ts"`
	ToolName  string `json:"tool_name"`
	Kind      string `json:"kind"`
	Risk      string `json:"risk"`
	Status    string `json:"status"`
	LatencyMS int64  `json:"latency_ms"`
	AuthType  string `json:"auth_type"`
	Source    string `json:"source"`
	ErrorCode string `json:"error_code,omitempty"`
}

func sanitizeMetadataToken(s string, maxLen int) string {
	s = strings.TrimSpace(s)
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') ||
			r == '.' || r == '_' || r == '-' || r == ':' || r == '/' {
			if b.Len() >= maxLen {
				break
			}
			b.WriteRune(r)
		}
	}
	return b.String()
}

// RecordHistory writes a strictly metadata-only entry into the call_history collection.
func (p *WASMPlugin) RecordHistory(ctx context.Context, cc callContext, entry HistoryEntryData) {
	if cc.mailboxID <= 0 {
		return
	}
	if entry.TS == "" {
		entry.TS = p.nowUTC().Format(time.RFC3339)
	}
	entry.ToolName = sanitizeMetadataToken(entry.ToolName, 160)
	if entry.ToolName == "" {
		entry.ToolName = "unknown"
	}
	switch entry.Kind {
	case "tool", "resource", "prompt":
	default:
		entry.Kind = "tool"
	}
	switch entry.Risk {
	case RiskRead, RiskWrite, RiskDestructive:
	default:
		entry.Risk = RiskRead
	}
	if entry.Status == "confirm_required" {
		entry.Status = "confirmation_required"
	}
	switch entry.Status {
	case "ok", "error", "denied", "confirmation_required", "rate_limited":
	default:
		entry.Status = "error"
	}
	if entry.LatencyMS < 0 {
		entry.LatencyMS = 0
	} else if entry.LatencyMS > 3600000 {
		entry.LatencyMS = 3600000
	}
	switch entry.AuthType {
	case "oauth", "pat", "tester":
	default:
		entry.AuthType = "oauth"
	}
	switch entry.Source {
	case "mcp", "tester":
	default:
		entry.Source = "mcp"
	}
	entry.ErrorCode = sanitizeMetadataToken(entry.ErrorCode, 128)

	raw, err := json.Marshal(entry)
	if err != nil {
		return
	}
	_ = p.callHost(ctx, cc, CapCollections, "insert", map[string]any{
		"collection": collectionCallHistory,
		"data":       json.RawMessage(raw),
		"visibility": "owner",
	}, nil)
	p.trackActiveMailbox(ctx, cc.mailboxID)
}

// ListHistory queries the call_history collection with optional status/tool filters and offset/limit pagination.
func (p *WASMPlugin) ListHistory(ctx context.Context, cc callContext, limit, offset int, statusFilter, toolFilter string) ([]HistoryItem, int, error) {
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	if offset < 0 {
		offset = 0
	}

	var filters []CollectionFilterSpec
	if s := strings.TrimSpace(statusFilter); s != "" {
		if s == "confirm_required" {
			s = "confirmation_required"
		}
		v, _ := json.Marshal(s)
		filters = append(filters, CollectionFilterSpec{Field: "status", Op: "eq", Value: v})
	}
	if t := strings.TrimSpace(toolFilter); t != "" {
		v, _ := json.Marshal(t)
		filters = append(filters, CollectionFilterSpec{Field: "tool_name", Op: "eq", Value: v})
	}

	// Count total matching entries.
	countReq := map[string]any{"collection": collectionCallHistory}
	if len(filters) > 0 {
		countReq["filter"] = filters
	}
	var countResp struct {
		Count int `json:"count"`
	}
	_ = p.callHost(ctx, cc, CapCollections, "count", countReq, &countResp)

	// Fetch enough pages to satisfy offset + limit (bounded by max history cap).
	need := offset + limit
	if need > 2000 {
		need = 2000
	}
	var collected []HistoryItem
	cursor := ""
	for len(collected) < need {
		pageLimit := min(200, need-len(collected))
		req := map[string]any{
			"collection": collectionCallHistory,
			"sort": []CollectionSortSpec{
				{Field: "ts", Dir: "desc"},
			},
			"limit": pageLimit,
		}
		if len(filters) > 0 {
			req["filter"] = filters
		}
		if cursor != "" {
			req["cursor"] = cursor
		}
		var res CollectionQueryResult
		if err := p.callHost(ctx, cc, CapCollections, "query", req, &res); err != nil {
			return nil, 0, err
		}
		for _, rec := range res.Records {
			var d HistoryEntryData
			if err := json.Unmarshal(rec.Data, &d); err != nil {
				continue
			}
			collected = append(collected, HistoryItem{
				ID:        rec.ID,
				TS:        d.TS,
				ToolName:  d.ToolName,
				Kind:      d.Kind,
				Risk:      d.Risk,
				Status:    d.Status,
				LatencyMS: d.LatencyMS,
				AuthType:  d.AuthType,
				Source:    d.Source,
				ErrorCode: d.ErrorCode,
			})
		}
		if res.NextCursor == "" || len(res.Records) == 0 {
			break
		}
		cursor = res.NextCursor
	}

	total := countResp.Count
	if total < len(collected) {
		total = len(collected)
	}
	if offset >= len(collected) {
		return []HistoryItem{}, total, nil
	}
	end := min(len(collected), offset+limit)
	return collected[offset:end], total, nil
}

// A snapshot contains only stable record IDs and optimistic versions.
// It never includes an invocation payload and never spans mailboxes.
type historySnapshot map[string]int

func (p *WASMPlugin) historySnapshot(ctx context.Context, cc callContext) (historySnapshot, error) {
	ids := historySnapshot{}
	cursor := ""
	for {
		req := map[string]any{"collection": collectionCallHistory, "limit": 200}
		if cursor != "" {
			req["cursor"] = cursor
		}
		var res CollectionQueryResult
		if err := p.callHost(ctx, cc, CapCollections, "query", req, &res); err != nil {
			return nil, err
		}
		before := len(ids)
		for _, rec := range res.Records {
			if rec.ID == "" || rec.Version <= 0 || rec.OwnerMailboxID != cc.mailboxID {
				return nil, errors.New("invalid history record")
			}
			ids[rec.ID] = rec.Version
		}
		if res.NextCursor == "" {
			return ids, nil
		}
		if res.NextCursor == cursor || before == len(ids) || len(ids) > 10000 {
			return nil, errors.New("history snapshot incomplete")
		}
		cursor = res.NextCursor
	}
}

func (p *WASMPlugin) clearSnapshot(ctx context.Context, cc callContext, ids historySnapshot) (int, int, int, error) {
	current, err := p.historySnapshot(ctx, cc)
	if err != nil {
		return 0, len(ids), 0, err
	}
	attempts, deleted := 0, 0
	rejected := map[string]bool{}
	for id, version := range ids {
		actual, found := current[id]
		if !found {
			deleted++
			continue
		}
		if actual != version {
			rejected[id] = true
			continue
		}
		if attempts >= 200 {
			continue
		}
		attempts++
		if err := p.deleteCollectionRecord(ctx, cc, collectionCallHistory, id, &version); err == nil {
			deleted++
		} else {
			rejected[id] = true
		}
	}
	remaining, err := p.historySnapshot(ctx, cc)
	if err != nil {
		return deleted, len(ids) - deleted, len(rejected), err
	}
	left, failed := 0, 0
	for id := range ids {
		if _, found := remaining[id]; found {
			left++
			if rejected[id] {
				failed++
			}
		}
	}
	if left > 0 {
		return len(ids) - left, left, failed, fmt.Errorf("history clear incomplete: %d remaining", left)
	}
	return len(ids), 0, 0, nil
}

// ClearHistory is the one-shot compatibility entry point.
func (p *WASMPlugin) ClearHistory(ctx context.Context, cc callContext) (int, error) {
	ids, err := p.historySnapshot(ctx, cc)
	if err != nil {
		return 0, err
	}
	n, _, _, err := p.clearSnapshot(ctx, cc, ids)
	return n, err
}

// PruneHistory enforces history_max_per_mailbox by deleting the oldest entries beyond the cap.
func (p *WASMPlugin) PruneHistory(ctx context.Context, cc callContext, maxEntries int) int {
	if maxEntries <= 0 {
		maxEntries = 200
	}
	var allIDs []string
	cursor := ""
	for len(allIDs) < maxEntries+200 {
		req := map[string]any{
			"collection": collectionCallHistory,
			"sort": []CollectionSortSpec{
				{Field: "ts", Dir: "desc"},
			},
			"limit": 200,
		}
		if cursor != "" {
			req["cursor"] = cursor
		}
		var res CollectionQueryResult
		if err := p.callHost(ctx, cc, CapCollections, "query", req, &res); err != nil {
			break
		}
		for _, rec := range res.Records {
			allIDs = append(allIDs, rec.ID)
		}
		if res.NextCursor == "" || len(res.Records) == 0 {
			break
		}
		cursor = res.NextCursor
	}
	if len(allIDs) <= maxEntries {
		return 0
	}
	deleted := 0
	for _, id := range allIDs[maxEntries:] {
		if p.deleteCollectionRecord(ctx, cc, collectionCallHistory, id, nil) == nil {
			deleted++
		}
	}
	return deleted
}
