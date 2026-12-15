package mcpapp

import (
	"context"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	collectionConfirmations = "confirmations"
	maxPendingConfirmations = 10

	ConfirmStatusPending  = "pending"
	ConfirmStatusApproved = "approved"
	ConfirmStatusDenied   = "denied"
	ConfirmStatusExecuted = "executed"
)

var (
	ErrConfirmationNotFound     = errors.New("CONFIRMATION_NOT_FOUND")
	ErrConfirmationNotApproved  = errors.New("CONFIRMATION_NOT_APPROVED")
	ErrConfirmationExpired      = errors.New("CONFIRMATION_EXPIRED")
	ErrConfirmationArgsMismatch = errors.New("CONFIRMATION_ARGS_MISMATCH")
	ErrConfirmationConflict     = errors.New("CONFIRMATION_CONFLICT")
	ErrConfirmationLimitReached = errors.New("CONFIRMATION_LIMIT_REACHED")
)

// ConfirmationData is the record payload stored in the `confirmations` collection.
type ConfirmationData struct {
	ConfirmationID string `json:"confirmation_id"`
	ToolName       string `json:"tool_name"`
	Risk           string `json:"risk"`
	ArgsSHA256     string `json:"args_sha256"`
	ArgsSummary    string `json:"args_summary,omitempty"`
	Status         string `json:"status"`
	AuthType       string `json:"auth_type"`
	CreatedAt      string `json:"created_at"`
	ExpiresAt      string `json:"expires_at"`
}

// ConfirmationItem is the frozen UI RPC view of a confirmation record.
type ConfirmationItem struct {
	ID          string `json:"id"`
	Version     int    `json:"version"`
	ToolName    string `json:"tool_name"`
	Risk        string `json:"risk"`
	ArgsSummary string `json:"args_summary"`
	AuthType    string `json:"auth_type"`
	Status      string `json:"status"`
	CreatedAt   string `json:"created_at"`
	ExpiresAt   string `json:"expires_at"`
}

type storedConfirmation struct {
	recordID string
	version  int
	data     ConfirmationData
}

func (s storedConfirmation) toItem() ConfirmationItem {
	return ConfirmationItem{
		ID:          s.data.ConfirmationID,
		Version:     s.version,
		ToolName:    s.data.ToolName,
		Risk:        s.data.Risk,
		ArgsSummary: s.data.ArgsSummary,
		AuthType:    s.data.AuthType,
		Status:      s.data.Status,
		CreatedAt:   s.data.CreatedAt,
		ExpiresAt:   s.data.ExpiresAt,
	}
}

func (p *WASMPlugin) nowUTC() time.Time {
	return time.Unix(p.plat.NowUnix(), 0).UTC()
}

func (p *WASMPlugin) newConfirmationID() string {
	b := p.plat.RandomBytes(16)
	if len(b) == 0 {
		return fmt.Sprintf("cfm_%d", p.plat.NowUnix())
	}
	return "cfm_" + hex.EncodeToString(b)
}

func (p *WASMPlugin) findConfirmation(ctx context.Context, cc callContext, confirmationID string) (*storedConfirmation, error) {
	confirmationID = strings.TrimSpace(confirmationID)
	if confirmationID == "" || len(confirmationID) > 128 {
		return nil, ErrConfirmationNotFound
	}
	val, _ := json.Marshal(confirmationID)
	var res CollectionQueryResult
	err := p.callHost(ctx, cc, CapCollections, "query", map[string]any{
		"collection": collectionConfirmations,
		"filter": []CollectionFilterSpec{
			{Field: "confirmation_id", Op: "eq", Value: val},
		},
		"limit": 1,
	}, &res)
	if err != nil {
		return nil, err
	}
	if len(res.Records) == 0 {
		return nil, ErrConfirmationNotFound
	}
	rec := res.Records[0]
	var data ConfirmationData
	if err := json.Unmarshal(rec.Data, &data); err != nil {
		return nil, ErrConfirmationNotFound
	}
	return &storedConfirmation{
		recordID: rec.ID,
		version:  rec.Version,
		data:     data,
	}, nil
}

func (p *WASMPlugin) listConfirmationsRaw(ctx context.Context, cc callContext, status string, limit int) ([]storedConfirmation, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	req := map[string]any{
		"collection": collectionConfirmations,
		"sort": []CollectionSortSpec{
			{Field: "_created_at", Dir: "desc"},
		},
		"limit": limit,
	}
	if status != "" {
		val, _ := json.Marshal(status)
		req["filter"] = []CollectionFilterSpec{
			{Field: "status", Op: "eq", Value: val},
		}
	}
	var res CollectionQueryResult
	if err := p.callHost(ctx, cc, CapCollections, "query", req, &res); err != nil {
		return nil, err
	}
	out := make([]storedConfirmation, 0, len(res.Records))
	for _, rec := range res.Records {
		var data ConfirmationData
		if err := json.Unmarshal(rec.Data, &data); err != nil {
			continue
		}
		out = append(out, storedConfirmation{
			recordID: rec.ID,
			version:  rec.Version,
			data:     data,
		})
	}
	return out, nil
}

// CreateConfirmation inserts a new pending confirmation record after verifying the
// per-mailbox pending cap (10). Expired pending records are lazily pruned first.
func (p *WASMPlugin) CreateConfirmation(ctx context.Context, cc callContext, cfg AdminConfig, toolName, risk string, args map[string]any) (ConfirmationItem, error) {
	now := p.nowUTC()
	existing, err := p.listConfirmationsRaw(ctx, cc, ConfirmStatusPending, 50)
	if err != nil {
		return ConfirmationItem{}, err
	}
	activePending := 0
	for _, c := range existing {
		exp, parseErr := time.Parse(time.RFC3339, c.data.ExpiresAt)
		if parseErr != nil || !now.Before(exp) {
			_ = p.deleteCollectionRecord(ctx, cc, collectionConfirmations, c.recordID, &c.version)
			continue
		}
		activePending++
	}
	if activePending >= maxPendingConfirmations {
		return ConfirmationItem{}, ErrConfirmationLimitReached
	}

	argsHash, err := CanonicalArgsSHA256(args)
	if err != nil {
		return ConfirmationItem{}, err
	}
	ttlMin := cfg.Normalized().ConfirmTTLMinutes
	authType := cc.authType
	if authType != "oauth" && authType != "pat" && authType != "tester" {
		authType = "oauth"
	}
	if risk != RiskRead && risk != RiskWrite && risk != RiskDestructive {
		risk = RiskDestructive
	}
	data := ConfirmationData{
		ConfirmationID: p.newConfirmationID(),
		ToolName:       toolName,
		Risk:           risk,
		ArgsSHA256:     argsHash,
		ArgsSummary:    BuildRedactedSummary(toolName, args),
		Status:         ConfirmStatusPending,
		AuthType:       authType,
		CreatedAt:      now.Format(time.RFC3339),
		ExpiresAt:      now.Add(time.Duration(ttlMin) * time.Minute).Format(time.RFC3339),
	}
	rawData, err := json.Marshal(data)
	if err != nil {
		return ConfirmationItem{}, err
	}
	var rec CollectionRecord
	err = p.callHost(ctx, cc, CapCollections, "insert", map[string]any{
		"collection": collectionConfirmations,
		"data":       json.RawMessage(rawData),
		"visibility": "owner",
	}, &rec)
	if err != nil {
		return ConfirmationItem{}, err
	}
	// Track mailbox ID in KV so on_tick can run periodic cleanup across active mailboxes.
	p.trackActiveMailbox(ctx, cc.mailboxID)
	return storedConfirmation{recordID: rec.ID, version: rec.Version, data: data}.toItem(), nil
}

// ConsumeApprovedConfirmation verifies confirmationID against toolName and args,
// and atomically transitions approved -> executed using IfVersion CAS while scrubbing args_summary.
func (p *WASMPlugin) ConsumeApprovedConfirmation(ctx context.Context, cc callContext, confirmationID, toolName string, args map[string]any) error {
	sc, err := p.findConfirmation(ctx, cc, confirmationID)
	if err != nil {
		return err
	}
	now := p.nowUTC()
	exp, parseErr := time.Parse(time.RFC3339, sc.data.ExpiresAt)
	if parseErr != nil || !now.Before(exp) {
		_ = p.deleteCollectionRecord(ctx, cc, collectionConfirmations, sc.recordID, &sc.version)
		return ErrConfirmationExpired
	}
	if sc.data.Status != ConfirmStatusApproved {
		return ErrConfirmationNotApproved
	}
	if sc.data.ToolName != toolName {
		return ErrConfirmationArgsMismatch
	}
	argsHash, err := CanonicalArgsSHA256(args)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare([]byte(sc.data.ArgsSHA256), []byte(argsHash)) != 1 {
		return ErrConfirmationArgsMismatch
	}

	next := sc.data
	next.Status = ConfirmStatusExecuted
	next.ArgsSummary = ""
	rawData, err := json.Marshal(next)
	if err != nil {
		return err
	}
	v := sc.version
	var updated CollectionRecord
	err = p.callHost(ctx, cc, CapCollections, "update", map[string]any{
		"collection": collectionConfirmations,
		"id":         sc.recordID,
		"data":       json.RawMessage(rawData),
		"if_version": &v,
	}, &updated)
	if err != nil {
		if HostCallErrorCode(err) == "COLLECTION_VERSION_CONFLICT" {
			return ErrConfirmationConflict
		}
		return err
	}
	return nil
}

// DecideConfirmation approves or denies a pending confirmation from the browser RPC bridge
// using optimistic concurrency (IfVersion CAS).
func (p *WASMPlugin) DecideConfirmation(ctx context.Context, cc callContext, confirmationID string, version int, approve bool) (ConfirmationItem, error) {
	sc, err := p.findConfirmation(ctx, cc, confirmationID)
	if err != nil {
		return ConfirmationItem{}, err
	}
	if version > 0 && sc.version != version {
		return ConfirmationItem{}, ErrConfirmationConflict
	}
	now := p.nowUTC()
	exp, parseErr := time.Parse(time.RFC3339, sc.data.ExpiresAt)
	if parseErr != nil || !now.Before(exp) {
		_ = p.deleteCollectionRecord(ctx, cc, collectionConfirmations, sc.recordID, &sc.version)
		return ConfirmationItem{}, ErrConfirmationExpired
	}
	if sc.data.Status != ConfirmStatusPending {
		return ConfirmationItem{}, ErrConfirmationConflict
	}
	next := sc.data
	if approve {
		next.Status = ConfirmStatusApproved
	} else {
		next.Status = ConfirmStatusDenied
		next.ArgsSummary = ""
	}
	rawData, err := json.Marshal(next)
	if err != nil {
		return ConfirmationItem{}, err
	}
	v := sc.version
	var updated CollectionRecord
	err = p.callHost(ctx, cc, CapCollections, "update", map[string]any{
		"collection": collectionConfirmations,
		"id":         sc.recordID,
		"data":       json.RawMessage(rawData),
		"if_version": &v,
	}, &updated)
	if err != nil {
		if HostCallErrorCode(err) == "COLLECTION_VERSION_CONFLICT" {
			return ConfirmationItem{}, ErrConfirmationConflict
		}
		return ConfirmationItem{}, err
	}
	return storedConfirmation{recordID: updated.ID, version: updated.Version, data: next}.toItem(), nil
}

// ListConfirmationsForUI lists active confirmations for the browser UI and lazily cleans up expired ones.
func (p *WASMPlugin) ListConfirmationsForUI(ctx context.Context, cc callContext) ([]ConfirmationItem, int, error) {
	all, err := p.listConfirmationsRaw(ctx, cc, "", 100)
	if err != nil {
		return nil, 0, err
	}
	now := p.nowUTC()
	items := make([]ConfirmationItem, 0, len(all))
	pendingCount := 0
	for _, c := range all {
		exp, parseErr := time.Parse(time.RFC3339, c.data.ExpiresAt)
		expired := parseErr != nil || !now.Before(exp)
		if expired || c.data.Status == ConfirmStatusExecuted || c.data.Status == ConfirmStatusDenied {
			if expired {
				_ = p.deleteCollectionRecord(ctx, cc, collectionConfirmations, c.recordID, &c.version)
				continue
			}
		}
		if c.data.Status == ConfirmStatusPending {
			pendingCount++
		}
		items = append(items, c.toItem())
	}
	return items, pendingCount, nil
}

// CleanupConfirmations deletes expired, denied, or executed confirmation rows for a mailbox.
func (p *WASMPlugin) CleanupConfirmations(ctx context.Context, cc callContext) int {
	all, err := p.listConfirmationsRaw(ctx, cc, "", 200)
	if err != nil {
		return 0
	}
	now := p.nowUTC()
	deleted := 0
	for _, c := range all {
		exp, parseErr := time.Parse(time.RFC3339, c.data.ExpiresAt)
		expired := parseErr != nil || !now.Before(exp)
		if expired || c.data.Status == ConfirmStatusExecuted || c.data.Status == ConfirmStatusDenied {
			v := c.version
			if p.deleteCollectionRecord(ctx, cc, collectionConfirmations, c.recordID, &v) == nil {
				deleted++
			}
		}
	}
	return deleted
}

func (p *WASMPlugin) deleteCollectionRecord(ctx context.Context, cc callContext, collection, recordID string, ifVersion *int) error {
	req := map[string]any{
		"collection": collection,
		"id":         recordID,
	}
	if ifVersion != nil {
		req["if_version"] = ifVersion
	}
	return p.callHost(ctx, cc, CapCollections, "delete", req, nil)
}

func activeMailboxKVKey(mailboxID int64) string {
	return fmt.Sprintf("mcp:active_mb:%d", mailboxID)
}

func (p *WASMPlugin) trackActiveMailbox(ctx context.Context, mailboxID int64) {
	if mailboxID <= 0 {
		return
	}
	_ = p.plat.KVPut(ctx, activeMailboxKVKey(mailboxID), []byte("1"), 86400*7)
}
