package mcpapp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
)

type deleteFails struct{ *mockPlatform }

func (m *deleteFails) HostCallForMailbox(ctx context.Context, id int64, cap, op string, payload, out any) error {
	if op == "delete" {
		return errors.New("failed delete")
	}
	return m.mockPlatform.HostCallForMailbox(ctx, id, cap, op, payload, out)
}
func TestClearHistoryReportsRejectedDeletes(t *testing.T) {
	ctx := context.Background()
	plat := &deleteFails{newMockPlatform()}
	p := &WASMPlugin{plat: plat}
	cc := callContext{mailboxID: 42, useAppInitiated: true}
	p.RecordHistory(ctx, cc, HistoryEntryData{ToolName: "test"})
	n, err := p.ClearHistory(ctx, cc)
	t.Logf("deleted=%d err=%v remaining=%d", n, err, len(plat.cols[collectionCallHistory]))
	if err == nil {
		t.Error("expected a partial failure")
	}
}

func TestClearSnapshotPreservesNewRecords(t *testing.T) {
	ctx := context.Background()
	plat := newMockPlatform()
	p := &WASMPlugin{plat: plat}
	cc := callContext{mailboxID: 42, useAppInitiated: true}
	p.RecordHistory(ctx, cc, HistoryEntryData{ToolName: "old"})
	snapshot, err := p.historySnapshot(ctx, cc)
	if err != nil {
		t.Fatal(err)
	}
	p.RecordHistory(ctx, cc, HistoryEntryData{ToolName: "new"})
	for i := 0; i < 2; i++ {
		n, left, _, err := p.clearSnapshot(ctx, cc, snapshot)
		if err != nil || n != 1 || left != 0 || len(plat.cols[collectionCallHistory]) != 1 {
			t.Fatalf("n=%d left=%d err=%v", n, left, err)
		}
	}
}

func TestMailboxClearContinuationBoundToFrozenIDsAndVersions(t *testing.T) {
	ctx := context.Background()
	plat := newMockPlatform()
	p := &WASMPlugin{plat: plat}
	cc := callContext{mailboxID: 42, useAppInitiated: true}
	for range 205 {
		p.RecordHistory(ctx, cc, HistoryEntryData{ToolName: "target"})
	}
	type progress struct {
		Snapshot                          string
		Count, Deleted, Remaining, Failed int
	}
	call := func(owner int64, key string, prepare bool, status int) progress {
		t.Helper()
		resp := p.rpcDeleteHistory(ctx, callContext{mailboxID: owner, useAppInitiated: true}, key, prepare)
		data, _ := base64.StdEncoding.DecodeString(resp.BodyB64)
		var out progress
		if resp.Status != status || json.Unmarshal(data, &out) != nil {
			t.Fatalf("got %d: %s", resp.Status, data)
		}
		return out
	}
	start := call(42, "", true, 200)
	if start.Count != 205 || start.Snapshot == "" {
		t.Fatalf("unbounded page: %+v", start)
	}
	call(41, start.Snapshot, false, 409)
	p.RecordHistory(ctx, cc, HistoryEntryData{ToolName: "kept"})
	first := call(42, start.Snapshot, false, 503)
	if first.Deleted != 200 || first.Remaining != 5 || first.Failed != 0 {
		t.Fatalf("first: %+v", first)
	}
	if paused := call(42, start.Snapshot, true, 200); paused.Deleted != 200 || paused.Remaining != 5 {
		t.Fatalf("progress: %+v", paused)
	}
	for range 2 {
		if final := call(42, start.Snapshot, false, 200); final.Deleted != 205 || final.Remaining != 0 || len(plat.cols[collectionCallHistory]) != 1 {
			t.Fatalf("retry: %+v", final)
		}
	}
	newScope := call(42, "", true, 200)
	for key, r := range plat.cols[collectionCallHistory] {
		r.Version++
		plat.cols[collectionCallHistory][key] = r
	}
	if changed := call(42, newScope.Snapshot, false, 503); changed.Failed != 1 || changed.Remaining != 1 {
		t.Fatalf("changed version: %+v", changed)
	}
}
