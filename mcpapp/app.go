package mcpapp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"sync"
)

const (
	pluginID      = "urmail-mcp"
	pluginVersion = "1.3.2"

	maxHTTPBodyB64 = 2 << 20 // 2 MiB base64 cap for iframe RPC
)

// WASMPlugin is the root application controller for urmail-mcp.
type WASMPlugin struct {
	plat Platform

	mu         sync.Mutex
	cfg        AdminConfig
	cfgLoaded  bool
	cfgAtUnix  int64
	siteURL    string
	siteLoaded bool
}

// NewWASMPlugin constructs a WASMPlugin bound to plat.
func NewWASMPlugin(plat Platform) (*WASMPlugin, error) {
	if plat == nil {
		return nil, errors.New("mcpapp: nil platform")
	}
	return &WASMPlugin{plat: plat}, nil
}

// InvalidateConfig clears cached admin config and site metadata.
func (p *WASMPlugin) InvalidateConfig() {
	p.mu.Lock()
	p.cfgLoaded = false
	p.siteLoaded = false
	p.mu.Unlock()
}

func (p *WASMPlugin) loadConfig(ctx context.Context) AdminConfig {
	now := p.plat.NowUnix()
	p.mu.Lock()
	if p.cfgLoaded && (now-p.cfgAtUnix) < 30 {
		cfg := p.cfg
		p.mu.Unlock()
		return cfg
	}
	p.mu.Unlock()

	cfg := defaultAdminConfig()
	loaded := false
	fetchOK := false
	resp, err := p.plat.HostAPICall(ctx, HostAPICallRequest{
		Method: http.MethodGet,
		Path:   "/api/plugin/v1/self/config",
	})
	if err == nil && resp.Error == "" && resp.Status >= 200 && resp.Status < 300 && resp.BodyB64 != "" {
		if raw, decErr := base64.StdEncoding.DecodeString(resp.BodyB64); decErr == nil {
			var env struct {
				Config json.RawMessage `json:"config"`
			}
			// A 2xx answer means the host spoke: an empty config genuinely
			// means "no config is set" and defaults are legitimate.
			if json.Unmarshal(raw, &env) == nil {
				fetchOK = true
				if len(env.Config) > 0 {
					var parsed AdminConfig
					if json.Unmarshal(env.Config, &parsed) == nil {
						cfg = parsed.Normalized()
						loaded = true
					}
				}
			}
		}
	}

	p.mu.Lock()
	// A failed config fetch must not overwrite the last known-good config
	// with permissive defaults (F-ceb4f7ddd8). Keep the previous config when
	// one was loaded; only use defaults when the host answered successfully
	// (including an explicit "no config is set" answer).
	if !fetchOK && !loaded && p.cfgLoaded {
		cfg = p.cfg
	} else {
		p.cfg = cfg.Normalized()
		p.cfgLoaded = true
	}
	p.cfgAtUnix = now
	p.mu.Unlock()
	return cfg.Normalized()
}

func (p *WASMPlugin) loadSiteBaseURL(ctx context.Context) string {
	p.mu.Lock()
	if p.siteLoaded && p.siteURL != "" {
		u := p.siteURL
		p.mu.Unlock()
		return u
	}
	p.mu.Unlock()

	resp, err := p.plat.HostAPICall(ctx, HostAPICallRequest{
		Method: http.MethodGet,
		Path:   "/api/plugin/v1/self/site",
	})
	siteURL := ""
	if err == nil && resp.Error == "" && resp.Status >= 200 && resp.Status < 300 && resp.BodyB64 != "" {
		if raw, decErr := base64.StdEncoding.DecodeString(resp.BodyB64); decErr == nil {
			var site struct {
				BaseURL    string `json:"base_url"`
				SiteURL    string `json:"site_url"`
				PublicURL  string `json:"public_url"`
				PrimaryURL string `json:"primary_url"`
			}
			if json.Unmarshal(raw, &site) == nil {
				for _, cand := range []string{site.BaseURL, site.SiteURL, site.PublicURL, site.PrimaryURL} {
					if s := strings.TrimRight(strings.TrimSpace(cand), "/"); s != "" {
						siteURL = s
						break
					}
				}
			}
		}
	}
	if siteURL != "" {
		p.mu.Lock()
		p.siteURL = siteURL
		p.siteLoaded = true
		p.mu.Unlock()
	}
	return siteURL
}

// OnActivate resets cached state on plugin activation.
func (p *WASMPlugin) OnActivate(_ context.Context) {
	p.InvalidateConfig()
	p.plat.Log("info", "urmail-mcp activated", nil)
}

// mcpKVPrefixes enumerates every KV namespace the plugin writes.
var mcpKVPrefixes = []string{"mcp:clear:", "mcp:maintenance:", "mcp:sess:", "mcp:csrf:", "mcp:policy:", "mcp:rl_min:", "mcp:rl_send:", "mcp:active_mb:"}

// OnDeactivate resets cached state on plugin deactivation. With purge set the
// host asked the plugin to erase stored data: every KV namespace is drained
// and the confirmations and call_history collections are deleted for each
// tracked mailbox before returning (X-bb0432a3e1).
func (p *WASMPlugin) OnDeactivate(ctx context.Context, purge bool) {
	p.InvalidateConfig()
	if purge {
		if err := p.purgeAllData(ctx); err != nil {
			p.plat.Log("warn", "urmail-mcp purge_data incomplete", map[string]any{"error": err.Error()})
		}
	}
	p.plat.Log("info", "urmail-mcp deactivated", nil)
}

// purgeAllData enumerates and deletes every plugin KV key and every
// confirmation/call_history collection record for the tracked mailboxes.
func (p *WASMPlugin) purgeAllData(ctx context.Context) error {
	const listLimit = 100
	var firstErr error

	// Active mailboxes must be read before their tracking keys are deleted.
	// Delete each tracking key as it is collected so paginated KVList drains
	// cleanly when >= listLimit mailboxes exist.
	var mailboxIDs []int64
	seenMailbox := make(map[int64]struct{})
	for {
		keys, err := p.plat.KVList(ctx, "mcp:active_mb:", listLimit)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			break
		}
		deletedCount := 0
		for _, k := range keys {
			if id, parseErr := strconv.ParseInt(strings.TrimPrefix(k, "mcp:active_mb:"), 10, 64); parseErr == nil && id > 0 {
				if _, seen := seenMailbox[id]; !seen {
					seenMailbox[id] = struct{}{}
					mailboxIDs = append(mailboxIDs, id)
				}
			}
			if err := p.plat.KVDelete(ctx, k); err != nil {
				if firstErr == nil {
					firstErr = err
				}
			} else {
				deletedCount++
			}
		}
		if len(keys) < listLimit || deletedCount == 0 {
			break
		}
	}

	for _, prefix := range mcpKVPrefixes {
		for {
			keys, err := p.plat.KVList(ctx, prefix, listLimit)
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				break
			}
			deletedCount := 0
			for _, k := range keys {
				if err := p.plat.KVDelete(ctx, k); err != nil {
					if firstErr == nil {
						firstErr = err
					}
				} else {
					deletedCount++
				}
			}
			if len(keys) < listLimit || deletedCount == 0 {
				break
			}
		}
	}

	// Confirmations and call history live in host collections scoped to the
	// owning mailbox; delete them through app-initiated host calls.
	for _, id := range mailboxIDs {
		cc := callContext{mailboxID: id, authType: "oauth", source: "mcp", useAppInitiated: true, bypassScopes: true}
		if err := p.purgeMailboxCollections(ctx, cc); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (p *WASMPlugin) purgeMailboxCollections(ctx context.Context, cc callContext) error {
	var firstErr error
	// All pending/approved confirmations for this mailbox.
	if all, err := p.listConfirmationsRaw(ctx, cc, "", 200); err == nil {
		for _, c := range all {
			v := c.version
			if err := p.deleteCollectionRecord(ctx, cc, collectionConfirmations, c.recordID, &v); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	} else if firstErr == nil {
		firstErr = err
	}
	// Call history, in batches until drained.
	for range 50 {
		var res CollectionQueryResult
		err := p.callHost(ctx, cc, CapCollections, "query", map[string]any{
			"collection": collectionCallHistory,
			"limit":      200,
		}, &res)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			break
		}
		if len(res.Records) == 0 {
			break
		}
		for _, rec := range res.Records {
			if err := p.deleteCollectionRecord(ctx, cc, collectionCallHistory, rec.ID, nil); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		if len(res.Records) < 200 {
			break
		}
	}
	return firstErr
}

// OnTick performs periodic cleanup of expired confirmations and excess call history
// for mailboxes that have used MCP recently.
func (p *WASMPlugin) OnTick(ctx context.Context, req TickRequest) error {
	if req.TickName != "" && req.TickName != "cleanup_mcp_state" {
		return nil
	}
	cfg := p.loadConfig(ctx)
	const cursorKey = "mcp:maintenance:active"
	raw, _, err := p.plat.KVGet(ctx, cursorKey)
	if err != nil {
		return err
	}
	var keys []string
	var next string
	if pager, ok := p.plat.(interface {
		KVPage(context.Context, string, string, int) ([]string, string, error)
	}); ok {
		keys, next, err = pager.KVPage(ctx, "mcp:active_mb:", string(raw), 20)
	} else {
		keys, err = p.plat.KVList(ctx, "mcp:active_mb:", 200)
	}
	if err != nil {
		return err
	}
	for _, k := range keys {
		idStr := strings.TrimPrefix(k, "mcp:active_mb:")
		mbID, parseErr := strconv.ParseInt(idStr, 10, 64)
		if parseErr != nil || mbID <= 0 {
			continue
		}
		cc := callContext{
			mailboxID:       mbID,
			useAppInitiated: true,
			bypassScopes:    true,
		}
		p.CleanupConfirmations(ctx, cc)
		p.PruneHistory(ctx, cc, cfg.HistoryMaxPerMailbox)
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	if next == "" {
		return p.plat.KVDelete(ctx, cursorKey)
	}
	return p.plat.KVPut(ctx, cursorKey, []byte(next), 0)
}

func (p *WASMPlugin) logPanic(op string) {
	defer func() { _ = recover() }()
	p.plat.Log("error", "urmail-mcp recovered from panic", map[string]any{"op": op})
}
