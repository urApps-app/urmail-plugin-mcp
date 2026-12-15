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
	pluginVersion = "1.0.1"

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
	resp, err := p.plat.HostAPICall(ctx, HostAPICallRequest{
		Method: http.MethodGet,
		Path:   "/api/plugin/v1/self/config",
	})
	if err == nil && resp.Error == "" && resp.Status >= 200 && resp.Status < 300 && resp.BodyB64 != "" {
		if raw, decErr := base64.StdEncoding.DecodeString(resp.BodyB64); decErr == nil {
			var env struct {
				Config json.RawMessage `json:"config"`
			}
			if json.Unmarshal(raw, &env) == nil && len(env.Config) > 0 {
				var parsed AdminConfig
				if json.Unmarshal(env.Config, &parsed) == nil {
					cfg = parsed.Normalized()
				}
			}
		}
	}

	p.mu.Lock()
	p.cfg = cfg.Normalized()
	p.cfgLoaded = true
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

// OnDeactivate resets cached state on plugin deactivation.
func (p *WASMPlugin) OnDeactivate(_ context.Context) {
	p.InvalidateConfig()
	p.plat.Log("info", "urmail-mcp deactivated", nil)
}

// OnTick performs periodic cleanup of expired confirmations and excess call history
// for mailboxes that have used MCP recently.
func (p *WASMPlugin) OnTick(ctx context.Context, req TickRequest) error {
	if req.TickName != "" && req.TickName != "cleanup_mcp_state" {
		return nil
	}
	cfg := p.loadConfig(ctx)
	keys, err := p.plat.KVList(ctx, "mcp:active_mb:", 200)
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
	}
	return nil
}

func (p *WASMPlugin) logPanic(op string) {
	defer func() { _ = recover() }()
	p.plat.Log("error", "urmail-mcp recovered from panic", map[string]any{"op": op})
}
