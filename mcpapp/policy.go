package mcpapp

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

// Confirmation tiers ordered from least strict to most strict.
const (
	TierBalanced = "balanced"
	TierStrict   = "strict"
	TierReadOnly = "read_only"
)

// Risk levels matching MCP and mcp.tool@1 contracts.
const (
	RiskRead        = "read"
	RiskWrite       = "write"
	RiskDestructive = "destructive"
)

// DomainToggles represents per-domain enablement flags.
type DomainToggles struct {
	Mail     bool `json:"mail"`
	Calendar bool `json:"calendar"`
	Contacts bool `json:"contacts"`
	Tasks    bool `json:"tasks"`
	Notes    bool `json:"notes"`
	AppTools bool `json:"app_tools"`
}

func defaultDomainToggles() DomainToggles {
	return DomainToggles{
		Mail:     true,
		Calendar: true,
		Contacts: true,
		Tasks:    true,
		Notes:    true,
		AppTools: true,
	}
}

// Enabled reports whether a domain key is enabled.
func (d DomainToggles) Enabled(domain string) bool {
	switch domain {
	case "mail":
		return d.Mail
	case "calendar":
		return d.Calendar
	case "contacts", "directory":
		return d.Contacts
	case "tasks":
		return d.Tasks
	case "notes":
		return d.Notes
	case "app_tools":
		return d.AppTools
	default:
		return false
	}
}

// Intersect computes the logical AND of admin floor and member preferences.
func (d DomainToggles) Intersect(other DomainToggles) DomainToggles {
	return DomainToggles{
		Mail:     d.Mail && other.Mail,
		Calendar: d.Calendar && other.Calendar,
		Contacts: d.Contacts && other.Contacts,
		Tasks:    d.Tasks && other.Tasks,
		Notes:    d.Notes && other.Notes,
		AppTools: d.AppTools && other.AppTools,
	}
}

// AdminConfig matches manifest.json config_schema.
type AdminConfig struct {
	EnableMail            *bool  `json:"enable_mail,omitempty"`
	EnableCalendar        *bool  `json:"enable_calendar,omitempty"`
	EnableContacts        *bool  `json:"enable_contacts,omitempty"`
	EnableTasks           *bool  `json:"enable_tasks,omitempty"`
	EnableNotes           *bool  `json:"enable_notes,omitempty"`
	EnableAppTools        *bool  `json:"enable_app_tools,omitempty"`
	AllowPAT              *bool  `json:"allow_pat,omitempty"`
	MinConfirmTier        string `json:"min_confirm_tier,omitempty"`
	ForbidDirectSend      bool   `json:"forbid_direct_send,omitempty"`
	ForbidPermanentDelete bool   `json:"forbid_permanent_delete,omitempty"`
	RateLimitPerMin       int    `json:"rate_limit_per_min,omitempty"`
	SendLimitPerHour      int    `json:"send_limit_per_hour,omitempty"`
	ConfirmTTLMinutes     int    `json:"confirm_ttl_minutes,omitempty"`
	HistoryMaxPerMailbox  int    `json:"history_max_per_mailbox,omitempty"`
}

func boolPtr(v bool) *bool { return &v }

func defaultAdminConfig() AdminConfig {
	return AdminConfig{
		EnableMail:           boolPtr(true),
		EnableCalendar:       boolPtr(true),
		EnableContacts:       boolPtr(true),
		EnableTasks:          boolPtr(true),
		EnableNotes:          boolPtr(true),
		EnableAppTools:       boolPtr(true),
		AllowPAT:             boolPtr(true),
		MinConfirmTier:       TierBalanced,
		RateLimitPerMin:      120,
		SendLimitPerHour:     30,
		ConfirmTTLMinutes:    10,
		HistoryMaxPerMailbox: 200,
	}
}

func boolOrDefault(p *bool, def bool) bool {
	if p == nil {
		return def
	}
	return *p
}

// Normalized returns an AdminConfig with defaults filled in and bounds clamped.
func (c AdminConfig) Normalized() AdminConfig {
	out := c
	if out.EnableMail == nil {
		out.EnableMail = boolPtr(true)
	}
	if out.EnableCalendar == nil {
		out.EnableCalendar = boolPtr(true)
	}
	if out.EnableContacts == nil {
		out.EnableContacts = boolPtr(true)
	}
	if out.EnableTasks == nil {
		out.EnableTasks = boolPtr(true)
	}
	if out.EnableNotes == nil {
		out.EnableNotes = boolPtr(true)
	}
	if out.EnableAppTools == nil {
		out.EnableAppTools = boolPtr(true)
	}
	if out.AllowPAT == nil {
		out.AllowPAT = boolPtr(true)
	}
	if !IsValidTier(out.MinConfirmTier) {
		out.MinConfirmTier = TierBalanced
	}
	if out.RateLimitPerMin <= 0 {
		out.RateLimitPerMin = 120
	} else if out.RateLimitPerMin > 1200 {
		out.RateLimitPerMin = 1200
	}
	if out.SendLimitPerHour <= 0 {
		out.SendLimitPerHour = 30
	} else if out.SendLimitPerHour > 500 {
		out.SendLimitPerHour = 500
	}
	if out.ConfirmTTLMinutes <= 0 {
		out.ConfirmTTLMinutes = 10
	} else if out.ConfirmTTLMinutes > 60 {
		out.ConfirmTTLMinutes = 60
	}
	if out.HistoryMaxPerMailbox <= 0 {
		out.HistoryMaxPerMailbox = 200
	} else if out.HistoryMaxPerMailbox > 2000 {
		out.HistoryMaxPerMailbox = 2000
	}
	return out
}

// Domains returns the admin-level enabled domain toggles.
func (c AdminConfig) Domains() DomainToggles {
	return DomainToggles{
		Mail:     boolOrDefault(c.EnableMail, true),
		Calendar: boolOrDefault(c.EnableCalendar, true),
		Contacts: boolOrDefault(c.EnableContacts, true),
		Tasks:    boolOrDefault(c.EnableTasks, true),
		Notes:    boolOrDefault(c.EnableNotes, true),
		AppTools: boolOrDefault(c.EnableAppTools, true),
	}
}

// PATAllowed returns whether PAT authentication is permitted by admin policy.
func (c AdminConfig) PATAllowed() bool {
	return boolOrDefault(c.AllowPAT, true)
}

// AdminFloorView is the JSON shape returned for admin_floor in GET/PUT /policy.
type AdminFloorView struct {
	Tier                  string        `json:"tier"`
	ForbidDirectSend      bool          `json:"forbid_direct_send"`
	ForbidPermanentDelete bool          `json:"forbid_permanent_delete"`
	EnabledDomains        DomainToggles `json:"enabled_domains"`
	AllowPAT              bool          `json:"allow_pat"`
}

// MemberPolicyPref is the per-mailbox preference stored in core:kv@1.
type MemberPolicyPref struct {
	Tier           string        `json:"tier"`
	EnabledDomains DomainToggles `json:"enabled_domains"`
}

// EffectivePolicy is the computed effective policy (never looser than admin floor).
type EffectivePolicy struct {
	Tier                  string        `json:"tier"`
	ForbidDirectSend      bool          `json:"forbid_direct_send"`
	ForbidPermanentDelete bool          `json:"forbid_permanent_delete"`
	EnabledDomains        DomainToggles `json:"enabled_domains"`
}

// PolicySnapshot is the exact frozen payload for GET /policy and PUT /policy.
type PolicySnapshot struct {
	AdminFloor AdminFloorView   `json:"admin_floor"`
	MemberPref MemberPolicyPref `json:"member_pref"`
	Effective  EffectivePolicy  `json:"effective"`
}

// IsValidTier reports whether tier is one of balanced, strict, or read_only.
func IsValidTier(tier string) bool {
	return tier == TierBalanced || tier == TierStrict || tier == TierReadOnly
}

func tierRank(tier string) int {
	switch tier {
	case TierReadOnly:
		return 3
	case TierStrict:
		return 2
	default:
		return 1
	}
}

// MaxStrictnessTier returns the stricter of adminFloor and memberPref.
func MaxStrictnessTier(adminFloor, memberPref string) string {
	if !IsValidTier(adminFloor) {
		adminFloor = TierBalanced
	}
	if !IsValidTier(memberPref) {
		memberPref = TierBalanced
	}
	if tierRank(adminFloor) >= tierRank(memberPref) {
		return adminFloor
	}
	return memberPref
}

// ComputePolicy computes the PolicySnapshot combining admin floor and member preference.
func ComputePolicy(cfg AdminConfig, pref MemberPolicyPref) PolicySnapshot {
	norm := cfg.Normalized()
	if !IsValidTier(pref.Tier) {
		pref.Tier = TierBalanced
	}
	adminDomains := norm.Domains()
	floor := AdminFloorView{
		Tier:                  norm.MinConfirmTier,
		ForbidDirectSend:      norm.ForbidDirectSend,
		ForbidPermanentDelete: norm.ForbidPermanentDelete,
		EnabledDomains:        adminDomains,
		AllowPAT:              norm.PATAllowed(),
	}
	eff := EffectivePolicy{
		Tier:                  MaxStrictnessTier(floor.Tier, pref.Tier),
		ForbidDirectSend:      floor.ForbidDirectSend,
		ForbidPermanentDelete: floor.ForbidPermanentDelete,
		EnabledDomains:        adminDomains.Intersect(pref.EnabledDomains),
	}
	return PolicySnapshot{
		AdminFloor: floor,
		MemberPref: pref,
		Effective:  eff,
	}
}

func memberPolicyKVKey(mailboxID int64) string {
	return fmt.Sprintf("mcp:policy:%d", mailboxID)
}

func (p *WASMPlugin) loadMemberPolicy(ctx context.Context, mailboxID int64) (MemberPolicyPref, error) {
	def := MemberPolicyPref{
		Tier:           TierBalanced,
		EnabledDomains: defaultDomainToggles(),
	}
	raw, found, err := p.plat.KVGet(ctx, memberPolicyKVKey(mailboxID))
	if err != nil {
		return def, err
	}
	if !found || len(raw) == 0 {
		return def, nil
	}
	var pref MemberPolicyPref
	if err := json.Unmarshal(raw, &pref); err != nil {
		return def, nil
	}
	if !IsValidTier(pref.Tier) {
		pref.Tier = TierBalanced
	}
	return pref, nil
}

func (p *WASMPlugin) saveMemberPolicy(ctx context.Context, mailboxID int64, pref MemberPolicyPref) error {
	if !IsValidTier(pref.Tier) {
		return fmt.Errorf("invalid tier %q", pref.Tier)
	}
	raw, err := json.Marshal(pref)
	if err != nil {
		return err
	}
	return p.plat.KVPut(ctx, memberPolicyKVKey(mailboxID), raw, 0)
}

func (p *WASMPlugin) effectivePolicyFor(ctx context.Context, mailboxID int64) (AdminConfig, PolicySnapshot, error) {
	cfg := p.loadConfig(ctx)
	pref, err := p.loadMemberPolicy(ctx, mailboxID)
	if err != nil {
		return cfg, PolicySnapshot{}, err
	}
	return cfg, ComputePolicy(cfg, pref), nil
}

// hasAnyScope returns true if the caller has at least one of the required scopes.
// Wildcard "*" is never accepted for delete or destructive scopes.
func hasAnyScope(cc callContext, required ...string) bool {
	if cc.bypassScopes {
		return true
	}
	if len(required) == 0 {
		return true
	}
	if len(cc.scopes) == 0 {
		return false
	}
	set := make(map[string]struct{}, len(cc.scopes))
	for _, s := range cc.scopes {
		s = strings.TrimSpace(s)
		if s != "" {
			set[s] = struct{}{}
		}
	}
	for _, req := range required {
		if _, ok := set[req]; ok {
			return true
		}
	}
	return false
}
