package mcpapp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
)

// Capability identifiers for host_call (Host ABI 3.1+).
const (
	CapMail        = "core:mail@1"
	CapWorkspace   = "core:workspace@1"
	CapAppTools    = "core:app_tools@1"
	CapCollections = "core:collections@1"
)

// MCPPrincipal describes the authenticated mailbox caller verified by the core gateway.
type MCPPrincipal struct {
	MailboxID      int64    `json:"mailbox_id"`
	MailboxAddress string   `json:"mailbox_address"`
	AuthType       string   `json:"auth_type"` // "oauth" | "pat"
	Scopes         []string `json:"scopes"`
}

// MCPHTTPHeaders carries the explicit allowlisted MCP HTTP request headers.
type MCPHTTPHeaders struct {
	ContentType        string `json:"content_type,omitempty"`
	Accept             string `json:"accept,omitempty"`
	MCPSessionID       string `json:"mcp_session_id,omitempty"`
	MCPProtocolVersion string `json:"mcp_protocol_version,omitempty"`
	LastEventID        string `json:"last_event_id,omitempty"`
	Origin             string `json:"origin,omitempty"`
}

// MCPHTTPRequest is the typed payload delivered to on_mcp_http for mcp.server@1.
type MCPHTTPRequest struct {
	Method      string         `json:"method"`
	Headers     MCPHTTPHeaders `json:"headers"`
	Body        string         `json:"body,omitempty"`
	Principal   MCPPrincipal   `json:"principal"`
	SiteBaseURL string         `json:"site_base_url,omitempty"`
}

// MCPHTTPResponse is the typed payload returned from on_mcp_http for mcp.server@1.
type MCPHTTPResponse struct {
	Status  int               `json:"status"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    string            `json:"body,omitempty"`
}

// PluginHTTPRequest mirrors sdk/plugin-go.HTTPRequest for handle_http (iframe RPC bridge).
type PluginHTTPRequest struct {
	Method   string            `json:"method"`
	Path     string            `json:"path"`
	BasePath string            `json:"base_path,omitempty"`
	Query    string            `json:"query,omitempty"`
	Headers  map[string]string `json:"headers,omitempty"`
	BodyB64  string            `json:"body_b64,omitempty"`
}

// PluginHTTPResponse mirrors sdk/plugin-go.HTTPResponse for handle_http.
type PluginHTTPResponse struct {
	Status  int               `json:"status"`
	Headers map[string]string `json:"headers,omitempty"`
	BodyB64 string            `json:"body_b64,omitempty"`
}

// HostAPICallRequest mirrors sdk/plugin-go.HostAPICallRequest.
type HostAPICallRequest struct {
	Method  string            `json:"method"`
	Path    string            `json:"path"`
	Headers map[string]string `json:"headers,omitempty"`
	BodyB64 string            `json:"body_b64,omitempty"`
}

// HostAPICallResponse mirrors sdk/plugin-go.HostAPICallResponse.
type HostAPICallResponse struct {
	Status  int               `json:"status"`
	Headers map[string]string `json:"headers,omitempty"`
	BodyB64 string            `json:"body_b64,omitempty"`
	Error   string            `json:"error,omitempty"`
}

// TickRequest mirrors sdk/plugin-go.TickRequest.
type TickRequest struct {
	TickName string `json:"tick_name"`
	NowUnix  int64  `json:"now_unix"`
}

// HostCallError represents a structured error returned from host_call.
type HostCallError struct {
	Code       string
	MessageKey string
	Message    string
}

func (e *HostCallError) Error() string {
	if e == nil {
		return "<nil>"
	}
	if e.Message != "" {
		return fmt.Sprintf("%s: %s", e.Code, e.Message)
	}
	return e.Code
}

// HostCallErrorCode extracts the stable error code from err if it is a *HostCallError.
func HostCallErrorCode(err error) string {
	var he *HostCallError
	if errors.As(err, &he) && he != nil {
		return he.Code
	}
	return ""
}

// Platform abstracts host_call, host_api_call, KV, logging, clock, and RNG so
// all plugin logic can be unit-tested natively without wasip1.
type Platform interface {
	// HostCall invokes a core host_call capability under the current core-injected mailbox context (e.g. on_mcp_http).
	HostCall(ctx context.Context, capability, op string, payload any, out any) error
	// HostCallForMailbox invokes a core host_call capability as app-initiated for a specific mailbox (e.g. handle_http / on_tick).
	HostCallForMailbox(ctx context.Context, mailboxID int64, capability, op string, payload any, out any) error
	// HostAPICall invokes /api/plugin/v1/* (used for /api/plugin/v1/self/config and /api/plugin/v1/self/site).
	HostAPICall(ctx context.Context, req HostAPICallRequest) (HostAPICallResponse, error)
	KVGet(ctx context.Context, key string) ([]byte, bool, error)
	KVPut(ctx context.Context, key string, val []byte, ttlSeconds int64) error
	KVDelete(ctx context.Context, key string) error
	KVList(ctx context.Context, prefix string, limit int) ([]string, error)
	Log(level, msg string, fields map[string]any)
	NowUnix() int64
	RandomBytes(n int) []byte
}

// callContext carries whether host_call should use implicit delegated context (on_mcp_http)
// or explicit mailbox_id (handle_http iframe RPC / tester).
type callContext struct {
	mailboxID       int64
	mailboxAddress  string
	authType        string // "oauth" | "pat" | "tester"
	source          string // "mcp" | "tester"
	scopes          []string
	useAppInitiated bool
	bypassScopes    bool // true for authenticated browser tester calls (no external MCP token)
}

func (p *WASMPlugin) callHost(ctx context.Context, cc callContext, capability, op string, payload any, out any) error {
	if cc.useAppInitiated {
		return p.plat.HostCallForMailbox(ctx, cc.mailboxID, capability, op, payload, out)
	}
	return p.plat.HostCall(ctx, capability, op, payload, out)
}

// CollectionRecord matches core:collections@1 Record JSON response.
type CollectionRecord struct {
	ID             string          `json:"id"`
	Collection     string          `json:"collection"`
	Data           json.RawMessage `json:"data,omitempty"`
	Version        int             `json:"version"`
	Visibility     string          `json:"visibility"`
	OwnerMailboxID int64           `json:"owner_mailbox_id"`
	SchemaVersion  int             `json:"schema_version"`
	CreatedAt      string          `json:"created_at"`
	UpdatedAt      string          `json:"updated_at"`
	Deleted        bool            `json:"deleted,omitempty"`
}

// CollectionQueryResult matches core:collections@1 QueryResult JSON response.
type CollectionQueryResult struct {
	Records    []CollectionRecord `json:"records"`
	NextCursor string             `json:"next_cursor,omitempty"`
}

// CollectionFilterSpec matches core:collections@1 FilterSpec.
type CollectionFilterSpec struct {
	Field string          `json:"field"`
	Op    string          `json:"op"`
	Value json.RawMessage `json:"value,omitempty"`
	Lt    json.RawMessage `json:"lt,omitempty"`
}

// CollectionSortSpec matches core:collections@1 SortSpec.
type CollectionSortSpec struct {
	Field string `json:"field"`
	Dir   string `json:"dir,omitempty"`
}
