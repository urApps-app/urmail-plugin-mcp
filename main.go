//go:build wasip1

// Package main is the WASM (wasip1) entrypoint for the official urMail MCP Server plugin (urmail-mcp).
package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"sync"

	"github.com/urApps-app/urmail-plugin-mcp/mcpapp"
	plugingo "github.com/urApps-app/urmail/sdk/plugin-go"
)

type sdkPlatform struct{}

func translateHostCallErr(err error) error {
	if err == nil {
		return nil
	}
	var he *plugingo.HostCallError
	if errors.As(err, &he) && he != nil {
		return &mcpapp.HostCallError{
			Code:       he.Code,
			MessageKey: he.MessageKey,
			Message:    he.Message,
		}
	}
	return err
}

func (sdkPlatform) HostCall(_ context.Context, capability, op string, payload any, out any) error {
	return translateHostCallErr(plugingo.HostCall(capability, op, payload, out))
}

func (sdkPlatform) HostCallForMailbox(_ context.Context, mailboxID int64, capability, op string, payload any, out any) error {
	reqID, err := plugingo.NewRequestID()
	if err != nil {
		return err
	}
	return translateHostCallErr(plugingo.HostCallForMailbox(reqID, mailboxID, capability, op, payload, out))
}

func (sdkPlatform) HostAPICall(_ context.Context, req mcpapp.HostAPICallRequest) (mcpapp.HostAPICallResponse, error) {
	resp, err := plugingo.HostAPICall(plugingo.HostAPICallRequest{
		Method:  req.Method,
		Path:    req.Path,
		Headers: req.Headers,
		BodyB64: req.BodyB64,
	})
	if err != nil {
		return mcpapp.HostAPICallResponse{}, err
	}
	return mcpapp.HostAPICallResponse{
		Status:  resp.Status,
		Headers: resp.Headers,
		BodyB64: resp.BodyB64,
		Error:   resp.Error,
	}, nil
}

func (sdkPlatform) KVGet(_ context.Context, key string) ([]byte, bool, error) {
	resp, err := plugingo.KVGet(key)
	if err != nil {
		return nil, false, err
	}
	if resp.Error != "" {
		return nil, false, errors.New(resp.Error)
	}
	if !resp.Found {
		return nil, false, nil
	}
	raw, err := base64.StdEncoding.DecodeString(resp.ValueB64)
	if err != nil {
		return nil, false, err
	}
	return raw, true, nil
}

func (sdkPlatform) KVPut(_ context.Context, key string, val []byte, ttlSeconds int64) error {
	resp, err := plugingo.KVPut(plugingo.KVPutRequest{
		Key:        key,
		ValueB64:   base64.StdEncoding.EncodeToString(val),
		TTLSeconds: ttlSeconds,
	})
	if err != nil {
		return err
	}
	if resp.Error != "" {
		return errors.New(resp.Error)
	}
	return nil
}

func (sdkPlatform) KVDelete(_ context.Context, key string) error {
	resp, err := plugingo.KVDelete(key)
	if err != nil {
		return err
	}
	if resp.Error != "" {
		return errors.New(resp.Error)
	}
	return nil
}

func (sdkPlatform) KVList(_ context.Context, prefix string, limit int) ([]string, error) {
	resp, err := plugingo.KVList(plugingo.KVListRequest{
		Prefix: prefix,
		Limit:  limit,
	})
	if err != nil {
		return nil, err
	}
	if resp.Error != "" {
		return nil, errors.New(resp.Error)
	}
	return resp.Keys, nil
}

func (sdkPlatform) Log(level, msg string, fields map[string]any) {
	plugingo.Log(level, msg, fields)
}

func (sdkPlatform) NowUnix() int64 {
	return int64(plugingo.NowUnix())
}

func (sdkPlatform) RandomBytes(n int) []byte {
	if n <= 0 {
		return nil
	}
	return plugingo.RandomBytes(uint64(n))
}

var (
	pluginOnce sync.Once
	pluginApp  *mcpapp.WASMPlugin
	pluginErr  error
)

func getPlugin() (*mcpapp.WASMPlugin, error) {
	pluginOnce.Do(func() {
		pluginApp, pluginErr = mcpapp.NewWASMPlugin(sdkPlatform{})
	})
	return pluginApp, pluginErr
}

//go:wasmexport on_mcp_http
func onMCPHTTP() (rc int32) {
	defer func() {
		if r := recover(); r != nil {
			rc = plugingo.OutputJSON(plugingo.ProviderResponse{OK: false, Error: "INTERNAL_PANIC"})
		}
	}()
	var env plugingo.ProviderRequest
	if err := plugingo.InputJSON(&env); err != nil {
		return plugingo.OutputJSON(plugingo.ProviderResponse{OK: false, Error: "INVALID_MCP_REQUEST"})
	}
	var wireReq plugingo.MCPHTTPRequest
	if len(env.Payload) > 0 {
		if err := json.Unmarshal(env.Payload, &wireReq); err != nil {
			return plugingo.OutputJSON(plugingo.ProviderResponse{OK: false, Error: "INVALID_MCP_PAYLOAD"})
		}
	}
	if wireReq.Principal.MailboxID == 0 && env.MailboxID > 0 {
		wireReq.Principal.MailboxID = env.MailboxID
	}
	if wireReq.Principal.AuthType == "" && env.CallerAuthType != "" {
		wireReq.Principal.AuthType = env.CallerAuthType
	}
	if len(wireReq.Principal.Scopes) == 0 && len(env.CallerScopes) > 0 {
		wireReq.Principal.Scopes = env.CallerScopes
	}

	app, err := getPlugin()
	if err != nil {
		return plugingo.OutputJSON(plugingo.ProviderResponse{OK: false, Error: "MCP_UNAVAILABLE"})
	}

	resp := app.HandleMCPHTTP(context.Background(), mcpapp.MCPHTTPRequest{
		Method: wireReq.Method,
		Headers: mcpapp.MCPHTTPHeaders{
			ContentType:        wireReq.Headers.ContentType,
			Accept:             wireReq.Headers.Accept,
			MCPSessionID:       wireReq.Headers.MCPSessionID,
			MCPProtocolVersion: wireReq.Headers.MCPProtocolVersion,
			LastEventID:        wireReq.Headers.LastEventID,
			Origin:             wireReq.Headers.Origin,
		},
		Body: wireReq.Body,
		Principal: mcpapp.MCPPrincipal{
			MailboxID:      wireReq.Principal.MailboxID,
			MailboxAddress: wireReq.Principal.MailboxAddress,
			AuthType:       wireReq.Principal.AuthType,
			Scopes:         wireReq.Principal.Scopes,
		},
		SiteBaseURL: wireReq.SiteBaseURL,
	})

	rawResp, err := json.Marshal(plugingo.MCPHTTPResponse{
		Status:  resp.Status,
		Headers: resp.Headers,
		Body:    resp.Body,
	})
	if err != nil {
		return plugingo.OutputJSON(plugingo.ProviderResponse{OK: false, Error: "MCP_ENCODE_FAILED"})
	}
	return plugingo.OutputJSON(plugingo.ProviderResponse{OK: true, Data: rawResp})
}

//go:wasmexport handle_http
func handleHTTP() (rc int32) {
	defer func() {
		if r := recover(); r != nil {
			rc = plugingo.OutputJSON(plugingo.HTTPResponse{Status: 500})
		}
	}()
	var req plugingo.HTTPRequest
	if err := plugingo.InputJSON(&req); err != nil {
		return plugingo.OutputJSON(plugingo.HTTPResponse{Status: 400})
	}
	app, err := getPlugin()
	if err != nil {
		return plugingo.OutputJSON(plugingo.HTTPResponse{Status: 500})
	}
	resp := app.HandleHTTP(context.Background(), mcpapp.PluginHTTPRequest{
		Method:   req.Method,
		Path:     req.Path,
		BasePath: req.BasePath,
		Query:    req.Query,
		Headers:  req.Headers,
		BodyB64:  req.BodyB64,
	})
	return plugingo.OutputJSON(plugingo.HTTPResponse{
		Status:  resp.Status,
		Headers: resp.Headers,
		BodyB64: resp.BodyB64,
	})
}

//go:wasmexport on_tick
func onTick() (rc int32) {
	defer func() {
		if r := recover(); r != nil {
			rc = plugingo.OutputJSON(plugingo.TickResponse{OK: false, Error: "internal panic"})
		}
	}()
	var req plugingo.TickRequest
	if err := plugingo.InputJSON(&req); err != nil {
		return plugingo.OutputJSON(plugingo.TickResponse{OK: false, Error: err.Error()})
	}
	app, err := getPlugin()
	if err != nil {
		return plugingo.OutputJSON(plugingo.TickResponse{OK: false, Error: err.Error()})
	}
	if err := app.OnTick(context.Background(), mcpapp.TickRequest{
		TickName: req.TickName,
		NowUnix:  req.NowUnix,
	}); err != nil {
		return plugingo.OutputJSON(plugingo.TickResponse{OK: false, Error: err.Error()})
	}
	return plugingo.OutputJSON(plugingo.TickResponse{OK: true})
}

//go:wasmexport on_config_changed
func onConfigChanged() (rc int32) {
	defer func() {
		if r := recover(); r != nil {
			rc = plugingo.OutputJSON(plugingo.StatusResponse{OK: false, Error: "internal panic"})
		}
	}()
	if app, err := getPlugin(); err == nil {
		app.InvalidateConfig()
	}
	return plugingo.OutputJSON(plugingo.StatusResponse{OK: true})
}

type lifecycleEventRequest struct {
	Event     string `json:"event"`
	PurgeData bool   `json:"purge_data,omitempty"`
	Timestamp int64  `json:"timestamp"`
}

//go:wasmexport on_activate
func onActivate() (rc int32) {
	defer func() {
		if r := recover(); r != nil {
			rc = plugingo.OutputJSON(plugingo.StatusResponse{OK: false, Error: "internal panic"})
		}
	}()
	var req lifecycleEventRequest
	if err := plugingo.InputJSON(&req); err != nil {
		return plugingo.OutputJSON(plugingo.StatusResponse{OK: false, Error: err.Error()})
	}
	app, err := getPlugin()
	if err != nil {
		return plugingo.OutputJSON(plugingo.StatusResponse{OK: false, Error: err.Error()})
	}
	app.OnActivate(context.Background())
	return plugingo.OutputJSON(plugingo.StatusResponse{OK: true})
}

//go:wasmexport on_deactivate
func onDeactivate() (rc int32) {
	defer func() {
		if r := recover(); r != nil {
			rc = plugingo.OutputJSON(plugingo.StatusResponse{OK: false, Error: "internal panic"})
		}
	}()
	var req lifecycleEventRequest
	if err := plugingo.InputJSON(&req); err != nil {
		return plugingo.OutputJSON(plugingo.StatusResponse{OK: false, Error: err.Error()})
	}
	app, err := getPlugin()
	if err != nil {
		return plugingo.OutputJSON(plugingo.StatusResponse{OK: false, Error: err.Error()})
	}
	app.OnDeactivate(context.Background(), req.PurgeData)
	return plugingo.OutputJSON(plugingo.StatusResponse{OK: true})
}

func main() {}

func (sdkPlatform) KVPage(_ context.Context, prefix, cursor string, limit int) ([]string, string, error) {
	page, err := plugingo.KVListPage(prefix, cursor, limit)
	return page.Keys, page.NextCursor, err
}
