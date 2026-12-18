package main_test

import (
	"bytes"
	"context"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	plugingo "github.com/urApps-app/urmail/sdk/plugin-go"
)

var requiredWASMExports = []string{
	plugingo.ExportOnMCPHTTP,
	"handle_http",
	"on_tick",
	"on_config_changed",
	"on_activate",
	"on_deactivate",
}

func TestWASMCompile(t *testing.T) {
	outWasm := filepath.Join(t.TempDir(), "plugin.wasm")
	cmd := exec.CommandContext(context.Background(), "go", "build", "-buildmode=c-shared", "-o", outWasm, ".")
	cmd.Env = append(os.Environ(), "GOOS=wasip1", "GOARCH=wasm")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("compile urmail-mcp wasip1: %v\n%s", err, string(out))
	}

	wasmBytes, err := os.ReadFile(outWasm)
	if err != nil {
		t.Fatalf("read compiled wasm: %v", err)
	}
	magic := []byte{0x00, 'a', 's', 'm'}
	if len(wasmBytes) < len(magic) || !bytes.Equal(wasmBytes[:len(magic)], magic) {
		t.Fatalf("compiled binary missing WASM magic header (size=%d)", len(wasmBytes))
	}
	exports, err := parseWASMExports(wasmBytes)
	if err != nil {
		t.Fatalf("parse wasm exports: %v", err)
	}
	for _, sym := range requiredWASMExports {
		if !exports[sym] {
			t.Errorf("compiled wasm missing required export %q", sym)
		}
	}
}

func TestWASMExportsHaveRecoverGuard(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "main.go", nil, parser.ParseComments)
	if err != nil {
		t.Fatalf("parse main.go: %v", err)
	}

	foundExports := make(map[string]bool)
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Doc == nil {
			continue
		}
		var exportName string
		for _, c := range fn.Doc.List {
			if rest, ok := strings.CutPrefix(strings.TrimSpace(c.Text), "//go:wasmexport "); ok {
				exportName = strings.TrimSpace(rest)
				break
			}
		}
		if exportName == "" {
			continue
		}
		foundExports[exportName] = true
		if !funcBodyHasDeferredRecover(fn.Body) {
			t.Errorf("wasmexport %q (%s) must contain a defer recover() panic guard", exportName, fn.Name.Name)
		}
	}

	for _, sym := range requiredWASMExports {
		if !foundExports[sym] {
			t.Errorf("main.go missing //go:wasmexport %s", sym)
		}
	}
}

func funcBodyHasDeferredRecover(body *ast.BlockStmt) bool {
	if body == nil {
		return false
	}
	for _, stmt := range body.List {
		deferStmt, ok := stmt.(*ast.DeferStmt)
		if !ok {
			continue
		}
		hasRecover := false
		ast.Inspect(deferStmt.Call, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			if ident, ok := call.Fun.(*ast.Ident); ok && ident.Name == "recover" {
				hasRecover = true
				return false
			}
			return true
		})
		if hasRecover {
			return true
		}
	}
	return false
}

func parseWASMExports(raw []byte) (map[string]bool, error) {
	if len(raw) < 8 || !bytes.Equal(raw[:4], []byte("\x00asm")) {
		return nil, os.ErrInvalid
	}
	readULEB := func(pos int) (uint32, int, bool) {
		var val uint32
		var shift uint
		for pos < len(raw) && shift < 35 {
			b := raw[pos]
			pos++
			val |= uint32(b&0x7f) << shift
			if b&0x80 == 0 {
				return val, pos, true
			}
			shift += 7
		}
		return 0, pos, false
	}
	exports := make(map[string]bool)
	pos := 8
	for pos < len(raw) {
		secID := raw[pos]
		pos++
		secLen, nextPos, ok := readULEB(pos)
		if !ok {
			return nil, os.ErrInvalid
		}
		pos = nextPos
		end := pos + int(secLen)
		if end > len(raw) {
			return nil, os.ErrInvalid
		}
		if secID == 7 {
			count, p, ok := readULEB(pos)
			if !ok {
				return nil, os.ErrInvalid
			}
			for i := uint32(0); i < count; i++ {
				nameLen, np, ok := readULEB(p)
				if !ok || np+int(nameLen) > end {
					return nil, os.ErrInvalid
				}
				name := string(raw[np : np+int(nameLen)])
				p = np + int(nameLen)
				if p >= end {
					return nil, os.ErrInvalid
				}
				p++ // export kind byte
				_, idxNext, ok := readULEB(p)
				if !ok {
					return nil, os.ErrInvalid
				}
				p = idxNext
				exports[name] = true
			}
			return exports, nil
		}
		pos = end
	}
	return exports, nil
}

var semverRE = regexp.MustCompile(`^\d+\.\d+\.\d+$`)

func TestManifestValid(t *testing.T) {
	raw, err := os.ReadFile("manifest.json")
	if err != nil {
		t.Fatalf("read manifest.json: %v", err)
	}

	var m struct {
		SchemaVersion int    `json:"schema_version"`
		Kind          string `json:"kind"`
		ID            string `json:"id"`
		Name          string `json:"name"`
		Version       string `json:"version"`
		Icon          string `json:"icon"`
		Publisher     string `json:"publisher"`
		License       string `json:"license"`
		I18n          *struct {
			Textdomain string `json:"textdomain"`
			LocalesDir string `json:"locales_dir"`
		} `json:"i18n"`
		Compatibility *struct {
			HostABI       string `json:"host_abi"`
			HostAPI       string `json:"host_api"`
			CoreSDK       string `json:"core_sdk"`
			UrmailVersion string `json:"urmail_version"`
			TestedUpTo    string `json:"tested_up_to"`
			UIContract    *int   `json:"ui_contract"`
		} `json:"compatibility"`
		Wasm *struct {
			MemoryMaxMB   int `json:"memory_max_mb"`
			CallTimeoutMS int `json:"call_timeout_ms"`
			TickTimeoutMS int `json:"tick_timeout_ms"`
			MaxInstances  int `json:"max_instances"`
		} `json:"wasm"`
		HostCapabilities []string `json:"host_capabilities"`
		AccountLinking   *bool    `json:"account_linking"`
		Scopes           []string `json:"scopes"`
		DelegatedScopes  []string `json:"delegated_scopes"`
		Providers        *struct {
			Nav []struct {
				ID       string `json:"id"`
				LabelKey string `json:"label_key"`
				Page     string `json:"page"`
				Icon     string `json:"icon"`
			} `json:"nav"`
			UIActions []struct {
				Point    string `json:"point"`
				ID       string `json:"id"`
				LabelKey string `json:"label_key"`
				Page     string `json:"page"`
			} `json:"ui_actions"`
			Ext map[string][]json.RawMessage `json:"ext"`
		} `json:"providers"`
		Collections []struct {
			Name          string          `json:"name"`
			SchemaVersion int             `json:"schema_version"`
			Schema        json.RawMessage `json:"schema"`
			Indexes       []struct {
				Name   string   `json:"name"`
				Fields []string `json:"fields"`
				Unique bool     `json:"unique"`
			} `json:"indexes"`
			Visibility []string `json:"visibility"`
			Retention  *struct {
				SoftDeleteDays *int `json:"soft_delete_days"`
			} `json:"retention"`
			Quota *struct {
				MaxRecords int64 `json:"max_records"`
			} `json:"quota"`
		} `json:"collections"`
		Ticks []struct {
			Name     string `json:"name"`
			Interval string `json:"interval"`
		} `json:"ticks"`
		ConfigSchema json.RawMessage `json:"config_schema"`
		// Removed/legacy fields that must remain absent.
		BackendHooks   []json.RawMessage `json:"backend_hooks"`
		Hooks          []json.RawMessage `json:"hooks"`
		Routes         []json.RawMessage `json:"routes"`
		Frontend       json.RawMessage   `json:"frontend"`
		UISlots        json.RawMessage   `json:"ui_slots"`
		NavPlacement   string            `json:"nav_placement"`
		CommandActions json.RawMessage   `json:"command_actions"`
		HomeWidgets    json.RawMessage   `json:"home_widgets"`
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("unmarshal manifest.json: %v", err)
	}

	if m.SchemaVersion != 5 {
		t.Fatalf("schema_version = %d, want 5", m.SchemaVersion)
	}
	if m.Kind != "plugin" {
		t.Fatalf("kind = %q, want plugin", m.Kind)
	}
	if m.ID != "urmail-mcp" {
		t.Fatalf("id = %q, want urmail-mcp", m.ID)
	}
	if !semverRE.MatchString(m.Version) {
		t.Fatalf("version = %q, want MAJOR.MINOR.PATCH", m.Version)
	}
	if m.Version != "1.3.0" {
		t.Fatalf("version = %q, want 1.3.0", m.Version)
	}
	if m.Publisher != "urmail-official" {
		t.Fatalf("publisher = %q, want urmail-official", m.Publisher)
	}
	if m.Icon != "assets/icon.svg" {
		t.Fatalf("icon = %q, want assets/icon.svg", m.Icon)
	}
	if iconRaw, err := os.ReadFile(m.Icon); err != nil || !bytes.Contains(iconRaw, []byte("<svg")) {
		t.Fatalf("manifest.icon %q must exist and contain <svg (err=%v)", m.Icon, err)
	}
	if m.I18n == nil || m.I18n.Textdomain != "plugin:urmail-mcp" || m.I18n.LocalesDir != "i18n" {
		t.Fatalf("unexpected i18n config: %+v", m.I18n)
	}
	if m.Compatibility == nil ||
		m.Compatibility.HostABI != "^3.1.0" ||
		m.Compatibility.HostAPI != "^1.0.0" ||
		m.Compatibility.CoreSDK != "^3.0.0" ||
		m.Compatibility.UrmailVersion != ">=2.13.0 <3.0.0" ||
		m.Compatibility.TestedUpTo != "2.13.0" ||
		m.Compatibility.UIContract == nil || *m.Compatibility.UIContract != 2 {
		t.Fatalf("unexpected compatibility config: %+v", m.Compatibility)
	}
	if m.Wasm == nil || m.Wasm.MemoryMaxMB <= 0 || m.Wasm.CallTimeoutMS <= 0 || m.Wasm.MaxInstances <= 0 {
		t.Fatalf("unexpected wasm config: %+v", m.Wasm)
	}
	if m.AccountLinking == nil || *m.AccountLinking {
		t.Fatalf("account_linking must be explicitly false")
	}

	for _, reqCap := range []string{
		"core:api@1",
		"core:kv@1",
		plugingo.HostCapMail,
		"core:workspace@1",
		plugingo.HostCapAppTools,
		"core:collections@1",
	} {
		if !slices.Contains(m.HostCapabilities, reqCap) {
			t.Errorf("host_capabilities missing %q", reqCap)
		}
	}

	if !slices.Equal(m.Scopes, m.DelegatedScopes) || len(m.Scopes) == 0 {
		t.Fatalf("scopes and delegated_scopes must be non-empty and match")
	}

	if m.Providers == nil {
		t.Fatal("providers block is required")
	}
	mcpDecls := m.Providers.Ext[plugingo.ProviderMCPServer]
	if len(mcpDecls) != 1 {
		t.Fatalf("providers.ext[%q] len = %d, want 1", plugingo.ProviderMCPServer, len(mcpDecls))
	}
	var decl plugingo.MCPServerDecl
	if err := json.Unmarshal(mcpDecls[0], &decl); err != nil {
		t.Fatalf("unmarshal mcp.server@1 decl: %v", err)
	}
	if decl.ID == "" || !slices.Contains(decl.ProtocolVersions, "2025-03-26") {
		t.Fatalf("unexpected mcp.server@1 decl: %+v", decl)
	}
	if len(m.Providers.Nav) != 1 || m.Providers.Nav[0].Page != "ui/app.html" {
		t.Fatalf("unexpected providers.nav: %+v", m.Providers.Nav)
	}
	if len(m.Providers.UIActions) != 1 || m.Providers.UIActions[0].Page != "ui/app.html" || m.Providers.UIActions[0].Point != "settings.tabs" {
		t.Fatalf("unexpected providers.ui_actions: %+v", m.Providers.UIActions)
	}
	if _, err := os.Stat("ui/app.html"); err != nil {
		t.Fatalf("ui/app.html must exist: %v", err)
	}

	colByName := make(map[string]bool)
	for _, col := range m.Collections {
		colByName[col.Name] = true
		if col.SchemaVersion < 1 || !json.Valid(col.Schema) {
			t.Errorf("collection %q has invalid schema_version or schema", col.Name)
		}
		if !slices.Equal(col.Visibility, []string{"owner"}) {
			t.Errorf("collection %q visibility = %v, want [owner]", col.Name, col.Visibility)
		}
		if col.Retention == nil || col.Retention.SoftDeleteDays == nil || *col.Retention.SoftDeleteDays != 0 {
			t.Errorf("collection %q must set retention.soft_delete_days = 0", col.Name)
		}
	}
	if !colByName["confirmations"] || !colByName["call_history"] {
		t.Fatalf("manifest must declare confirmations and call_history collections, got %v", colByName)
	}

	if len(m.Ticks) != 1 || m.Ticks[0].Name != "cleanup_mcp_state" {
		t.Fatalf("unexpected ticks: %+v", m.Ticks)
	}
	if !json.Valid(m.ConfigSchema) {
		t.Fatal("config_schema must be valid JSON")
	}
	if len(m.BackendHooks) > 0 || len(m.Hooks) > 0 || len(m.Routes) > 0 || len(m.Frontend) > 0 ||
		len(m.UISlots) > 0 || m.NavPlacement != "" || len(m.CommandActions) > 0 || len(m.HomeWidgets) > 0 {
		t.Fatal("legacy v3/v4 fields must not be present in manifest.json")
	}
}

func TestI18nCatalogsMatch(t *testing.T) {
	enRaw, err := os.ReadFile(filepath.Join("i18n", "en.json"))
	if err != nil {
		t.Fatalf("read i18n/en.json: %v", err)
	}
	var enMap map[string]string
	if err := json.Unmarshal(enRaw, &enMap); err != nil {
		t.Fatalf("unmarshal i18n/en.json: %v", err)
	}
	if len(enMap) == 0 {
		t.Fatal("i18n/en.json must not be empty")
	}

	zhRaw, err := os.ReadFile(filepath.Join("i18n", "zh-CN.json"))
	if err != nil {
		t.Fatalf("read i18n/zh-CN.json: %v", err)
	}
	var zhMap map[string]string
	if err := json.Unmarshal(zhRaw, &zhMap); err != nil {
		t.Fatalf("unmarshal i18n/zh-CN.json: %v", err)
	}

	for k, v := range enMap {
		if strings.TrimSpace(v) == "" {
			t.Errorf("i18n/en.json key %q has empty value", k)
		}
		if _, ok := zhMap[k]; !ok {
			t.Errorf("key %q present in i18n/en.json but missing from i18n/zh-CN.json", k)
		}
	}
	for k, v := range zhMap {
		if strings.TrimSpace(v) == "" {
			t.Errorf("i18n/zh-CN.json key %q has empty value", k)
		}
		if _, ok := enMap[k]; !ok {
			t.Errorf("key %q present in i18n/zh-CN.json but missing from i18n/en.json", k)
		}
	}

	// Verify required plugin metadata keys consumed by core console & workspace UI.
	for _, metaKey := range []string{
		"plugin.urmail-mcp.name",
		"plugin.urmail-mcp.description",
		"plugin.urmail-mcp.readme",
	} {
		if _, ok := enMap[metaKey]; !ok {
			t.Errorf("required metadata key %q missing from i18n/en.json", metaKey)
		}
		if _, ok := zhMap[metaKey]; !ok {
			t.Errorf("required metadata key %q missing from i18n/zh-CN.json", metaKey)
		}
	}

	// Verify every i18n key referenced by manifest.json exists in both catalogs.
	manifestRaw, err := os.ReadFile("manifest.json")
	if err != nil {
		t.Fatalf("read manifest.json: %v", err)
	}
	keyRE := regexp.MustCompile(`"plugin\.urmail[-_]mcp\.[a-zA-Z0-9_.-]+"`)
	for _, match := range keyRE.FindAllString(string(manifestRaw), -1) {
		key := strings.Trim(match, `"`)
		if _, ok := enMap[key]; !ok {
			t.Errorf("manifest key %q missing from i18n/en.json", key)
		}
		if _, ok := zhMap[key]; !ok {
			t.Errorf("manifest key %q missing from i18n/zh-CN.json", key)
		}
	}

	// Verify every config_schema property has console JsonSchemaForm i18n keys.
	var cfgDoc struct {
		ConfigSchema struct {
			Properties map[string]struct {
				Enum []string `json:"enum"`
			} `json:"properties"`
		} `json:"config_schema"`
	}
	if err := json.Unmarshal(manifestRaw, &cfgDoc); err != nil {
		t.Fatalf("unmarshal manifest config_schema: %v", err)
	}
	for field, prop := range cfgDoc.ConfigSchema.Properties {
		for _, suffix := range []string{".title", ".description"} {
			k := "plugin.urmail-mcp.config." + field + suffix
			if _, ok := enMap[k]; !ok {
				t.Errorf("config field key %q missing from i18n/en.json", k)
			}
			if _, ok := zhMap[k]; !ok {
				t.Errorf("config field key %q missing from i18n/zh-CN.json", k)
			}
		}
		for _, opt := range prop.Enum {
			k := "plugin.urmail-mcp.config." + field + ".enum." + opt
			if _, ok := enMap[k]; !ok {
				t.Errorf("config enum key %q missing from i18n/en.json", k)
			}
			if _, ok := zhMap[k]; !ok {
				t.Errorf("config enum key %q missing from i18n/zh-CN.json", k)
			}
		}
	}

	// Verify every static i18n key referenced by ui/app.html exists in both catalogs.
	uiRaw, err := os.ReadFile(filepath.Join("ui", "app.html"))
	if err != nil {
		t.Fatalf("read ui/app.html: %v", err)
	}
	for _, match := range keyRE.FindAllString(string(uiRaw), -1) {
		key := strings.Trim(match, `"`)
		if strings.HasSuffix(key, "_") || strings.HasSuffix(key, ".") {
			continue // dynamic prefix such as "plugin.urmail_mcp.ui.domain_" + key
		}
		if _, ok := enMap[key]; !ok {
			t.Errorf("ui/app.html key %q missing from i18n/en.json", key)
		}
		if _, ok := zhMap[key]; !ok {
			t.Errorf("ui/app.html key %q missing from i18n/zh-CN.json", key)
		}
	}
}

func TestPluginUIWiresIframeRPCCSRFToken(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("ui", "app.html"))
	if err != nil {
		t.Fatalf("read ui/app.html: %v", err)
	}
	ui := string(raw)
	for _, needle := range []string{"/csrf-token", "csrf_token", "ensureCsrfToken"} {
		if !strings.Contains(ui, needle) {
			t.Errorf("ui/app.html must wire the iframe RPC CSRF token (missing %q)", needle)
		}
	}
}

func TestHistoryClearUI(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node.js is required to exercise the embedded history UI")
	}
	if out, err := exec.Command(node, "testdata/history-clear.mjs").CombinedOutput(); err != nil {
		t.Fatalf("history UI: %v\n%s", err, out)
	}
}
