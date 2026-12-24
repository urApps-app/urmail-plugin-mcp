# urmail-mcp

Version 1.3.2 · Verify compatibility with urMail v2.16.0 native client host context and align app, bridge versions and signing toolchain. Existing bridge configuration remains valid. No manual upgrade steps are required.

Official urMail Model Context Protocol (MCP) Server plugin (**1.3.2**) for [urMail](https://github.com/urApps-app/urmail).

Version 1.3.0 adds calendar dates to `tasks.create` and `tasks.update`. Pass `due_date` and `due_timezone` together, for example `{"due_date":"2026-12-18","due_timezone":"Asia/Shanghai"}`. The core calculates the end of that local calendar day. For a specific instant, send only the RFC3339 field `due_at`. To remove either deadline on update, send `clear_due_at: true` without a date or timestamp. The bridge also reports version 1.3.0.

Version 1.2.0 rotates retention scans across active mailboxes. Clearing history freezes mailbox-owned record IDs and versions before confirmation. Incomplete clears can resume for one hour without deleting newly created records.

## Overview

`urmail-mcp` exposes a member's urMail workspace (Mail, Calendar, Contacts, Directory, Tasks, Notes, and aggregated `mcp.tool@1` plugin tools) over **MCP `2025-03-26` Streamable HTTP** (`POST /mcp` and `DELETE /mcp`) with:

- Core-authenticated OAuth 2.1 Bearer and PAT (`urp_`) credentials (no session cookies, no admin ops).
- Three-way scope intersection enforced by core (`Calling Token Scopes ∩ Plugin Approved Scopes ∩ Mailbox Grant Scopes`).
- Configurable tiered confirmation policy (`balanced`, `strict`, `read_only`) with browser-only approval and atomic single-use `IfVersion` CAS consumption in `core:collections@1`.
- 7 read-only Resources, 4 built-in Prompts, metadata-only Call History, and a 4-tab sandboxed Workspace UI (`ui/app.html`).
- Companion zero-dependency stdio bridge CLI (`cmd/urmail-mcp-bridge`).

## Compatibility & Prerequisites

- urMail core **`>=2.13.0 <3.0.0`** (tested up to `2.13.0`), Plugin Manifest v5, Host ABI `^3.1.0`, Core SDK `^3.0.0`, UI Contract `2`
- Go `1.24+`
- `urmailctl` (from `urmail` `v2.13.0+`) and an Ed25519 signing key for packaging `.urplug`

## Build & Test

```bash
make test              # Run plugin & bridge tests (with -race) and go vet
make build             # Build plugin.wasm (GOOS=wasip1 GOARCH=wasm)
make build-bridge      # Build local urmail-mcp-bridge binary into dist/
make build-bridge-all  # Cross-compile urmail-mcp-bridge-* into dist/
make pack              # Stage assets and pack signed dist/urmail-mcp.urplug
make clean             # Remove dist/ and plugin.wasm
```

## License

GNU Affero General Public License v3.0 (AGPL-3.0).
