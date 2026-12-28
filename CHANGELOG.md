# Changelog

All notable changes to BEAR will be documented in this file.

## [2.0.0] - 2026-12-28

- Cache verified Ghidra results under the project lock and expose cache stats.
- Add paginated, filtered function listings and bounded decompilation batches
  to the existing API and MCP tools.
- Automatically use isolated PyGhidra JVMs for repeated inspections when the
  prerequisites are available. Keep `analyzeHeadless` for imports and as the
  fallback. Support idle eviction, cancellation and worker recovery.
- Add read-only MCP `ghidra_pyghidra` and `GET /api/tools/ghidra/pyghidra`
  for backend selection, versions, cache and session status.
- Publish rolling latency and failure counts via `get_telemetry` and `/api/telemetry`.
- Resolve decompilation batches with one name scan, including names like `add0`.
- Separate task scheduling, command caching, telemetry and Ghidra backend selection
  from the API server. Keep existing HTTP routes, MCP tool names and request defaults.
- Add static ELF/PE benchmarks, an optional median speed check and real Ghidra
  integration tests covering the MCP and API contracts.
- Compare repeated MCP calls with 1.5.0 and report the [measured latencies](benchmarks/README.md)
  for headless execution, warm workers and cache hits.

**Upgrade:** `uv run bear-server` now includes PyGhidra and JPype. Wheel
installations can add the `pyghidra` extra. Restart the server and MCP client
to load the new schemas. Set `BEAR_GHIDRA_BACKEND=headless` to disable warm
sessions or `BEAR_GHIDRA_CACHE_ENABLED=false` to disable result caching. Use a
project directory owned by the server user, with no group or world write access
and no symlink at its root.

## [1.5.0] - 2026-12-21

- Added optional `BEAR_API_TOKEN` authentication for all routes and the MCP
  client. Non-loopback listeners require authentication and reject debug mode.
- Restricted file operations to relative paths inside BEAR's file directory
  and protected temporary scripts against concurrent access and symlink reuse.
- Switched tool wrappers to argument lists. The generic command endpoint retains
  shell semantics. Tool results may now expose `command` as an argument list.
- Made `/health` discover executable aliases and native strings without running
  commands. Fixed the total count to include Ghidra.
- Added MCP annotations for all tools and separated the backend process
  timeout (`BEAR_TIMEOUT` or `bear-server --timeout`) from `bear-mcp --timeout`.
- Added the MIT license and upstream attribution.

## [1.4.0] - 2026-06-06

### Added
- `uv` project configuration via `pyproject.toml`
- Disk-backed command cache using `diskcache`
- Ghidra disassembly endpoint and MCP tool
- `disassemble_binary` MCP tool that prefers Ghidra and falls back to objdump
- Packaged project layout under `bear/`
- Shared `bear/ui.py` module for colors, log formatting, and banner rendering
- `triage_binary` API/MCP tool for quick static binary triage
- `ghidra_functions` API/MCP tool for function listing
- `ghidra_xrefs` API/MCP tool for cross-reference lookup
- `ghidra_callgraph` API/MCP tool for call graph generation
- Shared Ghidra inspection script: `InspectBinary.java`

### Changed
- MCP server now imports FastMCP from the standalone `fastmcp` package
- README and MCP config now use `uv run`
- Migrated the API backend from Flask to FastAPI
- Replaced `schema` validation with Pydantic request models
- Updated the server entry point to run with uvicorn
- Migrated API tests from Flask's test client to FastAPI `TestClient`
- Ghidra inspection tools share the same backend execution/parser path
- Console entrypoints now target `bear.server` and `bear.mcp`

### Removed
- `requirements.txt`
- angr dependency, server endpoint, MCP tool, and tests
- Flask dependency
- `schema` dependency

## [1.3.0] - 2026-01-21

### Added
- Schema validation library for endpoint parameter validation
- `tool_endpoint` decorator for consistent endpoint behavior
- `cleanup_temp_file` helper function for temp file management

### Changed
- Refactored 19 tool endpoints to use schema validation decorator
- Reduced ~350 lines of duplicate code across endpoints
- Unified error handling: SchemaError/ValueError → 400, Exception → 500
- Health check now always logs tool checks (removed verbose flag)

### Removed
- Volatility, Volatility3, MSFVenom, UPX tools and endpoints

## [1.2.0] - 2026-01-20

### Added
- Version display in server banner
- `log_as` parameter for cleaner command logging
- Success log for Ghidra decompilation

### Changed
- Improved logging format: `[LEVEL] message` style
- Silenced verbose werkzeug request logs
- All tool endpoints now use friendly log messages (e.g., "Executing: Checksec /bin/ls")
- Simplified ColoredFormatter in MCP client (removed unused emojis)
- Added VERSION constant to MCP client

### Fixed
- Removed obsolete test for non-existent `/api/tools/ghidra` endpoint

## [1.1.1] - 2026-01-19

### Added
- Version display in server banner

### Changed
- Improved Ghidra endpoint with JSON body validation

## [1.1.0] - 2026-01-17

### Added
- **Ghidra Decompilation**: New `ghidra_decompile` tool that returns C-like pseudocode
  - Decompile all functions or specific function by name/address
  - JSON structured output for easy parsing
  - Custom Ghidra script (`DecompileFunction.java`) for headless decompilation
- **Unit Tests**: Added pytest test suite for API endpoints
  - Tests for all major tools (Ghidra, GDB, Radare2, Binwalk, etc.)
  - Mocked command execution for CI/CD compatibility
- **Ghidra Auto-Discovery**: Server automatically finds Ghidra installation
  - Checks common paths and `GHIDRA_HEADLESS` environment variable

### Changed
- Improved Ghidra integration to return actual analysis results instead of just logs

### Fixed
- Ghidra headless mode now properly returns decompiled code to AI agents

## [1.0.0] - 2026-01-15

### Added
- Initial release
- MCP server with 25+ binary analysis tools
- Support for GDB, Radare2, Ghidra, Binwalk, Checksec
- Exploit development tools: Pwntools, ROPgadget, Ropper, One-Gadget
- Compatible with Claude Desktop, Cursor, VS Code
