<div align="center">

# BEAR v2.0.0
### Binary Exploitation & Automated Reversing

[![Python](https://img.shields.io/badge/Python-3.10--3.13-3776AB.svg?logo=python&logoColor=white)](https://www.python.org/)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![MCP](https://img.shields.io/badge/MCP-Compatible-8A2BE2.svg)](#)

**MCP server specialized in binary analysis, reverse engineering, and exploit development tools**

</div>

---

## Overview

BEAR (Binary Exploitation & Automated Reversing) is an MCP (Model Context Protocol) server that provides AI agents with access to binary analysis and reverse engineering tools. It enables AI assistants like Claude, GPT, or Copilot to execute security tools for authorized penetration testing and CTF challenges.

The API backend is built with FastAPI and Pydantic, while the MCP layer uses standalone FastMCP.

For interactive static analysis, see [paged queries and batches](#interactive-static-analysis)
and [automatic PyGhidra selection](#automatic-pyghidra-selection). Upgrading from 1.5 keeps existing
MCP tool names and request defaults. Restart both processes to load the updated schemas.

## Features

- **Binary Analysis Tools** - GDB, Radare2, Ghidra decompile/disassembly/functions/xrefs/callgraph, Binwalk, Checksec
- **Binary Triage** - Format-aware ELF/PE checks, bounded strings, opt-in SHA256
- **PE Resources** - Native listing/extraction by type, ID and language; bounded batch jobs
- **Long Analyses** - Async tasks, cancellation, partial output and paged artifacts
- **Exploit Development** - Pwntools, ROPgadget, Ropper, One-Gadget
- **CVE Intelligence** - CVE lookup and exploit generation assistance
- **MCP Protocol** - Compatible with Claude Desktop, Cursor, VS Code Copilot

---

## Installation

```bash
# Clone the repository
git clone https://github.com/LaureanoOlocco/bear.git
cd bear

# Install dependencies with uv
uv sync --python 3.13
```

The default `uv` environment includes PyGhidra and JPype. Ghidra itself and
its JDK are installed separately. For a smaller environment, use
`uv sync --no-group ghidra` and pass `--no-group ghidra` to `uv run` as well.
The wheel keeps these Python dependencies in the optional `pyghidra` extra.

### Required Tools

Install the binary analysis tools you need:

```bash
# Core tools
sudo apt install gdb binwalk checksec binutils

# Optional external tools
# radare2, ghidra, pwninit, ropgadget, ropper, one_gadget
```

---

## Usage

### Start the Server

```bash
uv run bear-server
```

The backend binds to `127.0.0.1:8888`. With the default settings, check it with
`curl http://127.0.0.1:8888/health`. Use `/health?verbose=true` for the detected
executable names and native implementations. Discovery checks the current PATH
without running tools or adding entries to the command cache.

### Access and file safety

- Without a token, BEAR requires a loopback peer and a local `Host` header.
  Any other process on the machine can access the API in this mode.
- Set the same high-entropy `BEAR_API_TOKEN` in the backend and MCP process
  environments to require `Authorization: Bearer <token>` on **all** requests,
  including `/health` and `/docs`. The MCP client supplies the header automatically.
  Generate a secret once with `python -c "import secrets; print(secrets.token_urlsafe(32))"`
  and store it outside the repository.
- `--host`/`BEAR_HOST` and `--port`/`BEAR_PORT` control the listener. `bear-server`
  refuses a non-loopback bind without a token or with `--debug`. The backend
  serves plain HTTP. Keep it local or on a protected network behind a TLS proxy.
  The MCP client requires HTTPS to send a token outside loopback. Set a token
  even for a local listener behind a reverse proxy.
- File tools take relative paths under `/tmp/bear_files`. They reject absolute
  paths, `..` components and symlink traversal. Use `.` to list the root.
  The file and environment directories must belong to the server user and
  must not be writable by other users. Binary analysis still accepts local
  paths outside the file directory.
- Tool wrappers pass arguments directly to subprocesses. `additional_args`
  accepts quoted arguments; the shell does not expand variables, globs or
  pipelines. Unterminated quotes produce a validation error. The generic
  command endpoint still explicitly invokes a shell.

**Only grant access to trusted users.** Commands, scripts, debugger inputs
and tool-specific options can act with the server user's privileges. Use an
isolated, unprivileged environment. The file API restrictions only apply to
operations managed by that API.

### MCP Client Configuration

**Claude Desktop** (`~/.config/Claude/claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "bear": {
      "command": "uv",
      "args": ["--directory", "/path/to/bear", "run", "bear-mcp"]
    }
  }
}
```

**VS Code / Cursor**: Add to your MCP settings with the same configuration.

MCP tools advertise read-only, destructive, idempotent and open-world hints.
These help clients decide when to ask for confirmation. Access control is
enforced separately by the API.

The MCP process registers tools without waiting for backend health. It can start
offline and use a restarted backend on subsequent calls. Connection establishment
is retried with bounded backoff; a timed-out or reset mutation request is **not**
replayed because it may already have executed. If the MCP stdio process itself
dies, the host must reconnect it. After upgrading BEAR, restart both the backend
and the client's MCP process once to load the new code and tool schemas.

### Ghidra First

Use `disassemble_binary` / `POST /api/tools/disassemble` for normal disassembly:

```json
{"binary":"/path/to/program","function":"main","backend":"auto","async_mode":true}
```

`auto` prefers Ghidra and falls back to objdump only when Ghidra is not installed,
not after an analysis failure. Explicit `objdump_analyze` remains available for
objdump-specific arguments and metadata. Set `GHIDRA_HEADLESS` to the full
`support/analyzeHeadless` path if discovery does not find your installation.

All Ghidra operations share one persistent analyzed project per binary, protected
by an OS file lock. Requests for the same binary are serialized. Changed binary
contents or Ghidra identity invalidate reuse, and failed imports are not published
as ready projects. Projects survive backend restarts. Content checks read the
binary before and after a successful query, including cache hits.

### Interactive static analysis

`ghidra_functions` accepts a page size (`limit`, 1–500), `offset`, a case-sensitive
`name_contains`, an exact hexadecimal entry `address`, and a list of `fields`
(`name`, `address`, `namespace`, `signature`, `size`). The script filters before
counting and stops after one lookahead row. Use `next_offset` until it is `null`.
With filtering or projection, pages default to 100 rows. Existing calls with no
options still return the full listing.

```json
{"binary":"/path/to/program","fields":["name","address"],"limit":50}
```

`ghidra_decompile` accepts `functions` for 1–32 names or addresses in a single
invocation. It returns rows in request order, including per-target errors.
Use the existing `function` field for one target or a full listing. Large
outputs still use artifacts; prefer small batches to limit heap usage.

```json
{"binary":"/path/to/program","functions":["main","sum"]}
```

The result cache stores successful JSON up to 4 MiB per entry in
`BEAR_CACHE_DIR/ghidra-results`. Its key includes the verified binary and Ghidra
fingerprints, project generation, backend, Java sources, query and output limits.
The project lock serializes duplicate misses. Failed or partial queries are
excluded. `GET /api/cache/stats` includes a `ghidra` section; `POST /api/cache/clear`
clears both caches. Keep the cache directory private: it can contain pseudocode
and local paths. Disabling caching does not delete previous entries.

Use MCP `get_telemetry` or `GET /api/telemetry` to check `ghidra.sessions`
(active, busy and capacity) and `ghidra.inspections`. Each operation reports
the most recent 256 completed calls per phase: initial import, repeated headless,
worker startup, warm PyGhidra and cache hits. Each row shows the sample count,
failures, median and P95 latency in milliseconds, including lock wait and file
verification. These in-memory windows reset when the server restarts.

### Automatic PyGhidra selection

`uv run bear-server` defaults to `BEAR_GHIDRA_BACKEND=auto`. Keep your
existing MCP client configuration. All five Ghidra inspection tools share
the server's choice:

- `auto` prefers PyGhidra for uncached queries on analyzed projects. If the
  Python modules, Ghidra 12.0+ version information or `PyGhidra.jar` are
  missing, BEAR uses `analyzeHeadless -process -noanalysis`.
- `headless` starts a JVM on each cache miss.
- `pyghidra` requires the PyGhidra prerequisites and reports an error if any
  are missing. All modes require `analyzeHeadless` for initial imports.

Call `ghidra_pyghidra()` over MCP or `GET /api/tools/ghidra/pyghidra` to
check `configured_backend`, `effective_backend`, `pyghidra_available`,
`pyghidra_unavailable_reason`, versions, cache settings and session counts.
This read-only check inspects the **server** environment without loading Java,
opening a project or running a test analysis. `effective_backend` is `null`
if the server cannot select a usable backend. A successful check does not
guarantee JVM startup. Use `get_telemetry` to see actual calls by backend.

For automation, a client can page `ghidra_functions` with `limit=100` and
`fields=["name","address"]`, passing each `next_offset` as `offset` until it
is `null`. Send selected entries to `ghidra_decompile` in batches of up to
32. The discovery tool takes no arguments. Shared workers run only BEAR's
bundled inspections (`custom_scripts=false`).

Tested with Ghidra 12.1, PyGhidra 3.1.0 and Python 3.13 on Linux. The first uncached inspection
of an existing project starts a separate process, copies the analyzed project
to a private snapshot and opens it there. Later calls reuse the program and
JVM. Budget disk space for one additional project copy per active session.
The Java heap setting excludes native memory. Workers are separate processes;
run BEAR in an isolated lab when handling untrusted input.

Timeout, cancellation or worker failure discards the affected worker. A fresh
request can reopen the verified original. BEAR does not replay a failed call.
Idle expiration, eviction and normal shutdown remove the snapshot. An abrupt
server kill can leave `session-*` directories under the project root. Clean
those only while BEAR and all workers are stopped.

### Reproduce Ghidra measurements

From the repo root on Linux x86-64 with GCC and GNU ld (including `i386pep`):

```bash
uv run --extra pyghidra python -m benchmarks.ghidra --pyghidra --sizes 8 128 --repeats 3 --check-speedup
```

The benchmark builds benign arithmetic ELF and PE fixtures in temporary
directories and analyzes them statically. It checks result equality for function
lists, single-function decompilation and incoming references across repeated
queries, the optional worker and the cache. Omit both PyGhidra options to test
headless alone. Use `--formats elf` on hosts without PE linker support.

JSON includes per-fixture P50/P95 and individual backend timings in milliseconds.
Import, worker startup, uncached calls, cache fill and hits are separate. Timings
exclude MCP/network overhead; JSON serialization is measured separately. Startup
and analysis fields depend on the Ghidra log format. Peak RSS and CPU are
sampled across the process tree every 50 ms; short requests can lack CPU samples.
Increase `--repeats` for meaningful tail percentiles.
`--check-speedup` requires at least three repeats and fails if a warm or cached
median is as slow as or slower than the headless median for that fixture and
operation. JSON output is still written on a timing regression.

See the [BEAR 1.5.0 vs 2.0.0 comparison](benchmarks/README.md) for MCP
latencies, backend timings, first-call costs and instructions to rerun both
versions on the same inputs.

Run the standard suite without a Ghidra installation, then enable the two
integration tests on a machine with Ghidra and the build tools above:

```bash
uv run python -m pytest -q
BEAR_TEST_GHIDRA=1 uv run --extra pyghidra python -m pytest -q tests/test_ghidra_integration.py
```

The integration tests run the Java scripts on generated ELF and PE files,
compare batches across backends, verify paging and partial errors, close
the worker and repeat a cached query through FastMCP and the in-process API.

### Bounded Analysis

- Triage detects ELF, PE, MachO or unknown from headers. Only ELF runs ELF checks;
  PE uses native header/security metadata. Skips and failures are reported separately.
- Triage SHA256 requires `compute_hash=true`; it deliberately reads the entire file.
- Strings scan at most 16 MiB by default (`max_scan_bytes`) and return at most
  1,000 strings (`max_strings`). PE scans code/initialized-data sections, excluding
  `.rsrc`, the resource directory, headers and overlays by default.
- `offset` and optional `length` specify absolute byte windows.
  `include_resources=true` includes resource sections; `full_scan=true` opts into
  raw scanning beyond the default input budget. Output limits remain in effect.
- Native strings supports explicit encodings/options, not arbitrary `additional_args`.
  Long individual strings are limited to 4,096 characters and marked as truncated.
- `pefile` and `capstone` are installed by `uv sync`. Python script environments
  retain their own installed packages and use BEAR's packages as a fallback.

### Tasks And Artifacts

Command execution, Python execution, strings, triage, and Ghidra endpoints accept
`async_mode=true`. They immediately return a `task_id`. Poll `GET /api/tasks/{task_id}`
or the MCP `get_task_status` tool. `GET /api/tasks?offset=0&limit=50` lists summaries.
Command/Python and Ghidra subprocess `timeout` values are seconds of process
execution, not queue waiting or project fingerprinting time.
If omitted, the server uses `bear-server --timeout`, then `BEAR_TIMEOUT`, then
300 seconds. The independent `bear-mcp --timeout` controls the HTTP read timeout
(default 300 seconds). For long jobs, use `async_mode=true` to avoid keeping
the HTTP request open.

`progress_percent` is `null` for tools without measurable progress, with `stage`,
elapsed runtime and bounded stdout/stderr previews instead. Resource batches
report actual completed/total counts, percentages and partial result pages.
`DELETE /api/tasks/{task_id}` requests cancellation. `cancel_requested=true` does
not mean cleanup has finished: wait for `status=cancelled`. Cancelling or timing
out a subprocess kills its process group, including JVM children in that group.
Post-termination pipe draining is bounded: if detached processes retain pipe
handles, BEAR returns `output_incomplete=true` rather than waiting indefinitely.
Processes that detach into separate sessions are outside process-group cleanup;
BEAR is not a process sandbox.

Small JSON responses stay inline. Larger responses use an envelope:

```json
{"success":true,"truncated":true,"artifact":{"artifact_id":"...","size_bytes":90000},"preview":"..."}
```

The artifact contains the **complete original JSON**, not just the preview.
Command stdout/stderr similarly have `stdout_artifact`/`stderr_artifact` handles
when they exceed 4 KiB previews. Read artifacts with MCP `read_artifact` or
`GET /api/artifacts/{artifact_id}?offset=0&limit=8192`. Each page contains base64
`data`, byte-based `next_offset`, and `eof`; decode and concatenate bytes before
parsing JSON or text. Binary extraction uses the same lossless interface.

### PE Resources

The MCP tools `pe_resources`, `pe_resources_extract`, and `pe_resources_batch`
wrap these endpoints (resource type `10` is RCDATA):

```text
POST /api/tools/pe/resources
{"binary":"sample.exe","resource_type":10,"offset":0,"limit":100}

POST /api/tools/pe/resources/extract
{"binary":"sample.exe","resource_type":10,"resource_id":7,"language":1033}

POST /api/tools/pe/resources/batch
{"binary":"sample.exe","resource_type":10,"operation":"sha256","limit":500,"concurrency":4}
```

Resource filters accept numeric IDs or exact names. Specify a language if the ID
has multiple variants. A source can be `binary` or `artifact_id`, but not both.
Batch operations are `extract` and `sha256`, always asynchronous, with up to 500
resources per job and four workers. Use `next_offset` for subsequent selection
pages. `result_offset`/`result_limit` limit partial/final result pages, with a full
`results_artifact` when the page omits results. Extraction defaults to 64 MiB per
resource and batches to 256 MiB total; explicit limits are capped by the schema.

### Runtime Limits

| Setting | Default | Purpose |
|---------|---------|---------|
| `BEAR_API_TOKEN` | unset | Shared Bearer token for the backend and MCP client |
| `BEAR_TIMEOUT` | 300 | Default subprocess timeout in seconds (1–86400) |
| `BEAR_TASK_WORKERS` | 4 | Concurrent async jobs |
| `BEAR_MAX_PENDING_TASKS` | 100 | Running plus queued job limit |
| `BEAR_MAX_TASKS` | 1000 | In-memory task-history cap |
| `BEAR_TASK_TTL` | 86400 | Finished-history lifetime, seconds; pruned on submission |
| `BEAR_MAX_OUTPUT_BYTES` | 268435456 | Combined subprocess stdout/stderr cap |
| `BEAR_MAX_ARTIFACT_BYTES` | 268435456 | Maximum single artifact size |
| `BEAR_ARTIFACT_DIR` | `.bear_artifacts` | Persistent output storage |
| `BEAR_GHIDRA_PROJECT_DIR` | `/var/tmp/bear_ghidra_projects_<uid>` | Persistent analyzed projects |
| `BEAR_GHIDRA_CACHE_ENABLED` | `true` | Enable Ghidra result reads and writes |
| `BEAR_CACHE_TTL` | `3600` | Expiration in seconds for both caches |
| `BEAR_CACHE_SIZE_LIMIT` | `1073741824` | Disk budget in bytes per cache |
| `BEAR_GHIDRA_BACKEND` | `auto` | Prefer PyGhidra when available; force `headless` or `pyghidra` to override |
| `BEAR_GHIDRA_MAX_SESSIONS` | `2` | Maximum concurrent PyGhidra JVMs per backend |
| `BEAR_GHIDRA_IDLE_TIMEOUT` | `900` | Idle seconds before snapshot removal |
| `BEAR_GHIDRA_HEAP_MB` | `1024` | Maximum Java heap per PyGhidra JVM in MiB |

Ghidra project paths must not contain hidden (`.name`) components. Use a real
directory owned by the BEAR user and inaccessible to other users (`0700`).
BEAR rejects a symlink at the root and group- or world-writable project roots
or per-binary directories. Artifact and project retention is manual: stop
BEAR and clear artifacts together with command
caches when old handles are no longer needed. Projects may be removed while BEAR
is stopped to reclaim disk; subsequent calls reanalyze. No total disk quota or
automatic project eviction is implemented. Task state is in-memory, does not
survive restarts, and requires a single API worker (the default). Already-running
tasks are cancelled on graceful backend shutdown, not resumed afterward.

Logs record command return codes, timeout flags, execution time, Ghidra outcomes
and task IDs/status. HTTP `200` alone still does not mean the underlying tool
succeeded: inspect the response's `success` field.

---

## Project Layout

```text
bear/
  server.py          # FastAPI backend
  mcp.py             # FastMCP server wrapper
  tasks.py           # Async queue, progress, cancellation and task routes
  command_cache.py   # Disk-backed command cache
  telemetry.py       # Command counters and rolling inspection latencies
  config.py          # Access and timeout settings
  files.py           # Directory-relative file operations
  models.py          # Pydantic request models
  analysis.py        # Bounded native analysis and PE resources
  artifacts.py       # Lossless paged outputs
  ghidra.py          # Persistent project lifecycle and locking
  ghidra_service.py  # Launcher discovery and backend selection
  ghidra_backend.py  # Inspection identity and output parsing
  ghidra_cache.py    # Verified result cache
  ghidra_sessions.py # Persistent worker lifecycle
  ghidra_worker.py   # Optional PyGhidra child process
  ui.py              # Colors, banner, log formatting
  ghidra_scripts/    # Ghidra headless Java scripts
tests/
  test_bear_server.py
  test_ghidra_sessions.py
  test_ghidra_integration.py
benchmarks/
  ghidra.py          # Generated ELF/PE fixtures and performance checks
```

---

## Supported Tools

| Category | Tools |
|----------|-------|
| Debuggers | GDB, GDB-PEDA, GDB-GEF |
| Disassemblers | Ghidra, Radare2, Objdump |
| Binary Inspection | Binwalk, Checksec, Strings, Readelf |
| Ghidra Navigation | Functions, Xrefs, Call Graph |
| Triage | File, SHA256, Checksec, ELF Header, Symbols, Strings |
| Exploit Dev | Pwntools, ROPgadget, Ropper, One-Gadget |
| Utilities | XXD, Hexdump |

---

## Legal Notice

This tool is intended for:
- Authorized penetration testing
- CTF competitions
- Security research on owned systems
- Educational purposes

**Do not use on systems without explicit authorization.**

---

## License

BEAR is derived from [HexStrike AI](https://github.com/0x4m4/hexstrike-ai).
See the [MIT License](LICENSE) for copyright notices and terms.
