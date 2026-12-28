# Ghidra performance: BEAR 1.5.0 vs 2.0.0

With the optional JVM already open, single-function decompilation fell from
6.3–6.6 seconds to about 250 ms. Repeating the same query from cache took
7–8 ms. Headless calls without a cache hit still took around six seconds;
the full function listing was slightly slower on both fixtures.

Median latency per MCP call (ms). Speedups use 1.5.0 as the baseline.

| Fixture | Operation | 1.5.0 headless | 2.0.0 headless | 2.0.0 warm | Warm speedup | 2.0.0 hit | Hit speedup |
|---|---|---:|---:|---:|---:|---:|---:|
| sum-1024.elf | functions | 5,978.5 | 6,443.1 | 80.6 | 74.2× | 28.84 | 207.3× |
| sum-1024.elf | decompile | 6,601.3 | 6,087.4 | 251.8 | 26.2× | 8.12 | 813.2× |
| sum-1024.elf | xrefs | 6,629.8 | 5,927.2 | 18.6 | 357.2× | 5.59 | 1,185.8× |
| sum-1024.pe | functions | 6,028.7 | 6,182.5 | 104.4 | 57.7× | 27.40 | 220.0× |
| sum-1024.pe | decompile | 6,262.8 | 6,455.1 | 249.2 | 25.1× | 6.99 | 896.1× |
| sum-1024.pe | xrefs | 5,855.5 | 5,737.2 | 15.5 | 377.6× | 5.46 | 1,073.2× |

One startup sample per fixture, including the first listing.

| Fixture | 1.5.0 import (s) | 2.0.0 import (s) | 2.0.0 worker startup (s) |
|---|---:|---:|---:|
| sum-1024.elf | 13.00 | 10.83 | 6.71 |
| sum-1024.pe | 15.33 | 14.08 | 6.95 |

The worker starts on the first uncached PyGhidra query against an already
analyzed project. [Raw timings](comparison.json) include cache fills. To
regenerate the tables without running Ghidra, use
`python -m benchmarks.compare --report benchmarks/comparison.json`.

## Comparing MCP calls

The comparison uses BEAR 1.5.0 (`922c118`) and 2.0.0 (`214f4ed`) on Linux
x86-64 with Python 3.13.13, Ghidra 12.1 and PyGhidra 3.1.0. GCC 15.2.0 and
GNU ld 2.46 build a freestanding ELF and PE with 1,024 simple arithmetic
functions and a main routine. The benchmark never executes either binary.

Each version gets a separate Python process, project and cache. Both analyze
the same files at the same paths. `functions` requests the complete listing.
`decompile` requests the first function by address and `xrefs` requests incoming
references to that address. The runner compares full JSON responses, including
the contents of large artifacts, across versions and backends.

The timer starts at `Client.call_tool` and ends when the MCP reply arrives.
The client and API run in process, so these measurements include the FastMCP
and FastAPI wrappers and creation of response artifacts. They exclude network,
stdio transport, model latency and subsequent artifact downloads.

**How to read the columns:** headless reopens an analyzed project with the
result cache disabled. Warm PyGhidra uses an already open JVM, also without the
result cache. A hit repeats a query whose result was stored by a prior call.
Speedups divide the 1.5.0 median by each 2.0.0 median. Three repetitions per
operation provide a local comparison; they do not establish tail latency.

## Backend only

These are independent measurements using `benchmarks.ghidra` on the same
machine with the same fixture settings. They time the 2.0.0 inspection pipeline
before HTTP/MCP serialization. Values are medians of three calls.

| Format | Operation | Headless (ms) | Warm PyGhidra (ms) | Hit (ms) |
|---|---|---:|---:|---:|
| ELF | List functions | 6,982.8 | 49.9 | 6.12 |
| ELF | Decompile one function | 6,943.7 | 258.2 | 3.02 |
| ELF | Incoming references | 7,302.3 | 15.2 | 3.17 |
| PE | List functions | 6,242.5 | 47.1 | 3.76 |
| PE | Decompile one function | 6,447.6 | 245.2 | 3.05 |
| PE | Incoming references | 5,644.6 | 13.6 | 2.89 |

In this run, the combined RSS of the benchmark and its child processes
peaked at 807 MiB during import and 510 MiB during warm queries. The sampler
ran every 50 ms. Each live worker retains memory between requests and uses
a private disk copy of the project until shutdown or idle eviction.

## Reproduce

From the 2.0.0 repository root, with the Ghidra launcher discoverable and GNU
ld supporting `i386pep`, extract only the trusted 1.5.0 package into a temporary
directory. Both versions use the same Python dependencies.

```bash
baseline=$(mktemp -d)
git archive 922c118589d830d1a3000c2d9e9f2cc2495b9027 bear | tar -x -C "$baseline"
uv run --locked --extra pyghidra python -m benchmarks.compare \
  --baseline "$baseline" --size 1024 --repeats 3 > comparison.json
uv run --locked --extra pyghidra python -m benchmarks.compare --report comparison.json
```

For backend timings and resource samples:

```bash
uv run --locked --extra pyghidra python -m benchmarks.ghidra \
  --pyghidra --sizes 1024 --repeats 3 --check-speedup > backend.json
```

To assess a specific workload, account for input size, function complexity,
project size, cache hit rate and the number of calls per session. Each
successful lookup still reads the binary twice to verify its identity.
