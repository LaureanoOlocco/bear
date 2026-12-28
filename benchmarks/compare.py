"""Compare BEAR 1.5 and 2.0 tool latency through in-process MCP and FastAPI."""

import argparse
import asyncio
import hashlib
import json
import logging
import os
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path


async def run(binary: Path, repeats: int) -> dict:
    from fastapi.testclient import TestClient
    from fastmcp import Client

    from bear import __version__, mcp, server
    from bear.artifacts import artifact_path

    legacy = __version__ == "1.5.0"
    timings = {}
    signatures = {}
    backend = mcp.BearClient("http://127.0.0.1")
    with backend.session, TestClient(server.app, base_url=backend.server_url,
                                     client=("127.0.0.1", 50000)) as api:
        def request(method, url, *, timeout, allow_redirects, **kwargs):
            return api.request(method, url, follow_redirects=allow_redirects, **kwargs)

        backend.session.request = request
        async with Client(mcp.setup_mcp_server(backend)) as client:
            async def measure(phase, mode, **arguments):
                args = {"binary": str(binary), **arguments}
                start = time.perf_counter()
                reply = await client.call_tool("ghidra_" + mode, args)
                elapsed = round((time.perf_counter() - start) * 1000, 3)
                result = reply.structured_content
                if result.get("truncated"):
                    # Verify the full response outside the timed MCP call.
                    result = json.loads(artifact_path(result["artifact"]["artifact_id"]).read_bytes())
                if not result.get("success"):
                    raise RuntimeError(f"{phase} {mode}: {result.get('error')}")
                digest = hashlib.sha256(json.dumps(result, sort_keys=True).encode()).hexdigest()
                if digest != signatures.setdefault(mode, digest):
                    raise RuntimeError(f"Inconsistent {phase} {mode} response")
                timings.setdefault(phase, {}).setdefault(mode, []).append(elapsed)
                return result

            listing = await measure("import", "functions")
            target = "0x" + listing["functions"][0]["address"]
            cases = {"functions": {}, "decompile": {"function": target},
                     "xrefs": {"target": target, "direction": "to", "target_type": "address"}}
            for phase in (["headless"] if legacy else ["headless", "pyghidra", "hit"]):
                if phase == "pyghidra":
                    os.environ["BEAR_GHIDRA_BACKEND"] = "pyghidra"
                    await measure("worker_start", "functions")
                if phase == "hit":
                    os.environ["BEAR_GHIDRA_CACHE_ENABLED"] = "true"
                for mode, params in cases.items():
                    if phase == "hit":
                        await measure("fill", mode, **params)
                    for _ in range(repeats):
                        await measure(phase, mode, **params)
            if not legacy and server.ghidra_cache.stats()["hits"] != repeats * len(cases):
                raise RuntimeError("Unexpected number of cache hits")
    return {"version": __version__, "digests": signatures, "timings_ms": timings}


def compare(baseline: Path, size: int, repeats: int) -> dict:
    from benchmarks.ghidra import fixture

    results = {}
    with tempfile.TemporaryDirectory(prefix="bear-compare-") as tmp:
        root = Path(tmp)
        for fmt in ("elf", "pe"):
            binary = fixture(root, size, fmt)
            runs = []
            for code, version in ((baseline, "1.5.0"), (Path(__file__).resolve().parents[1], "2.0.0")):
                # Separate interpreters and independent projects; identical input bytes and paths.
                with tempfile.TemporaryDirectory(dir=root) as temp:
                    env = {**os.environ, "PYTHONPATH": str(code), "BEAR_GHIDRA_BACKEND": "headless",
                           "BEAR_GHIDRA_CACHE_ENABLED": "false"}
                    env.pop("BEAR_API_TOKEN", None)
                    for key in ("CACHE_DIR", "ARTIFACT_DIR", "GHIDRA_PROJECT_DIR"):
                        env["BEAR_" + key] = str(Path(temp) / key)
                    raw = subprocess.check_output(
                        [sys.executable, str(Path(__file__).resolve()), "--worker", str(binary), str(repeats)],
                        cwd=temp, env=env,
                    )
                    run_data = json.loads(raw)
                    if run_data["version"] != version:
                        raise RuntimeError(f"Expected BEAR {version} at {code}")
                    runs.append(run_data)
            if runs[0]["digests"] != runs[1]["digests"]:
                raise RuntimeError(f"Version mismatch in {fmt} inspection results")
            results[binary.name] = {run["version"]: run["timings_ms"] for run in runs}
    return results


def markdown(results: dict) -> str:
    """Show per-fixture medians and ratios; keep startup separate from repeated calls."""
    lines = [
        "Median latency per MCP call (ms). Speedups use 1.5.0 as the baseline.",
        "",
        "| Fixture | Operation | 1.5.0 headless | 2.0.0 headless | 2.0.0 warm | Warm speedup | 2.0.0 hit | Hit speedup |",
        "|---|---|---:|---:|---:|---:|---:|---:|",
    ]
    startup = [
        "| Fixture | 1.5.0 import (s) | 2.0.0 import (s) | 2.0.0 worker startup (s) |",
        "|---|---:|---:|---:|",
    ]
    for name, versions in results.items():
        old, new = versions["1.5.0"], versions["2.0.0"]
        for mode in ("functions", "decompile", "xrefs"):
            base = statistics.median(old["headless"][mode])
            headless, warm, hit = (statistics.median(new[phase][mode])
                                   for phase in ("headless", "pyghidra", "hit"))
            lines.append(f"| {name} | {mode} | {base:,.1f} | {headless:,.1f} | {warm:,.1f} | "
                         f"{base / warm:,.1f}× | {hit:,.2f} | {base / hit:,.1f}× |")
        startup.append(f"| {name} | {old['import']['functions'][0] / 1000:.2f} | "
                       f"{new['import']['functions'][0] / 1000:.2f} | "
                       f"{new['worker_start']['functions'][0] / 1000:.2f} |")
    return "\n".join([*lines, "", "One startup sample per fixture, including the first listing.", "", *startup])


if __name__ == "__main__":
    logging.basicConfig(level=logging.WARNING)
    if sys.argv[1:2] == ["--worker"]:
        print(json.dumps(asyncio.run(run(Path(sys.argv[2]), int(sys.argv[3])))))
    else:
        parser = argparse.ArgumentParser(description=__doc__)
        source = parser.add_mutually_exclusive_group(required=True)
        source.add_argument("--baseline", type=Path, help="Trusted BEAR 1.5.0 checkout")
        source.add_argument("--report", type=Path, help="Render a saved comparison JSON as Markdown")
        parser.add_argument("--size", type=int, default=1024)
        parser.add_argument("--repeats", type=int, default=3)
        options = parser.parse_args()
        if options.report:
            print(markdown(json.loads(options.report.read_text(encoding="utf-8"))))
        else:
            if not (options.baseline / "bear/server.py").is_file():
                parser.error("Missing BEAR 1.5.0 source tree")
            if not 1 <= options.size <= 10000 or options.repeats < 1:
                parser.error("Use 1..10000 functions and positive repeats")
            print(json.dumps(compare(options.baseline.resolve(), options.size, options.repeats), indent=2))
