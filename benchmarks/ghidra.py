"""Run with `python -m benchmarks.ghidra`. Never executes the generated files."""

import argparse
import json
import logging
import os
import platform
import subprocess
import tempfile
import threading
import time
from collections import defaultdict
from pathlib import Path

import psutil

from bear import __version__
from bear.telemetry import percentiles


def fixture(root: Path, size: int, fmt: str) -> Path:
    """Build a freestanding binary with a predictable set of arithmetic functions."""
    source = "".join(f"int add{i}(int a) {{ return a + {i}; }}\n" for i in range(size))
    source += "int main(void) { int n = 0;\n"
    source += "".join(f"n = add{i}(n);\n" for i in range(size)) + "return n; }\n"
    obj = root / "fixture.o"
    output = root / f"sum-{size}.{fmt}"
    subprocess.run(["gcc", "-O0", "-ffreestanding", "-fno-pie", "-fno-ident", "-fno-stack-protector",
                    "-fno-asynchronous-unwind-tables", "-x", "c", "-c", "-o", str(obj), "-"],
                   input=source.encode(), timeout=60, check=True)
    target = ["-m", "i386pep", "--no-insert-timestamp"] if fmt == "pe" else ["-m", "elf_x86_64"]
    subprocess.run(["ld", *target, "-e", "main", "-o", str(output), str(obj)], timeout=60, check=True)
    return output


def sample_resources(stop: threading.Event, metrics: dict) -> None:
    root = psutil.Process()
    previous = {}
    last = time.monotonic()
    while True:
        rss, current = 0, {}
        for proc in [root, *root.children(recursive=True)]:
            try:
                rss += proc.memory_info().rss
                cpu = proc.cpu_times()
                current[proc.pid] = cpu.user + cpu.system
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        now = time.monotonic()
        if previous:
            delta = sum(v - previous.get(k, v) for k, v in current.items())
            peak = round(100 * delta / (now - last), 1)
            metrics["peak_cpu_percent"] = max(peak, metrics.get("peak_cpu_percent", 0))
        previous, last = current, now
        metrics["peak_rss_mib"] = max(round(rss / 2**20, 1), metrics.get("peak_rss_mib", 0))
        if stop.wait(0.05):
            return


def measure(binary: Path, backend: str, phase: str, query: tuple, rows: list[dict]) -> dict:
    from bear.server import run_ghidra

    os.environ["BEAR_GHIDRA_BACKEND"] = backend
    os.environ["BEAR_GHIDRA_CACHE_ENABLED"] = str(phase in ("fill", "hit"))
    metrics = {"fixture": binary.name, "phase": phase, "mode": query[0]}
    stop = threading.Event()
    sampler = threading.Thread(target=sample_resources, args=(stop, metrics))
    sampler.start()
    try:
        result = run_ghidra({"binary": str(binary)}, *query, metrics=metrics)
        if not result.get("success"):
            raise RuntimeError(f"{metrics}: {result.get('error')}")
        if (metrics["cache"] == "hit") != (phase == "hit"):
            raise RuntimeError(f"Unexpected cache status: {metrics}")
        if metrics["project_reused"] != (phase != "import"):
            raise RuntimeError(f"Unexpected project reuse: {metrics}")
        if phase != "hit" and metrics.get("backend") != backend:
            raise RuntimeError(f"Unexpected backend: {metrics}")
        if ("jvm_ms" in metrics) != (phase == "worker_start"):
            raise RuntimeError(f"Unexpected JVM startup: {metrics}")
        start = time.monotonic()
        metrics["json_bytes"] = len(json.dumps(result, separators=(",", ":")).encode())
        metrics["serialization_ms"] = round((time.monotonic() - start) * 1000, 3)
    finally:
        stop.set()
        sampler.join()
    rows.append(metrics)
    return result


def benchmark(binary: Path, repeats: int, pyghidra: bool, rows: list[dict]) -> None:
    listing = ("functions", "InspectBinary.java", "functions")
    cold = measure(binary, "headless", "import", listing, rows)
    target = "0x" + cold["functions"][0]["address"]
    cases = [listing, ("decompile", "DecompileFunction.java", target),
             ("xrefs", "InspectBinary.java", "xrefs", [target, "to", "address"])]
    reference = {"functions": cold}
    for backend in (["headless", "pyghidra"] if pyghidra else ["headless"]):
        if backend == "pyghidra" and measure(binary, backend, "worker_start", listing, rows) != cold:
            raise RuntimeError("Function lists differ across backends")
        for query in cases:
            for _ in range(repeats):
                result = measure(binary, backend, backend, query, rows)
                if result != reference.setdefault(query[0], result):
                    raise RuntimeError(f"Output mismatch: {backend} {query[0]}")
    for query in cases:
        for phase in ["fill", *(["hit"] * repeats)]:
            if measure(binary, backend, phase, query, rows) != reference[query[0]]:
                raise RuntimeError(f"Cache mismatch: {query[0]}")


def summarize(rows: list[dict]) -> list[dict]:
    groups = defaultdict(list)
    for row in rows:
        groups[row["fixture"], row["phase"], row["mode"]].append(row["elapsed_ms"])
    return [{"fixture": name, "phase": phase, "mode": mode, **percentiles(times)}
            for (name, phase, mode), times in groups.items()]


def regressions(summary: list[dict]) -> list[str]:
    """Compare like queries on the same machine, excluding cold starts."""
    reference = {(row["fixture"], row["mode"]): row["p50_ms"]
                 for row in summary if row["phase"] == "headless"}
    failures = []
    for row in summary:
        if row["phase"] in {"pyghidra", "hit"}:
            key = row["fixture"], row["mode"]
            if row["p50_ms"] >= reference[key]:
                failures.append(f"{key[0]} {key[1]}: {row['phase']} median >= headless median")
    return failures


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pyghidra", action="store_true", help="also verify warm-worker parity")
    parser.add_argument("--check-speedup", action="store_true",
                        help="fail if warm or cached medians do not improve on repeated headless calls")
    parser.add_argument("--repeats", type=int, default=3)
    parser.add_argument("--sizes", nargs="+", type=int, default=[8, 128])
    parser.add_argument("--formats", nargs="+", choices=["elf", "pe"], default=["elf", "pe"])
    args = parser.parse_args()
    if args.repeats < 1 or not all(1 <= size <= 10000 for size in args.sizes):
        parser.error("repeats must be positive; fixture sizes must be 1..10000")
    if args.check_speedup and args.repeats < 3:
        parser.error("--check-speedup requires at least 3 repeats")
    logging.basicConfig(level=logging.WARNING)
    rows = []
    with tempfile.TemporaryDirectory(prefix="bear-bench-") as tmp:
        root = Path(tmp)
        for key in ("CACHE_DIR", "ARTIFACT_DIR", "GHIDRA_PROJECT_DIR"):
            os.environ["BEAR_" + key] = str(root / key)
        from bear.server import ghidra_sessions

        for size in dict.fromkeys(args.sizes):
            for fmt in dict.fromkeys(args.formats):
                try:
                    benchmark(fixture(root, size, fmt), args.repeats, args.pyghidra, rows)
                finally:
                    ghidra_sessions.close()
    summary = summarize(rows)
    failures = regressions(summary)
    print(json.dumps({"bear": __version__, "python": platform.python_version(), "machine": platform.machine(),
                      "summary": summary, "regressions": failures, "runs": rows}, indent=2))
    if args.check_speedup and failures:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
