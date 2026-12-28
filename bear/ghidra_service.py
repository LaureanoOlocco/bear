"""Select and run a verified Ghidra inspection independently of the HTTP layer."""

import glob
import logging
import os
import shutil
import time
from collections.abc import Callable
from pathlib import Path

from bear.ghidra import run_project
from bear.ghidra_backend import Inspection
from bear.ghidra_cache import ResultCache, cache_enabled
from bear.ghidra_sessions import SessionPool
from bear.telemetry import TelemetryCollector

logger = logging.getLogger(__name__)


def find_ghidra_headless() -> str | None:
    """Resolve an executable without launching Ghidra."""
    candidates = [
        shutil.which("analyzeHeadless"),
        os.environ.get("GHIDRA_HEADLESS"),
        os.path.expanduser("~/Documents/ghidra/ghidra_12.0_PUBLIC_20251205/ghidra_12.0_PUBLIC/support/analyzeHeadless"),
        "/opt/ghidra/support/analyzeHeadless",
        "/usr/local/ghidra/support/analyzeHeadless",
    ]
    for path in candidates:
        if path and os.path.isfile(path) and os.access(path, os.X_OK):
            return path
    for pattern in (
        "~/Ghidra/*", "~/ghidra/*", "~/Documents/ghidra/*/*", "~/Documents/ghidra/*",
        "~/ghidra*", "/opt/ghidra*", "/opt/ghidra/*/*",
    ):
        for path in glob.glob(os.path.expanduser(pattern + "/support/analyzeHeadless")):
            if os.path.isfile(path) and os.access(path, os.X_OK):
                return path
    return None


def configured_backend() -> str:
    backend = os.getenv("BEAR_GHIDRA_BACKEND", "headless")
    if backend not in {"headless", "pyghidra"}:
        raise ValueError("BEAR_GHIDRA_BACKEND must be headless or pyghidra")
    if backend == "pyghidra":
        from importlib.util import find_spec

        if find_spec("pyghidra") is None or find_spec("jpype") is None:
            raise ValueError("PyGhidra requires the pyghidra extra: uv run --extra pyghidra bear-server")
    return backend


def run_inspection(request: Inspection, launcher: Path, *, sessions: SessionPool, cache: ResultCache,
                   execute: Callable, check_cancelled: Callable[[], None], progress: Callable,
                   telemetry: TelemetryCollector, metrics: dict | None = None) -> dict:
    started = time.monotonic()
    metrics = metrics if metrics is not None else {}
    backend = configured_backend()
    query = request.identity(backend)

    def inspect(project: Path, reuse: bool) -> dict:
        if reuse and backend == "pyghidra":
            metrics["backend"] = backend
            return sessions.inspect(launcher, project, query["script_sha256"], request, check_cancelled, metrics)
        metrics["backend"] = "headless"
        return request.headless(str(launcher), project, reuse, execute, progress, check_cancelled, metrics)

    result = run_project(request.resolved_binary, str(launcher), inspect, check_cancelled, progress,
                         query=query, cache=cache if cache_enabled() else None, metrics=metrics,
                         snapshot=backend == "pyghidra")
    if result.get("success"):
        # A semantic error does not invalidate a successfully saved analysis.
        payload = result.get("decompiled", result.get("disassembled", result))
        rows = payload.get("functions", [])
        failures = sum(bool(row.get("error")) for row in rows)
        if payload.get("error") or failures:
            result = {**result, "success": False,
                      "error": payload.get("error") or f"{failures} function(s) failed",
                      "partial": 0 < failures < len(rows)}
    metrics["elapsed_ms"] = round((time.monotonic() - started) * 1000, 3)
    telemetry.record_inspection(request.mode, metrics, bool(result.get("success")))
    logger.info("Ghidra mode=%s success=%s metrics=%s", request.mode, result.get("success"), metrics)
    return result
