"""Select and run a verified Ghidra inspection independently of the HTTP layer."""

import glob
import importlib.metadata
import importlib.util
import logging
import os
import re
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


def _ghidra_version(launcher: Path) -> str | None:
    properties = launcher.parent.parent / "Ghidra" / "application.properties"
    try:
        if not properties.is_file():
            return None
        with properties.open("rb") as stream:
            match = re.search(rb"(?m)^application\.version[ \t]*=[ \t]*(\d{1,4}(?:\.\d{1,4}){1,3})"
                              rb"(?:-[\w.-]+)?[ \t]*\r?$", stream.read(65536))
    except OSError:
        return None
    return match[1].decode("ascii") if match else None


def _pyghidra_issue(launcher: Path | None, version: str | None) -> str | None:
    """Check prerequisites without importing JPype or starting Java in the API process."""
    if launcher is None:
        return "Ghidra analyzeHeadless not found. Set GHIDRA_HEADLESS."
    for module in ("pyghidra", "jpype", "_jpype"):
        if importlib.util.find_spec(module) is None:
            return f"Missing {module}. Install the pyghidra extra on the BEAR server."
    # PyGhidra 3.1 requires Ghidra >= 12.0 and its bundled Java module.
    if version is None or int(version.partition(".")[0]) < 12:
        return "PyGhidra requires a detectable Ghidra version of 12.0 or newer."
    jar = launcher.parent.parent / "Ghidra" / "Features" / "PyGhidra" / "lib" / "PyGhidra.jar"
    if not jar.is_file():
        return "The Ghidra installation is missing PyGhidra.jar."
    return None


def _configured_backend() -> str:
    return os.getenv("BEAR_GHIDRA_BACKEND", "auto")


def _select_backend(configured: str, issue: str | None) -> str:
    if configured == "auto":
        return "headless" if issue else "pyghidra"
    if configured == "pyghidra" and issue:
        raise ValueError(issue)
    if configured not in {"headless", "pyghidra"}:
        raise ValueError("BEAR_GHIDRA_BACKEND must be auto, headless or pyghidra")
    return configured


def _package_version(package: str) -> str | None:
    try:
        return importlib.metadata.version(package)
    except importlib.metadata.PackageNotFoundError:
        return None


def pyghidra_status(launcher: Path | None, sessions: SessionPool) -> dict:
    """Describe the server's choice for the next uncached, already analyzed project."""
    configured = _configured_backend()
    version = _ghidra_version(launcher) if launcher else None
    issue = _pyghidra_issue(launcher, version)
    try:
        selected = _select_backend(configured, issue) if launcher else None
        error = None if launcher else issue
    except ValueError as exc:
        selected, error = None, str(exc)
    return {
        "success": selected is not None,
        "error": error,
        "configured_backend": configured,
        "effective_backend": selected,
        "initial_import_backend": "headless" if launcher else None,
        "headless_available": launcher is not None,
        "ghidra_version": version,
        "pyghidra_available": issue is None,
        "pyghidra_unavailable_reason": issue,
        "pyghidra_version": _package_version("pyghidra"),
        "jpype_version": _package_version("jpype1"),
        "cache_enabled": cache_enabled(),
        "sessions": sessions.stats(),
        "custom_scripts": False,
        "inspection_tools": ["ghidra_functions", "ghidra_decompile", "ghidra_disassemble",
                             "ghidra_xrefs", "ghidra_callgraph"],
    }


def run_inspection(request: Inspection, launcher: Path, *, sessions: SessionPool, cache: ResultCache,
                   execute: Callable, check_cancelled: Callable[[], None], progress: Callable,
                   telemetry: TelemetryCollector, metrics: dict | None = None) -> dict:
    started = time.monotonic()
    metrics = metrics if metrics is not None else {}
    configured = _configured_backend()
    issue = None if configured == "headless" else _pyghidra_issue(launcher, _ghidra_version(launcher))
    backend = _select_backend(configured, issue)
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
