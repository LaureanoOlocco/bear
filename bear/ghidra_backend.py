"""Static inspection contract shared by headless imports and warm workers."""

import hashlib
import json
import mmap
import os
import re
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from bear.artifacts import DEFAULT_MAX_OUTPUT_BYTES, artifact_path
from bear.ghidra import build_command, validate_args

SCRIPTS = Path(__file__).with_name("ghidra_scripts")
START = b"===BEAR_JSON_START==="
END = b"===BEAR_JSON_END==="


def parse_output(output: bytes | bytearray | mmap.mmap, metrics: dict, *, imported: bool | None) -> dict:
    """Only decode the JSON region. Marker text inside a JSON string is legal."""
    start = output.find(START)
    end = output.rfind(END)
    if start < 0 or end <= start:
        raise ValueError("Ghidra output did not include BEAR JSON markers")
    if imported is not None:
        if (output.find(b"REPORT: Save succeeded", end) < 0
                or (imported and output.find(b"REPORT: Import succeeded", end) < 0)):
            raise ValueError("Ghidra did not confirm successful project save/import")
        header = output[:min(start, 128 * 1024)]
        startup = re.search(rb"Headless startup complete \((\d+) ms\)", header)
        analysis = re.search(rb"Total Time\s+([\d.]+) secs", header)
        if startup:
            metrics["headless_startup_ms"] = int(startup[1])
        if analysis:
            metrics["analysis_ms"] = float(analysis[1]) * 1000
    payload = json.loads(output[start + len(START):end])
    if not isinstance(payload, dict):
        raise ValueError("Ghidra output did not contain a JSON object")
    rows = payload.get("functions", [])
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        raise ValueError("Invalid Ghidra function list")
    return payload


@dataclass(frozen=True)
class Inspection:
    binary: str
    resolved_binary: str
    mode: str
    script: str
    args: tuple[str, ...]
    timeout: int

    def identity(self, backend: str) -> dict:
        validate_args(self.args)
        # Ghidra compiles the script directory as one source bundle.
        sources = hashlib.sha256()
        for script in sorted(SCRIPTS.glob("*.java")):
            sources.update(script.name.encode())
            sources.update(hashlib.sha256(script.read_bytes()).digest())
        return {
            "backend": backend, "binary": self.binary, "mode": self.mode,
            "script": self.script, "args": self.args,
            "script_sha256": sources.hexdigest(),
            "max_output": os.getenv("BEAR_MAX_OUTPUT_BYTES", str(DEFAULT_MAX_OUTPUT_BYTES)),
            "max_artifact": os.getenv("BEAR_MAX_ARTIFACT_BYTES", str(DEFAULT_MAX_OUTPUT_BYTES)),
        }

    def response(self, inspected: dict) -> dict:
        if self.mode in ("functions", "decompile", "disassemble") and "functions" not in inspected:
            raise ValueError("Missing Ghidra function list")
        if self.mode == "decompile" and len(self.args) > 1 and len(inspected["functions"]) != len(self.args) - 1:
            raise ValueError("Incomplete Ghidra decompilation batch")
        if self.mode in ("decompile", "disassemble"):
            key = "decompiled" if self.mode == "decompile" else "disassembled"
            target = list(self.args[1:]) if len(self.args) > 1 else self.args[0]
            return {"success": True, "binary": self.binary, "function": target, key: inspected}
        return {**inspected, "success": True, "mode": self.mode}

    def headless(self, launcher: str, project: Path, reuse: bool, execute: Callable,
                 progress: Callable, check_cancelled: Callable, metrics: dict) -> dict:
        command = build_command(launcher, self.resolved_binary, project, reuse, self.script, list(self.args))
        start = time.monotonic()
        result = execute(command, use_cache=False, timeout=self.timeout)
        metrics["process_ms"] = round((time.monotonic() - start) * 1000, 3)
        check_cancelled()
        if (not result.get("success") or result.get("timed_out") or result.get("cancelled")
                or result.get("return_code", 0) != 0 or result.get("output_incomplete")):
            return {"success": False, "error": f"Ghidra {self.mode} failed or produced no output",
                    "details": result}
        progress(stage="parsing")
        start = time.monotonic()
        try:
            if result.get("stdout_artifact"):
                path = artifact_path(result["stdout_artifact"]["artifact_id"])
                with path.open("rb") as source, mmap.mmap(source.fileno(), 0, access=mmap.ACCESS_READ) as out:
                    inspected = parse_output(out, metrics, imported=not reuse)
            else:
                inspected = parse_output(result.get("stdout", "").encode(), metrics, imported=not reuse)
            response = self.response(inspected)
        except (ValueError, OSError, KeyError, RecursionError) as exc:
            failure = {"success": False, "error": f"Failed to parse Ghidra {self.mode} output: {exc}",
                       "raw_output": result.get("stdout", "")}
            for field in ("stderr", "stdout_artifact", "stderr_artifact"):
                if result.get(field):
                    failure[field] = result[field]
            return failure
        metrics["parse_ms"] = round((time.monotonic() - start) * 1000, 3)
        return response
