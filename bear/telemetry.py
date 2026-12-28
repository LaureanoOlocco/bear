"""Thread-safe command counters and bounded, per-operation inspection timings."""

import math
import statistics
import threading
import time
from collections import defaultdict, deque

import psutil

WINDOW = 256


def percentiles(times: list[float]) -> dict:
    ordered = sorted(times)
    return {"n": len(ordered), "p50_ms": statistics.median(ordered),
            "p95_ms": ordered[math.ceil(len(ordered) * 0.95) - 1]}


class TelemetryCollector:
    def __init__(self):
        self._lock = threading.Lock()
        self.start_time = time.time()
        self._commands = 0
        self._successes = 0
        self._execution_time = 0.0
        self._inspections = defaultdict(lambda: deque(maxlen=WINDOW))

    def record_execution(self, success: bool, execution_time: float) -> None:
        with self._lock:
            self._commands += 1
            self._successes += int(success)
            self._execution_time += execution_time

    def record_inspection(self, mode: str, metrics: dict, success: bool) -> None:
        # Group by fixed internal labels. Never retain paths, queries or output.
        if metrics.get("cache") == "hit":
            phase = "hit"
        elif not metrics.get("project_reused"):
            phase = "import"
        elif "jvm_ms" in metrics:
            phase = "worker_start"
        else:
            phase = metrics["backend"]
        with self._lock:
            self._inspections[mode, phase].append((metrics["elapsed_ms"], success))

    def get_stats(self) -> dict:
        with self._lock:
            total = self._commands
            success_rate = self._successes / total * 100 if total else 0
            avg_time = self._execution_time / total if total else 0
            windows = {key: list(values) for key, values in self._inspections.items()}
        inspections = []
        for (mode, phase), samples in sorted(windows.items()):
            times = [elapsed for elapsed, _ in samples]
            inspections.append({"mode": mode, "phase": phase, **percentiles(times),
                                "failures": sum(not success for _, success in samples)})
        return {
            "uptime_seconds": time.time() - self.start_time,
            "commands_executed": total,
            "success_rate": f"{success_rate:.1f}%",
            "average_execution_time": f"{avg_time:.2f}s",
            "system_metrics": {
                "cpu_percent": psutil.cpu_percent(interval=None),
                "memory_percent": psutil.virtual_memory().percent,
                "disk_usage": psutil.disk_usage("/").percent,
            },
            "ghidra": {"window": WINDOW, "inspections": inspections},
        }
