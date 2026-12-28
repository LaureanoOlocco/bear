"""Bounded PyGhidra subprocesses. A JVM owns a disposable project snapshot."""

import json
import math
import os
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable
from pathlib import Path

from bear.artifacts import DEFAULT_MAX_OUTPUT_BYTES
from bear.ghidra_backend import Inspection, parse_output

TIMINGS = {"jvm_ms", "open_snapshot_ms", "script_ms"}


class Worker:
    def __init__(self, launcher: Path, project: Path, heap_mb: int):
        self.busy = False
        self.timer: threading.Timer | None = None
        self.directory = tempfile.TemporaryDirectory(dir=project.parent, prefix="session-")
        snapshot = Path(self.directory.name) / "snapshot"
        try:
            self.channel, child = socket.socketpair()
            with child:
                self.process = subprocess.Popen(
                    [sys.executable, "-m", "bear.ghidra_worker", str(child.fileno()),
                     str(launcher.parent.parent), str(project), str(snapshot), str(heap_mb)],
                    cwd=Path(__file__).resolve().parent.parent,
                    start_new_session=True, pass_fds=(child.fileno(),), stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    env={k: v for k, v in os.environ.items() if k != "BEAR_API_TOKEN"},
                )
        except BaseException:
            if hasattr(self, "channel"):
                self.channel.close()
            self.directory.cleanup()
            raise

    def close(self) -> None:
        if self.timer:
            self.timer.cancel()
        self.channel.close()
        try:
            self.process.wait(timeout=0.5)
        except subprocess.TimeoutExpired:
            pass
        # A crashed JVM can leave its native decompiler in the process group.
        try:
            os.killpg(self.process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        self.process.wait(timeout=5)
        self.directory.cleanup()

    def inspect(self, request: Inspection, check: Callable[[], None], metrics: dict) -> dict:
        limit = int(os.getenv("BEAR_MAX_OUTPUT_BYTES", DEFAULT_MAX_OUTPUT_BYTES))
        message = json.dumps([request.script, request.args, limit], ensure_ascii=False).encode() + b"\n"
        if len(message) > 65536:
            raise ValueError("Ghidra inspection arguments exceed 64 KiB")
        start = time.monotonic()
        self.channel.settimeout(0.1)
        self.channel.sendall(message)
        buffer = bytearray()
        size = None
        while size is None or len(buffer) < size:
            check()
            if time.monotonic() - start >= request.timeout:
                raise TimeoutError("PyGhidra inspection timed out")
            try:
                chunk = self.channel.recv(65536)
            except TimeoutError:
                continue
            if not chunk:
                raise ConnectionError("PyGhidra worker stopped")
            buffer.extend(chunk)
            if size is None:
                if b"\n" not in buffer:
                    if len(buffer) > 4096:
                        raise ValueError("Invalid PyGhidra header")
                    continue
                header, _, buffer = buffer.partition(b"\n")
                if len(header) > 4096:
                    raise ValueError("Invalid PyGhidra header")
                reply = json.loads(header)
                if isinstance(reply, dict):
                    raise ValueError(f"PyGhidra worker failed: {reply.get('failure')}")
                if not isinstance(reply, list) or len(reply) != 2 or not isinstance(reply[1], dict):
                    raise ValueError("Invalid PyGhidra response")
                size, timings = reply
                if type(size) is not int or not 0 <= size <= limit:
                    raise ValueError("Invalid PyGhidra result size")
                if any(key not in TIMINGS or type(value) not in (float, int) or not 0 <= value < math.inf
                       for key, value in timings.items()):
                    raise ValueError("Invalid PyGhidra timings")
                metrics.update(timings)
        if len(buffer) != size:
            raise ValueError("Unexpected data after PyGhidra result")
        metrics["process_ms"] = round((time.monotonic() - start) * 1000, 3)
        start = time.monotonic()
        payload = parse_output(buffer, metrics, imported=None)
        metrics["parse_ms"] = round((time.monotonic() - start) * 1000, 3)
        return request.response(payload)


class SessionPool:
    """Serialize each snapshot, evict idle sessions first and bound the JVM count."""

    def __init__(self, capacity: int, idle_seconds: int, heap_mb: int):
        if min(capacity, idle_seconds, heap_mb) <= 0:
            raise ValueError("Ghidra session settings must be positive")
        self.capacity = capacity
        self.idle_seconds = idle_seconds
        self.heap_mb = heap_mb
        self._workers: dict[tuple[Path, str], Worker] = {}
        self._condition = threading.Condition()
        self._closing = False
        self._generation = 0

    def stats(self) -> dict:
        with self._condition:
            return {"capacity": self.capacity, "active": len(self._workers),
                    "busy": sum(worker.busy for worker in self._workers.values())}

    def _expire(self, key: tuple[Path, str], worker: Worker) -> None:
        with self._condition:
            if self._workers.get(key) is worker and worker.timer is threading.current_thread():
                self._workers.pop(key).close()
                self._condition.notify_all()

    def _acquire(self, key: tuple[Path, str], launcher: Path, check: Callable[[], None]) -> Worker:
        with self._condition:
            generation = self._generation
            while True:
                check()
                if self._closing or generation != self._generation:
                    raise ConnectionError("PyGhidra session pool is stopping")
                worker = self._workers.get(key)
                if worker is not None and not worker.busy:
                    if worker.process.poll() is None:
                        break
                    self._workers.pop(key).close()
                    worker = None
                if worker is None:
                    if len(self._workers) >= self.capacity:
                        idle = next((k for k, v in self._workers.items() if not v.busy), None)
                        if idle is not None:
                            self._workers.pop(idle).close()
                    if len(self._workers) < self.capacity:
                        worker = self._workers[key] = Worker(launcher, key[0], self.heap_mb)
                        break
                self._condition.wait(0.1)
            if worker.timer:
                worker.timer.cancel()
                worker.timer = None
            worker.busy = True
            return worker

    def inspect(self, launcher: Path, project: Path, scripts_id: str, request: Inspection,
                check: Callable[[], None], metrics: dict) -> dict:
        key = (project, scripts_id)
        start = time.monotonic()
        try:
            worker = self._acquire(key, launcher, check)
        except OSError:
            return {"success": False, "error": "PyGhidra session unavailable"}
        metrics["session_wait_ms"] = round((time.monotonic() - start) * 1000, 3)
        healthy = False
        try:
            result = worker.inspect(request, check, metrics)
            healthy = True
            return result
        except (ValueError, OSError, RecursionError) as exc:
            return {"success": False, "error": str(exc), "timed_out": isinstance(exc, TimeoutError)}
        finally:
            with self._condition:
                worker.busy = False
                if not healthy or self._closing:
                    self._workers.pop(key).close()
                else:
                    worker.timer = threading.Timer(self.idle_seconds, self._expire, (key, worker))
                    worker.timer.daemon = True
                    worker.timer.start()
                self._condition.notify_all()

    def close(self) -> None:
        with self._condition:
            self._closing = True
            self._generation += 1
            try:
                for worker in self._workers.values():
                    if worker.busy:
                        try:
                            worker.channel.shutdown(socket.SHUT_RDWR)
                        except OSError:
                            pass  # Already disconnected.
                self._condition.notify_all()
                while any(w.busy for w in self._workers.values()):
                    self._condition.wait(0.1)
                while self._workers:
                    self._workers.popitem()[1].close()
            finally:
                self._closing = False
                self._condition.notify_all()
