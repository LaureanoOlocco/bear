"""Exercise the subprocess boundary without a Ghidra installation."""

import subprocess
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from bear.ghidra_backend import Inspection
from bear.ghidra_sessions import SessionPool

STUB = """
import json, os, socket, sys
with socket.socket(fileno=int(sys.argv[1])) as sock, sock.makefile("rb") as requests:
    for line in requests:
        script, args, limit = json.loads(line)
        if args[-1] == "crash":
            sys.exit(2)
        if args[-1] == "hang":
            sock.recv(1)
            break
        if args[-1] == "bad-metrics":
            sock.sendall(b'[0, {"backend":"fake"}]\\n')
            break
        if args[-1] == "invalid-size":
            sock.sendall(b'[true, {}]\\n')
            break
        if args[-1] == "incomplete":
            sock.sendall(b'[100, {}]\\nshort')
            break
        result = {"functions": [], "token": "BEAR_API_TOKEN" in os.environ, "pid": os.getpid()}
        raw = b"===BEAR_JSON_START===" + json.dumps(result).encode() + b"===BEAR_JSON_END==="
        sock.sendall(json.dumps([len(raw), {}]).encode() + b"\\n" + raw)
"""


@pytest.fixture
def sessions(tmp_path, monkeypatch):
    original_popen = subprocess.Popen
    children = []

    def launch(argv, **kwargs):
        assert argv[1:3] == ["-m", "bear.ghidra_worker"]
        child = original_popen([sys.executable, "-c", STUB, argv[3]], **kwargs)
        children.append(child)
        return child

    monkeypatch.setenv("BEAR_API_TOKEN", "do-not-forward")
    monkeypatch.setattr(subprocess, "Popen", launch)
    pool = SessionPool(1, 5, 256)

    def inspect(arg="functions", project="a", scripts="v1", check=lambda: None, timeout=5):
        request = Inspection("test", "test", "functions", "InspectBinary.java", (arg,), timeout)
        return pool.inspect(Path("/ghidra/support/analyzeHeadless"), tmp_path / project,
                            scripts, request, check, {})

    try:
        yield pool, inspect, children
    finally:
        pool.close()
        assert all(child.poll() is not None for child in children)
        assert not list(tmp_path.glob("session-*"))


def test_reuse_eviction_and_script_invalidation(sessions):
    pool, inspect, children = sessions
    first = inspect()
    assert first["success"] and not first["token"]
    assert first == inspect()
    assert len(children) == 1
    assert inspect(scripts="v2")["success"]
    assert children[0].poll() is not None
    assert inspect(project="b")["success"]
    assert len(children) == 3 and children[1].poll() is not None
    pool.close()
    assert children[-1].poll() is not None


@pytest.mark.parametrize("fault", ["crash", "bad-metrics", "invalid-size", "incomplete"])
def test_failure_does_not_replay_and_next_request_recovers(sessions, fault):
    _, inspect, children = sessions
    assert not inspect(fault)["success"]
    assert len(children) == 1 and children[0].poll() is not None
    assert inspect()["success"] and len(children) == 2


def test_timeout_and_cancellation_discard_worker(sessions):
    _, inspect, children = sessions
    assert inspect("hang", timeout=1)["timed_out"]
    assert children[0].poll() is not None
    entered = threading.Event()

    def cancel():
        if entered.is_set():
            raise RuntimeError("cancelled")
        entered.set()

    with pytest.raises(RuntimeError, match="cancelled"):
        inspect("hang", check=cancel)
    assert len(children) == 2 and children[-1].poll() is not None
    assert inspect()["success"]


def test_idle_expiration(sessions):
    pool, inspect, children = sessions
    pool.idle_seconds = 0.1
    assert inspect()["success"]
    children[0].wait(timeout=4)
    assert inspect()["success"] and len(children) == 2


def test_oversize_worker_response(sessions, monkeypatch):
    _, inspect, children = sessions
    monkeypatch.setenv("BEAR_MAX_OUTPUT_BYTES", "10")
    assert not inspect()["success"]
    assert children[0].poll() is not None


def test_shutdown_interrupts_busy_and_queued_requests(sessions):
    pool, inspect, children = sessions
    busy = threading.Event()
    waiting = threading.Event()

    def checking():
        if pool.stats()["busy"]:
            busy.set()

    with ThreadPoolExecutor(max_workers=3) as executor:
        running = executor.submit(inspect, "hang", check=checking, timeout=10)
        assert busy.wait(3)
        queued = executor.submit(inspect, project="b", check=waiting.set)
        assert waiting.wait(3)
        assert pool.stats() == {"active": 1, "busy": 1, "capacity": 1}
        executor.submit(pool.close).result(timeout=3)
        assert not running.result(timeout=1)["success"]
        assert not queued.result(timeout=1)["success"]
    assert len(children) == 1 and children[0].poll() is not None
    assert pool.stats()["active"] == 0
    assert inspect()["success"]


def test_worker_startup_error_leaves_capacity_free(sessions, monkeypatch):
    pool, inspect, _ = sessions

    def unavailable(*args, **kwargs):
        raise OSError("resource limit")

    with monkeypatch.context() as mp:
        mp.setattr(subprocess, "Popen", unavailable)
        assert not inspect()["success"]
    assert pool.stats()["active"] == 0
    assert inspect()["success"]
