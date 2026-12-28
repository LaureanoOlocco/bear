"""
BEAR Server Unit Tests
Tests for the BEAR API endpoints with mocked command execution
"""

import os
import shlex
from pathlib import Path
from unittest.mock import patch, MagicMock

import pytest
from fastapi.testclient import TestClient
from hypothesis import example, given, strategies as st

import bear.server as bear_server
from bear import tasks
from bear.server import app


@pytest.fixture
def client():
    """Create a test client for the FastAPI app"""
    yield TestClient(app, base_url="http://127.0.0.1", client=("127.0.0.1", 50000))


@pytest.fixture
def mock_execute_command():
    """Mock the execute_command function"""
    with patch('bear.server.execute_command') as mock:
        yield mock


class TestAccess:
    @pytest.mark.parametrize("host", ["localhost:8888", "127.0.0.2", "[::1]:8888"])
    def test_loopback_without_token(self, client, host):
        assert client.get("/api/tasks", headers={"Host": host}).status_code == 200

    @pytest.mark.parametrize("host", ["localhost.example", "example.org", "127.0.0.1@other", "localhost:bad"])
    def test_foreign_host_rejected_before_execution(self, client, host, mock_execute_command):
        response = client.post("/api/command", headers={"Host": host}, json={"command": "true"})
        assert response.status_code == 403
        mock_execute_command.assert_not_called()

    def test_remote_peer_cannot_supply_local_host(self):
        with TestClient(app, base_url="http://localhost", client=("192.0.2.5", 50000)) as remote:
            assert remote.get("/api/tasks").status_code == 403

    @pytest.mark.parametrize("path", ["/health", "/api/tasks", "/openapi.json", "/api/artifacts/invalid",
                                      "/api/tools/ghidra/pyghidra"])
    def test_token_applies_to_all_routes(self, client, path, monkeypatch):
        monkeypatch.setattr(bear_server, "API_TOKEN", "test-secret")
        response = client.get(path)
        assert response.status_code == 401
        assert response.headers["www-authenticate"] == "Bearer"

    def test_token_required_before_body_validation(self, client, monkeypatch, mock_execute_command):
        monkeypatch.setattr(bear_server, "API_TOKEN", "test-secret")
        for headers in [
            {"Authorization": "Bearer incorrect"}, {"Authorization": "Basic test-secret"},
            [("Authorization", "Bearer test-secret"), ("Authorization", "Bearer test-secret")],
        ]:
            response = client.post("/api/command", headers=headers, json={})
            assert response.status_code == 401
            assert "test-secret" not in response.text
        mock_execute_command.assert_not_called()
        response = client.get("/api/tasks", headers={"Authorization": "Bearer test-secret"})
        assert response.status_code == 200

    @pytest.mark.parametrize("host,token,debug,allowed", [
        ("0.0.0.0", "", False, False), ("::", "", False, False),
        ("192.0.2.5", "test-secret", True, False), ("0.0.0.0", "test-secret", False, True),
        ("localhost", "", False, True), ("::1", "", False, True),
    ])
    def test_bind_policy(self, monkeypatch, host, token, debug, allowed):
        monkeypatch.setattr(bear_server, "API_TOKEN", token)
        monkeypatch.setattr(bear_server.sys, "argv", ["bear-server", "--host", host] + (["--debug"] if debug else []))
        with patch.object(bear_server.uvicorn, "run") as launch:
            if allowed:
                bear_server.main()
                assert launch.call_args.kwargs["host"] == host
                assert not launch.call_args.kwargs["proxy_headers"]
            else:
                with pytest.raises(SystemExit):
                    bear_server.main()
                launch.assert_not_called()


class TestHealthEndpoints:
    """Tests for health and status endpoints"""

    def test_health_check(self, client):
        """Test /health endpoint returns OK"""
        response = client.get('/health')
        assert response.status_code == 200
        data = response.json()
        assert data['status'] == 'healthy'
        assert data['version'] == app.version == bear_server.VERSION
        assert data["total_tools_count"] == len(data["tools_status"])
        assert data["total_tools_available"] == sum(data["tools_status"].values())

    def test_no_commands_or_stale_results(self, client, monkeypatch, mock_execute_command):
        installed = {"r2", "one_gadget", "ROPgadget"}
        monkeypatch.setattr(bear_server.shutil, "which", lambda name: name if name in installed else None)
        monkeypatch.setattr(bear_server, "find_ghidra_headless", lambda: "/opt/analyzeHeadless")
        data = client.get("/health?verbose=true").json()
        assert data["total_tools_available"] == 5
        assert data["tools_detail"]["strings"] == "native"
        assert data["tools_detail"]["radare2"] == "r2"
        assert data["tools_status"]["one-gadget"] and data["tools_status"]["ropgadget"]
        installed.clear()
        data = client.get("/health").json()
        assert data["total_tools_available"] == 2
        assert "tools_detail" not in data
        mock_execute_command.assert_not_called()

    def test_cache_stats(self, client):
        """Test /api/cache/stats endpoint"""
        response = client.get('/api/cache/stats')
        assert response.status_code == 200
        data = response.json()
        assert isinstance(data, dict)

    @given(st.lists(st.integers(min_value=0), min_size=1))
    @example(list(range(1, 21)))
    def test_nearest_rank_percentile(self, times):
        from bear.telemetry import percentiles

        result = percentiles(times)
        p95 = result["p95_ms"]
        assert result["n"] == len(times)
        assert 100 * sum(t < p95 for t in times) < 95 * len(times)
        assert 100 * sum(t <= p95 for t in times) >= 95 * len(times)

    def test_metrics_do_not_mix_import_warmup_and_hits(self, client, monkeypatch):
        from bear.telemetry import WINDOW, TelemetryCollector

        collector = TelemetryCollector()
        monkeypatch.setattr(bear_server, "telemetry", collector)
        sample = {"elapsed_ms": 42, "project_reused": True, "backend": "pyghidra"}
        collector.record_inspection("functions", {**sample, "jvm_ms": 20}, True)
        collector.record_inspection("functions", {**sample, "project_reused": False}, True)
        collector.record_inspection("functions", {**sample, "cache": "hit"}, True)
        collector.record_inspection("functions", {**sample, "elapsed_ms": 1000}, False)
        for _ in range(WINDOW):
            collector.record_inspection("functions", sample, True)
        collector.record_inspection("decompile", sample, False)
        data = client.get("/api/telemetry").json()["ghidra"]
        assert data["sessions"]["busy"] == 0
        by_stage = {(m["mode"], m["phase"]): m for m in data["inspections"]}
        assert len(by_stage) == 5
        assert by_stage["functions", "worker_start"]["n"] == 1
        assert by_stage["functions", "import"]["n"] == 1
        assert by_stage["functions", "hit"]["n"] == 1
        assert by_stage["functions", "pyghidra"]["n"] == WINDOW
        assert by_stage["functions", "pyghidra"]["failures"] == 0
        assert by_stage["decompile", "pyghidra"]["failures"] == 1


class TestFileOperations:
    @pytest.fixture
    def files(self, tmp_path, monkeypatch):
        manager = bear_server.FileOperationsManager(str(tmp_path / "files"))
        monkeypatch.setattr(bear_server, "file_manager", manager)
        return manager

    def test_relative_file_roundtrip(self, files, client):
        name = "nested/test file"
        assert client.post("/api/files/create", json={"filename": name, "content": "abc"}).json()["success"]
        assert files.modify_file(name, "ñ")["success"]
        assert files.modify_file(name, "!", append=True)["success"]
        assert (files.base_dir / name).read_text() == "ñ!"
        assert files.list_files("nested")["files"][0]["size"] == 3
        assert files.delete_file("nested")["success"]
        assert files.list_files()["files"] == []

    def test_rejects_paths_outside_directory_and_links(self, files, tmp_path):
        outside = tmp_path / "outside"
        outside.mkdir()
        target = outside / "target"
        target.write_text("original")
        (files.base_dir / "dirlink").symlink_to(outside)
        (files.base_dir / "filelink").symlink_to(target)
        for name in [str(target), "../outside/target", "dirlink/target", "filelink"]:
            assert not files.create_file(name, "changed")["success"]
            assert not files.modify_file(name, "changed")["success"]
            assert not files.delete_file(name)["success"]
        for name in [str(outside), "../outside", "dirlink"]:
            assert not files.list_files(name)["success"]
        assert files.list_files()["files"] == []
        assert target.read_text() == "original"

    def test_unlink_nested_symlinks_without_following_them(self, files, tmp_path):
        target = tmp_path / "original"
        target.write_text("safe")
        files.create_file("a/b/file", "x")
        (files.base_dir / "a/link").symlink_to(tmp_path)
        assert files.delete_file("a")["success"]
        assert target.read_text() == "safe"

    def test_hardlink_does_not_allow_overwriting_outside_file(self, files, tmp_path):
        target = tmp_path / "original"
        target.write_text("safe")
        os.link(target, files.base_dir / "other")
        assert not files.create_file("other", "oops")["success"]
        assert target.read_text() == "safe"

    @pytest.mark.parametrize("name", ["", ".", "./", "a/..", ".."])
    def test_protects_root(self, files, name):
        assert not files.delete_file(name)["success"]
        assert files.base_dir.is_dir()

    def test_environment_symlink_is_rejected(self, tmp_path):
        manager = bear_server.PythonEnvironmentManager(str(tmp_path / "envs"))
        (manager.base_dir / "other").symlink_to(tmp_path)
        with pytest.raises(ValueError, match="symbolic"):
            manager.create_venv("other")


def test_process_timeout_default_and_override(monkeypatch, client, mock_execute_command):
    monkeypatch.setenv("BEAR_TIMEOUT", "17")
    mock_execute_command.return_value = {"success": True}
    client.post("/api/command", json={"command": "true"})
    assert mock_execute_command.call_args.args[2] == 17
    client.post("/api/command", json={"command": "true", "timeout": 9})
    assert mock_execute_command.call_args.args[2] == 9
    assert bear_server.EnhancedCommandExecutor(["true"]).timeout == 17
    assert bear_server.PythonExecuteRequest(script="pass").timeout == 17
    assert bear_server.DisassembleRequest(binary="file").timeout == 17
    assert bear_server.GhidraXrefsRequest(binary="file", target="x").timeout == 17
    assert bear_server.GhidraFunctionsRequest(binary="file").timeout == 17
    assert bear_server.GhidraCallgraphRequest(binary="file").timeout == 17


def test_timeout_cli_overrides_environment(monkeypatch):
    monkeypatch.setenv("BEAR_TIMEOUT", "23")
    monkeypatch.setattr(bear_server.sys, "argv", ["bear-server", "--host", "127.0.0.1", "--timeout", "19"])
    with patch.object(bear_server.uvicorn, "run") as launch:
        bear_server.main()
        launch.assert_called_once()
    assert bear_server.GenericCommandRequest(command="true").timeout == 19


@pytest.mark.parametrize("value", ["0", "-1", "86401", "wrong"])
def test_invalid_timeout_stops_launch(monkeypatch, value):
    monkeypatch.setenv("BEAR_TIMEOUT", value)
    monkeypatch.setattr(bear_server.sys, "argv", ["bear-server", "--host", "127.0.0.1"])
    with patch.object(bear_server.uvicorn, "run") as launch, pytest.raises(SystemExit):
        bear_server.main()
    launch.assert_not_called()


@given(st.lists(st.text(alphabet=st.characters(exclude_characters="\0"))))
@example(["", "two words", "quoted 'value'", ";", "$HOME", "*.txt"])
def test_argument_boundaries_survive_quoting(arguments):
    params = bear_server.ObjdumpRequest(binary="file with spaces", additional_args=shlex.join(arguments))
    with patch.object(bear_server, "execute_command") as execute:
        bear_server.objdump(params)
    assert execute.call_args.args[0] == ["objdump", "-M", "intel", "-d", *arguments, "--", params.binary]


@pytest.mark.parametrize("route,inputs", [
    ("binwalk", {"file_path": "-input file"}),
    ("objdump", {"binary": "two words", "section": "abc def"}),
    ("readelf", {"binary": "/bin/ls"}),
    ("xxd", {"file_path": "two words"}), ("hexdump", {"file_path": "two words"}),
    ("gdb", {"binary": "two words"}), ("gdb-gef", {"binary": "two words"}),
    ("gdb-peda", {"binary": "two words"}), ("radare2", {"binary": "two words"}),
    ("ropgadget", {"binary": "two words"}), ("ropper", {"binary": "two words"}),
    ("one-gadget", {"libc_path": "two words"}), ("pwntools", {"script_content": "pass"}),
    ("libc-database", {"symbols": "two words"}), ("pwninit", {"binary": "two words"}),
])
def test_wrappers_bypass_shell(client, mock_execute_command, route, inputs):
    mock_execute_command.return_value = {"success": True}
    inputs = {**inputs, "additional_args": "'one argument; $HOME'"}
    response = client.post("/api/tools/" + route, json=inputs)
    assert response.status_code == 200, response.text
    argv = mock_execute_command.call_args.args[0]
    assert isinstance(argv, list)
    assert "one argument; $HOME" in argv


def test_invalid_quoting_returns_400_without_launch(client, mock_execute_command):
    response = client.post("/api/tools/xxd", json={"file_path": "test", "additional_args": "'"})
    assert response.status_code == 400
    mock_execute_command.assert_not_called()


def test_script_cleanup_on_failure():
    with pytest.raises(RuntimeError), bear_server.temporary_script("abc") as first:
        with bear_server.temporary_script("def") as second:
            assert first != second
            assert Path(first).read_text() == "abc"
            assert Path(first).stat().st_mode & 0o077 == 0
            raise RuntimeError("interrupted")
    assert not Path(first).exists() and not Path(second).exists()


class TestTriageEndpoints:
    """Tests for binary triage endpoint"""

    @patch('bear.server.execute_command')
    def test_triage_binary_success(self, mock_execute, client, tmp_path):
        """Test successful binary triage"""
        import hashlib

        binary = tmp_path / 'test.elf'
        binary.write_bytes(b'\x7fELF\0hello\0world\0')
        mock_execute.side_effect = [
            {'success': True, 'stdout': 'NX enabled', 'stderr': '', 'return_code': 0},
            {'success': True, 'stdout': 'ELF Header', 'stderr': '', 'return_code': 0},
            {'success': True, 'stdout': 'Symbol table', 'stderr': '', 'return_code': 0},
        ]

        response = client.post('/api/tools/triage', json={'binary': str(binary), 'compute_hash': True})
        assert response.status_code == 200
        data = response.json()
        assert data['success'] is True
        assert data['summary']['sha256'] == hashlib.sha256(binary.read_bytes()).hexdigest()
        assert 'checksec' in data['checks']
        assert mock_execute.call_count == 3
        assert all(isinstance(call.args[0], list) for call in mock_execute.call_args_list)

    def test_triage_binary_missing_binary(self, client):
        """Test triage validation when binary is missing"""
        response = client.post('/api/tools/triage', json={})
        assert response.status_code == 400
        data = response.json()
        assert 'error' in data


@pytest.fixture
def ghidra_files(tmp_path, monkeypatch):
    from bear.ghidra_cache import ResultCache

    monkeypatch.setenv("BEAR_GHIDRA_BACKEND", "headless")
    monkeypatch.setenv("BEAR_GHIDRA_CACHE_ENABLED", "true")
    monkeypatch.setattr(bear_server, "ghidra_cache", ResultCache(tmp_path / "results", 60, 1024**2))
    binary = tmp_path / "a binary 'with quotes' $(touch nope)"
    binary.write_bytes(b"binary version one")
    headless = tmp_path / "Ghidra installation" / "support" / "analyzeHeadless"
    headless.parent.mkdir(parents=True)
    headless.write_text("launcher version one")
    properties = headless.parent.parent / "Ghidra" / "application.properties"
    properties.parent.mkdir()
    properties.write_text("application.version=12.1")
    jar = properties.parent / "Features" / "PyGhidra" / "lib" / "PyGhidra.jar"
    jar.parent.mkdir(parents=True)
    jar.touch()
    monkeypatch.setenv("BEAR_GHIDRA_PROJECT_DIR", str(tmp_path / "projects"))
    monkeypatch.setattr(bear_server, "find_ghidra_headless", lambda: str(headless))
    monkeypatch.setattr(bear_server, "check_task_cancelled", lambda: None, raising=False)
    monkeypatch.setattr(bear_server, "update_task_progress", lambda **fields: None, raising=False)
    output = MagicMock(return_value={
        "success": True, "return_code": 0,
        "stdout": ('===BEAR_JSON_START===\n{"functions": []}\n===BEAR_JSON_END===\n'
                   'INFO REPORT: Save succeeded\nINFO REPORT: Import succeeded'),
        "stderr": "",
    })

    def execute(command, **kwargs):
        assert isinstance(command, list)
        project = Path(command[1])
        (project / "bear_project.gpr").touch()
        (project / "bear_project.rep").mkdir(exist_ok=True)
        return output(command, **kwargs)

    monkeypatch.setattr(bear_server, "execute_command", execute)
    return binary, headless, output


class TestGhidraEndpoints:
    """Tests for Ghidra-related endpoints"""

    @given(st.text(), st.lists(st.text()))
    @example("===BEAR_JSON_END===", ["===BEAR_JSON_START===", "a\nb"])
    def test_decode_script_output_preserves_marker_text(self, name, lines):
        import json
        from bear.ghidra_backend import START, END, parse_output

        obj = {"functions": [{"name": name, "lines": lines}]}
        stream = b"INFO: " + START + json.dumps(obj).encode() + END + b" REPORT: Save succeeded"
        assert parse_output(stream, {}, imported=False) == obj

    def test_cache_expiry_and_budget(self, tmp_path):
        from bear.ghidra_cache import ResultCache

        result = {"success": True, "functions": [{"name": "entry"}]}
        expired = ResultCache(tmp_path / "results", 0, 1024**2)
        expired.put("key", result)
        assert expired.get("key") is None
        budget = ResultCache(tmp_path / "small", 60, 8)
        budget.put("key", result)
        assert budget.get("key") is None

    def test_unavailable_cache_does_not_prevent_inspection(self, ghidra_files, client):
        binary, _, execute = ghidra_files
        bear_server.ghidra_cache.directory.write_bytes(b"not a directory")
        for _ in range(2):
            result = client.post("/api/tools/ghidra/functions", json={"binary": str(binary)}).json()
            assert result["success"]
        assert execute.call_count == 2 and "-process" in execute.call_args.args[0]
        assert client.get("/api/cache/stats").json()["ghidra"]["error"]

    def test_incomplete_batch_is_not_cached(self, ghidra_files, client):
        binary, _, execute = ghidra_files
        params = {"binary": str(binary), "functions": ["main", "add0"]}
        for _ in range(2):
            result = client.post("/api/tools/ghidra/decompile", json=params).json()
            assert not result["success"] and "Incomplete" in result["error"]
        assert execute.call_count == 2 and bear_server.ghidra_cache.stats()["size"] == 0

    @pytest.mark.parametrize("backend", ["unknown", "pyghidra"])
    def test_invalid_backend_returns_actionable_error(self, backend, ghidra_files, client, monkeypatch):
        binary, _, execute = ghidra_files
        monkeypatch.setenv("BEAR_GHIDRA_BACKEND", backend)
        with patch("importlib.util.find_spec", return_value=None):
            status = client.get("/api/tools/ghidra/pyghidra").json()
            result = client.post("/api/tools/ghidra/functions", json={"binary": str(binary)})
        assert result.status_code == 400 and "pyghidra" in result.json()["error"]
        assert not status["success"] and status["effective_backend"] is None
        assert status["error"] == result.json()["error"]
        execute.assert_not_called()

    def test_pyghidra_status_without_launcher(self, client, monkeypatch, mock_execute_command):
        monkeypatch.delenv("BEAR_GHIDRA_BACKEND", raising=False)
        monkeypatch.setattr(bear_server, "find_ghidra_headless", lambda: None)
        status = client.get("/api/tools/ghidra/pyghidra").json()
        assert not status["success"] and "GHIDRA_HEADLESS" in status["error"]
        assert not status["headless_available"] and not status["pyghidra_available"]
        assert status["effective_backend"] is None and status["ghidra_version"] is None
        mock_execute_command.assert_not_called()

    @pytest.mark.parametrize("missing", ["pyghidra", "jpype", "_jpype", "jar", "version", "old"])
    def test_automatic_headless_fallback(self, missing, ghidra_files, client, monkeypatch):
        binary, launcher, execute = ghidra_files
        monkeypatch.delenv("BEAR_GHIDRA_BACKEND")
        monkeypatch.setenv("BEAR_GHIDRA_CACHE_ENABLED", "false")
        ghidra = launcher.parent.parent / "Ghidra"
        if missing == "jar":
            (ghidra / "Features/PyGhidra/lib/PyGhidra.jar").unlink()
        elif missing == "old":
            (ghidra / "application.properties").write_text("application.version=11.4")
        elif missing == "version":
            (ghidra / "application.properties").unlink()
        with patch("importlib.util.find_spec", side_effect=lambda mod: None if mod == missing else object()), \
                patch.object(bear_server.ghidra_sessions, "inspect") as inspect:
            status = client.get("/api/tools/ghidra/pyghidra").json()
            assert status["configured_backend"] == "auto" and status["effective_backend"] == "headless"
            assert status["success"] and not status["pyghidra_available"]
            assert status["pyghidra_unavailable_reason"] and not status["cache_enabled"]
            execute.assert_not_called()
            for _ in range(2):
                assert client.post("/api/tools/ghidra/functions", json={"binary": str(binary)}).json()["success"]
            assert execute.call_count == 2 and "-process" in execute.call_args.args[0]
            inspect.assert_not_called()

    @pytest.mark.parametrize("configured", [None, "auto", "pyghidra", "headless"])
    def test_backend_discovery_matches_use(self, configured, ghidra_files, client, monkeypatch):
        binary, _, execute = ghidra_files
        if configured is None:
            monkeypatch.delenv("BEAR_GHIDRA_BACKEND")
        else:
            monkeypatch.setenv("BEAR_GHIDRA_BACKEND", configured)
        selected = "headless" if configured == "headless" else "pyghidra"
        with patch("importlib.util.find_spec", return_value=object()), \
                patch.object(bear_server.ghidra_sessions, "inspect", return_value={"success": True}) as inspect:
            status = client.get("/api/tools/ghidra/pyghidra").json()
            assert status["success"] and status["configured_backend"] == (configured or "auto")
            assert status["pyghidra_available"] and status["ghidra_version"] == "12.1"
            assert status["effective_backend"] == selected and status["initial_import_backend"] == "headless"
            assert status["cache_enabled"] and status["custom_scripts"] is False
            assert status["sessions"] == bear_server.ghidra_sessions.stats()
            assert str(binary.parent) not in str(status)
            execute.assert_not_called()
            inspect.assert_not_called()
            url = "/api/tools/ghidra/functions"
            for _ in range(2):
                assert client.post(url, json={"binary": str(binary)}).json()["success"]
            assert execute.call_count == 1 and "-import" in execute.call_args.args[0]
            inspect.assert_not_called()  # A cache hit must not open a worker.
            assert client.post(url, json={"binary": str(binary), "limit": 3}).json()["success"]
            assert inspect.call_count == (1 if selected == "pyghidra" else 0)
            assert execute.call_count == (1 if selected == "pyghidra" else 2)

    @pytest.mark.parametrize("symlink", [False, True])
    def test_unsafe_project_root_rejected(self, ghidra_files, client, symlink):
        binary, _, execute = ghidra_files
        root = binary.parent / "projects"
        if symlink:
            root.symlink_to(binary.parent, target_is_directory=True)
        else:
            root.mkdir()
            root.chmod(0o777)
        result = client.post("/api/tools/ghidra/functions", json={"binary": str(binary)})
        assert result.status_code == 400 and "Unsafe" in result.json()["error"]
        execute.assert_not_called()

    def test_cache_roundtrip_after_async_call(self, ghidra_files, monkeypatch):
        binary, _, execute = ghidra_files
        queued = []
        monkeypatch.setattr(bear_server, "submit_task", lambda operation, label: queued.append(operation))
        params = bear_server.GhidraFunctionsRequest(binary=str(binary), async_mode=True)
        bear_server.ghidra_functions(params)
        result = queued.pop()()
        result["functions"].append({"name": "caller edit"})
        sync = bear_server.ghidra_functions(params.model_copy(update={"async_mode": False}))
        assert sync["success"] and sync["functions"] == []
        assert execute.call_count == 1

    def test_cache_survives_reopening_and_checks_generation(self, ghidra_files, client, monkeypatch):
        from bear.ghidra_cache import ResultCache

        binary, _, execute = ghidra_files
        url = "/api/tools/ghidra/functions"
        params = {"binary": str(binary), "fields": ["address"], "limit": 2}
        expected = client.post(url, json=params).json()
        assert expected["success"]
        store = ResultCache(bear_server.ghidra_cache.directory, 60, 1024**2)
        monkeypatch.setattr(bear_server, "ghidra_cache", store)
        assert client.post(url, json=params).json() == expected
        assert execute.call_count == 1
        assert client.get("/api/cache/stats").json()["ghidra"]["hits"] == 1
        assert client.post(url, json={**params, "offset": 2}).json()["success"]
        assert execute.call_count == 2
        ready, = (binary.parent / "projects").glob("*/ready.json")
        ready.unlink()
        assert client.post(url, json=params).json() == expected
        assert execute.call_count == 3 and "-import" in execute.call_args.args[0]
        monkeypatch.setattr(bear_server, "cache", MagicMock())
        assert client.post("/api/cache/clear").json()["success"]
        assert store.stats()["size"] == 0
        assert client.post(url, json=params).json() == expected
        assert execute.call_count == 4 and "-process" in execute.call_args.args[0]

    def test_cache_invalidates_script_and_limits(self, ghidra_files, client, monkeypatch):
        from bear import ghidra_backend

        binary, _, execute = ghidra_files
        monkeypatch.setattr(ghidra_backend, "SCRIPTS", binary.parent)
        script = binary.parent / "InspectBinary.java"
        params = {"binary": str(binary)}
        for version in ("first", "second", "second"):
            script.write_text(version)
            assert client.post("/api/tools/ghidra/functions", json=params).json()["success"]
        assert execute.call_count == 2
        monkeypatch.setenv("BEAR_MAX_OUTPUT_BYTES", "1000")
        assert client.post("/api/tools/ghidra/functions", json=params).json()["success"]
        assert execute.call_count == 3

    def test_cache_hit_checks_for_mid_query_mutation(self, ghidra_files, client, monkeypatch):
        binary, _, execute = ghidra_files
        params = {"binary": str(binary)}
        url = "/api/tools/ghidra/functions"
        assert client.post(url, json=params).json()["success"]
        original = bear_server.ghidra_cache.get

        def mutate(key):
            result = original(key)
            binary.write_bytes(b"unrelated file")
            return result

        monkeypatch.setattr(bear_server.ghidra_cache, "get", mutate)
        assert "changed" in client.post(url, json=params).json()["error"]
        assert execute.call_count == 1

    def test_bounded_batch_and_page_arguments(self, ghidra_files, client):
        binary, _, execute = ghidra_files
        params = {"binary": str(binary)}
        url = "/api/tools/ghidra/"
        batch = ["main", "0x1000"]
        execute.return_value["stdout"] = execute.return_value["stdout"].replace(
            '"functions": []', '"functions": [{"name":"main"},{"address":"1000"}]')
        result = client.post(url + "decompile", json={**params, "functions": batch}).json()
        assert result["success"] and result["function"] == batch
        assert execute.call_args.args[0][-3:] == ["batch", *batch]
        for invalid in ([], ["all"], ["x"] * 33, ["-import"], [" "]):
            assert client.post(url + "decompile", json={**params, "functions": invalid}).status_code == 400
        assert client.post(url + "decompile", json={**params, "function": "main", "functions": batch}).status_code == 400
        page = {**params, "offset": 2, "fields": ["address", "size"], "name_contains": "parse"}
        assert client.post(url + "functions", json=page).json()["success"]
        assert execute.call_args.args[0][-6:] == [
            "functions", "2", "100", "name=parse", "address=", "fields=address,size"]
        for invalid in ({"offset": -1}, {"limit": 0}, {"limit": 501}, {"address": "bad?"}, {"fields": ["x"]}):
            assert client.post(url + "functions", json={**page, **invalid}).status_code == 400
        assert execute.call_count == 2

    @pytest.mark.parametrize("backend", ["auto", "pyghidra"])
    def test_worker_failure_preserves_ready_snapshot(self, ghidra_files, monkeypatch, backend):
        binary, _, execute = ghidra_files
        params = bear_server.GhidraFunctionsRequest(binary=str(binary))
        assert bear_server.ghidra_functions(params)["success"]
        monkeypatch.setenv("BEAR_GHIDRA_BACKEND", backend)
        worker = MagicMock(return_value={"success": False, "error": "worker failed"})
        monkeypatch.setattr(bear_server.ghidra_sessions, "inspect", worker)
        with patch("importlib.util.find_spec", return_value=object()):
            for _ in range(2):
                assert not bear_server.ghidra_functions(params)["success"]
        assert worker.call_count == 2 and execute.call_count == 1
        monkeypatch.setenv("BEAR_GHIDRA_BACKEND", "headless")
        monkeypatch.setenv("BEAR_GHIDRA_CACHE_ENABLED", "0")
        assert bear_server.ghidra_functions(params)["success"]
        assert "-process" in execute.call_args.args[0]

    @patch('glob.glob')
    @patch('bear.server.shutil.which')
    @patch('bear.server.os.access')
    @patch('bear.server.os.path.isfile')
    def test_find_ghidra_headless_searches_home_ghidra(self, mock_isfile, mock_access,
                                                       mock_which, mock_glob):
        """Test Ghidra discovery supports ~/Ghidra/<version> installs."""
        expected = os.path.expanduser('~/Ghidra/ghidra_12.1_PUBLIC/support/analyzeHeadless')
        mock_which.return_value = None
        mock_isfile.side_effect = lambda path: path == expected
        mock_access.return_value = True
        mock_glob.side_effect = (
            lambda pattern: [expected]
            if pattern == os.path.expanduser('~/Ghidra/*/support/analyzeHeadless')
            else []
        )

        assert bear_server.find_ghidra_headless() == expected
        mock_access.return_value = False
        assert bear_server.find_ghidra_headless() is None

    def test_ghidra_decompile_missing_binary(self, client):
        """Test ghidra/decompile endpoint returns error when binary is missing"""
        response = client.post('/api/tools/ghidra/decompile', json={})
        assert response.status_code == 400
        data = response.json()
        assert 'error' in data

    def test_ghidra_decompile_binary_not_found(self, client):
        """Test ghidra/decompile returns error for non-existent binary"""
        response = client.post('/api/tools/ghidra/decompile', json={'binary': '/nonexistent/binary'})
        assert response.status_code == 400
        data = response.json()
        assert 'not found' in data['error'].lower()

    def test_ghidra_decompile_success(self, ghidra_files, client):
        """Test successful ghidra decompilation"""
        binary, _, mock_execute = ghidra_files
        mock_execute.return_value = {
            'success': True,
            'stdout': '''INFO Analysis complete
===BEAR_JSON_START===
{
  "binary": "/tmp/test",
  "format": "ELF",
  "functions": [
    {
      "name": "main",
      "address": "0x401000",
      "signature": "int main(int argc, char **argv)",
      "code": "int main() { return 0; }"
    }
  ]
}
===BEAR_JSON_END===
INFO REPORT: Save succeeded
INFO REPORT: Import succeeded''',
            'stderr': '',
            'return_code': 0
        }

        response = client.post('/api/tools/ghidra/decompile', json={'binary': str(binary), 'function': 'main'})
        assert response.status_code == 200
        data = response.json()
        assert data['success'] == True
        assert 'decompiled' in data
        assert len(data['decompiled']['functions']) == 1
        assert data['decompiled']['functions'][0]['name'] == 'main'

    def test_ghidra_disassemble_success(self, ghidra_files, client):
        """Test successful ghidra disassembly"""
        binary, _, mock_execute = ghidra_files
        mock_execute.return_value = {
            'success': True,
            'stdout': '''INFO Analysis complete
===BEAR_JSON_START===
{
  "binary": "/tmp/test",
  "format": "ELF",
  "functions": [
    {
      "name": "main",
      "address": "0x401000",
      "instructions": [
        {"address": "0x401000", "mnemonic": "PUSH", "operands": "RBP", "bytes": "55"}
      ]
    }
  ]
}
===BEAR_JSON_END===
INFO REPORT: Save succeeded
INFO REPORT: Import succeeded''',
            'stderr': '',
            'return_code': 0
        }

        response = client.post('/api/tools/ghidra/disassemble', json={'binary': str(binary), 'function': 'main'})
        assert response.status_code == 200
        data = response.json()
        assert data['success'] == True
        assert 'disassembled' in data
        assert len(data['disassembled']['functions']) == 1
        assert data['disassembled']['functions'][0]['instructions'][0]['mnemonic'] == 'PUSH'

    def test_ghidra_functions_success(self, ghidra_files, client):
        """Test successful ghidra function listing"""
        binary, _, mock_execute = ghidra_files
        mock_execute.return_value = {
            'success': True,
            'stdout': '''INFO Analysis complete
===BEAR_JSON_START===
{
  "binary": "/tmp/test",
  "format": "ELF",
  "functions": [
    {"name": "main", "address": "0x401000", "namespace": "Global", "signature": "int main()", "size": 42}
  ]
}
===BEAR_JSON_END===
INFO REPORT: Save succeeded
INFO REPORT: Import succeeded''',
            'stderr': '',
            'return_code': 0
        }

        response = client.post('/api/tools/ghidra/functions', json={'binary': str(binary)})
        assert response.status_code == 200
        data = response.json()
        assert data['success'] is True
        assert data['mode'] == 'functions'
        assert data['functions'][0]['name'] == 'main'

    def test_ghidra_xrefs_success(self, ghidra_files, client):
        """Test successful ghidra xrefs"""
        binary, _, mock_execute = ghidra_files
        mock_execute.return_value = {
            'success': True,
            'stdout': '''INFO Analysis complete
===BEAR_JSON_START===
{
  "binary": "/tmp/test",
  "format": "ELF",
  "target": "strcpy",
  "target_type": "symbol",
  "resolved_addresses": ["0x401030"],
  "xrefs_to": [
    {"from_address": "0x401200", "to_address": "0x401030", "from_function": "vuln", "to_function": "", "reference_type": "CALL"}
  ],
  "xrefs_from": []
}
===BEAR_JSON_END===
INFO REPORT: Save succeeded
INFO REPORT: Import succeeded''',
            'stderr': '',
            'return_code': 0
        }

        response = client.post('/api/tools/ghidra/xrefs', json={'binary': str(binary), 'target': 'strcpy'})
        assert response.status_code == 200
        data = response.json()
        assert data['success'] is True
        assert data['mode'] == 'xrefs'
        assert data['xrefs_to'][0]['from_function'] == 'vuln'

    def test_ghidra_callgraph_success(self, ghidra_files, client):
        """Test successful ghidra callgraph"""
        binary, _, mock_execute = ghidra_files
        mock_execute.return_value = {
            'success': True,
            'stdout': '''INFO Analysis complete
===BEAR_JSON_START===
{
  "binary": "/tmp/test",
  "format": "ELF",
  "function": "main",
  "direction": "out",
  "depth": 2,
  "callgraph": {
    "main": ["parse_args", "vuln"]
  }
}
===BEAR_JSON_END===
INFO REPORT: Save succeeded
INFO REPORT: Import succeeded''',
            'stderr': '',
            'return_code': 0
        }

        response = client.post('/api/tools/ghidra/callgraph', json={'binary': str(binary), 'function': 'main'})
        assert response.status_code == 200
        data = response.json()
        assert data['success'] is True
        assert data['mode'] == 'callgraph'
        assert 'vuln' in data['callgraph']['main']

    def test_reuse_across_all_modes_and_invalidation(self, ghidra_files, client):
        binary, headless, execute = ghidra_files
        for mode in ('decompile', 'disassemble', 'functions', 'xrefs', 'callgraph'):
            params = {'binary': str(binary)}
            if mode == 'xrefs':
                params['target'] = 'main'
            assert client.post('/api/tools/ghidra/' + mode, json=params).json()['success']
        commands = [call.args[0] for call in execute.call_args_list]
        assert '-import' in commands[0]
        assert all('-process' in argv and '-noanalysis' in argv for argv in commands[1:])
        assert len({argv[1] for argv in commands}) == 1
        assert all(call.kwargs['use_cache'] is False for call in execute.call_args_list)
        assert all('-deleteProject' not in argv for argv in commands)
        # Preserve size/mtime to ensure content changes are not missed by a stat-only key.
        old_stat = binary.stat()
        binary.write_bytes(b'binary version two')
        os.utime(binary, ns=(old_stat.st_atime_ns, old_stat.st_mtime_ns))
        assert client.post('/api/tools/ghidra/functions', json={'binary': str(binary)}).json()['success']
        changed = execute.call_args.args[0]
        assert '-import' in changed and changed[1] != commands[0][1]
        properties = headless.parent.parent / 'Ghidra' / 'application.properties'
        properties.write_text('application.version=12.2')
        assert client.post('/api/tools/ghidra/functions', json={'binary': str(binary)}).json()['success']
        upgraded = execute.call_args.args[0]
        assert '-import' in upgraded and upgraded[1] != changed[1]
        headless.write_text('launcher version two')
        assert client.post('/api/tools/ghidra/functions', json={'binary': str(binary)}).json()['success']
        assert '-import' in execute.call_args.args[0]

    @pytest.mark.parametrize("cached", [False, True])
    def test_four_parallel_calls_serialize_one_import(self, ghidra_files, monkeypatch, cached):
        import threading
        import time
        from concurrent.futures import ThreadPoolExecutor

        binary, _, execute = ghidra_files
        monkeypatch.setenv("BEAR_GHIDRA_CACHE_ENABLED", str(cached))
        barrier = threading.Barrier(4)
        active = 0
        maximum = 0
        guard = threading.Lock()
        success = execute.return_value

        def slow_execute(*args, **kwargs):
            nonlocal active, maximum
            with guard:
                active += 1
                maximum = max(maximum, active)
            time.sleep(0.08)
            with guard:
                active -= 1
            return success

        execute.side_effect = slow_execute

        def request(_):
            barrier.wait(timeout=5)
            return bear_server.ghidra_functions(bear_server.GhidraFunctionsRequest(binary=str(binary)))

        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(request, range(4)))
        assert all(result['success'] for result in results)
        assert maximum == 1
        commands = [call.args[0] for call in execute.call_args_list]
        assert sum('-import' in argv for argv in commands) == 1
        assert sum('-process' in argv for argv in commands) == (0 if cached else 3)
        assert bear_server.ghidra_cache.stats()["hits"] == (3 if cached else 0)
        assert len({argv[1] for argv in commands}) == 1

    @pytest.mark.parametrize('failure', [
        {'success': False, 'stderr': 'import failed'},
        {'success': False, 'timed_out': True},
        {'success': True, 'timed_out': True},
        {'success': True, 'return_code': 1},
        {'success': True, 'stdout': 'no JSON'},
        {'success': True, 'stdout': '===BEAR_JSON_START===[]===BEAR_JSON_END==='},
        {'success': True, 'stdout': '===BEAR_JSON_START==={"functions":[1]}===BEAR_JSON_END===\n'
                                    'REPORT: Save succeeded\nREPORT: Import succeeded'},
        {'success': True, 'stdout': '===BEAR_JSON_START==={"functions": []}===BEAR_JSON_END===\nERROR Save failed'},
    ])
    @pytest.mark.parametrize('already_ready', [False, True])
    def test_failure_recovery(self, failure, already_ready, ghidra_files, client):
        binary, _, execute = ghidra_files
        params = {'binary': str(binary)}
        if already_ready:
            # Prime a different query so the failing operation must reach the JVM.
            assert client.post('/api/tools/ghidra/functions', json={**params, 'limit': 1}).json()['success']
        success = execute.return_value
        execute.return_value = failure
        assert not client.post('/api/tools/ghidra/functions', json=params).json()['success']
        failed_dir = execute.call_args.args[0][1]
        execute.return_value = success
        assert client.post('/api/tools/ghidra/functions', json=params).json()['success']
        recovered = execute.call_args.args[0]
        assert '-import' in recovered
        assert recovered[1] != failed_dir

    def test_exception_does_not_poison_project(self, ghidra_files):
        binary, _, execute = ghidra_files
        params = bear_server.GhidraFunctionsRequest(binary=str(binary))
        execute.side_effect = RuntimeError('executor interrupted')
        with pytest.raises(RuntimeError, match='interrupted'):
            bear_server.ghidra_functions(params)
        failed = execute.call_args.args[0][1]
        execute.side_effect = None
        assert bear_server.ghidra_functions(params)['success']
        recovered = execute.call_args.args[0]
        assert '-import' in recovered and recovered[1] != failed

    @pytest.mark.parametrize('mode', ['decompile', 'disassemble', 'functions', 'xrefs', 'callgraph', 'generic'])
    def test_async_parse_parity(self, mode, ghidra_files, client, monkeypatch):
        binary, _, execute = ghidra_files
        queued = []

        def submit(operation, label):
            queued.append(operation)
            return {'success': True, 'async': True, 'task_id': 'task-1', 'status': 'queued'}

        monkeypatch.setattr(bear_server, 'submit_task', submit, raising=False)
        params = {'binary': str(binary)}
        if mode == 'xrefs':
            params['target'] = 'main'
        route = '/api/tools/disassemble' if mode == 'generic' else '/api/tools/ghidra/' + mode
        sync_result = client.post(route, json=params).json()
        response = client.post(route, json={**params, 'async_mode': True}).json()
        assert response['task_id'] == 'task-1'
        assert execute.call_count == 1
        assert queued.pop()() == sync_result

    def test_full_artifact_is_parsed_not_preview(self, ghidra_files, client, monkeypatch, tmp_path):
        import json
        from bear import artifacts

        monkeypatch.setenv('BEAR_ARTIFACT_DIR', str(tmp_path / 'artifacts'))
        binary, _, execute = ghidra_files
        payload = {'functions': [{'name': 'main', 'code': 'x' * 100000 + '===BEAR_JSON_END==='}]}
        output = tmp_path / 'full-output'
        output.write_text('log\n===BEAR_JSON_START===\n' + json.dumps(payload)
                          + '\n===BEAR_JSON_END===\nINFO REPORT: Save succeeded\nINFO REPORT: Import succeeded')
        execute.return_value = {'success': True, 'stdout': 'log\n===BEAR_JSON_ST',
                                'stdout_artifact': artifacts.store_file(output)}
        result = client.post('/api/tools/ghidra/decompile', json={'binary': str(binary)}).json()
        assert result['truncated']
        result = json.loads(artifacts.artifact_path(result['artifact']['artifact_id']).read_bytes())
        assert result['success'] and result['decompiled'] == payload

    def test_large_headless_log_does_not_require_a_full_python_copy(self, tmp_path):
        import mmap
        import tracemalloc
        from bear.ghidra_backend import parse_output

        path = tmp_path / "headless.log"
        with path.open("wb") as out:
            out.seek(32 * 1024**2)
            out.write(b'===BEAR_JSON_START===\n{"functions":[]}\n===BEAR_JSON_END===\nREPORT: Save succeeded')
        with path.open("rb") as source, mmap.mmap(source.fileno(), 0, access=mmap.ACCESS_READ) as output:
            already_tracing = tracemalloc.is_tracing()
            if not already_tracing:
                tracemalloc.start()
            try:
                before = tracemalloc.get_traced_memory()[1]
                assert parse_output(output, {}, imported=False) == {"functions": []}
                assert tracemalloc.get_traced_memory()[1] - before < 1024**2
            finally:
                if not already_tracing:
                    tracemalloc.stop()

    @pytest.mark.parametrize('backend', ['auto', 'ghidra'])
    def test_default_disassembly_uses_ghidra(self, backend, ghidra_files, client):

        binary, _, execute = ghidra_files
        params = {'binary': str(binary)}
        if backend != 'auto':
            params['backend'] = backend
        result = client.post('/api/tools/disassemble', json=params).json()
        assert result['success'] and result['backend'] == 'ghidra'
        assert 'disassembled' in result
        assert 'DisassembleFunction.java' in execute.call_args.args[0]

    def test_disassembly_does_not_fallback_on_ghidra_failure(self, ghidra_files, client):
        binary, _, execute = ghidra_files
        execute.return_value = {'success': False, 'stderr': 'analysis failed'}
        result = client.post('/api/tools/disassemble', json={'binary': str(binary)}).json()
        assert not result['success'] and result['backend'] == 'ghidra'
        assert execute.call_count == 1

    @pytest.mark.parametrize('mode,payload', [
        ('decompile', {'functions': [], 'error': 'Function not found'}),
        ('disassemble', {'functions': [], 'error': 'Function not found'}),
        ('decompile', {'functions': [{'name': 'one', 'error': 'Timed out'}, {'name': 'two', 'code': 'return;'}]}),
        ('xrefs', {'error': 'Target not found'}),
    ])
    def test_query_errors_are_failures_without_losing_saved_project(self, ghidra_files, client, mode, payload):
        import json

        binary, _, execute = ghidra_files
        execute.return_value = {'success': True, 'stdout':
            '===BEAR_JSON_START===\n' + json.dumps(payload)
            + '\n===BEAR_JSON_END===\nINFO REPORT: Save succeeded\nINFO REPORT: Import succeeded'}
        params = {'binary': str(binary), **({'target': 'missing'} if mode == 'xrefs' else {})}
        first = client.post('/api/tools/ghidra/' + mode, json=params).json()
        assert first['success'] is False and first['error']
        assert first['partial'] == bool(payload.get('functions'))
        assert '-import' in execute.call_args.args[0]
        second = client.post('/api/tools/ghidra/' + mode, json=params).json()
        assert second['success'] is False
        assert execute.call_count == 2 and bear_server.ghidra_cache.stats()["size"] == 0
        assert '-process' in execute.call_args.args[0]

    @pytest.mark.parametrize('backend', ['auto', 'objdump', 'ghidra'])
    def test_disassembly_backend_when_ghidra_unavailable(self, backend, ghidra_files, client, monkeypatch):
        binary, _, _ = ghidra_files
        monkeypatch.setattr(bear_server, 'find_ghidra_headless', lambda: None)
        execute = MagicMock(return_value={'success': True, 'stdout': 'assembly'})
        monkeypatch.setattr(bear_server, 'execute_command', execute)
        response = client.post('/api/tools/disassemble', json={'binary': str(binary), 'backend': backend})
        if backend == 'ghidra':
            assert response.status_code == 400
            execute.assert_not_called()
        else:
            assert response.json()['backend'] == 'objdump'
            assert execute.call_args.args[0] == ['objdump', '-M', 'intel', '-d', '--', str(binary)]

    def test_argv_quotes_targets_and_rejects_headless_flags(self, ghidra_files, client):
        binary, headless, execute = ghidra_files
        target = 'name "quoted" $(touch nope); `id`'
        response = client.post('/api/tools/ghidra/decompile', json={'binary': str(binary), 'function': target})
        assert response.json()['success']
        argv = execute.call_args.args[0]
        assert argv[0] == str(headless)
        assert argv[argv.index('-import') + 1] == str(binary)
        assert argv[-1] == target
        response = client.post('/api/tools/ghidra/decompile',
                               json={'binary': str(binary), 'function': '-deleteProject'})
        assert response.status_code == 400
        assert execute.call_count == 1

    def test_four_processes_share_os_lock(self, ghidra_files):
        import json
        import subprocess
        import sys

        binary, headless, _ = ghidra_files
        script = '''
import json, sys, time
from bear.ghidra import run_project
def operation(project, reuse):
    sentinel = project.parent / 'executing'
    with sentinel.open('x'):
        time.sleep(0.2)
        (project / 'bear_project.gpr').touch()
        (project / 'bear_project.rep').mkdir(exist_ok=True)
    sentinel.unlink()
    return {'success': True, 'reuse': reuse, 'project': str(project)}
print(json.dumps(run_project(sys.argv[1], sys.argv[2], operation, lambda: None, lambda **kw: None)))
'''
        processes = [subprocess.Popen([sys.executable, '-c', script, str(binary), str(headless)],
                                      stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                     for _ in range(4)]
        try:
            outputs = [process.communicate(timeout=15) for process in processes]
            assert all(process.returncode == 0 for process in processes), outputs
            results = [json.loads(stdout) for stdout, _ in outputs]
            assert sum(result['reuse'] for result in results) == 3
            assert len({result['project'] for result in results}) == 1
        finally:
            for process in processes:
                if process.poll() is None:
                    process.kill()
                process.wait()

    def test_cancel_while_waiting_for_project_lock(self, ghidra_files, monkeypatch):
        import threading
        from concurrent.futures import ThreadPoolExecutor

        binary, _, execute = ghidra_files
        holding = threading.Event()
        release = threading.Event()
        waiting = threading.Event()
        cancelled = threading.Event()
        local = threading.local()
        success = execute.return_value

        def hold(*args, **kwargs):
            holding.set()
            assert release.wait(timeout=5)
            return success

        def check():
            if getattr(local, 'waiter', False) and cancelled.is_set():
                raise RuntimeError('task cancelled')

        def progress(**fields):
            if getattr(local, 'waiter', False) and fields.get('stage') == 'waiting_for_project':
                waiting.set()

        def request(waiter=False):
            local.waiter = waiter
            return bear_server.ghidra_functions(bear_server.GhidraFunctionsRequest(binary=str(binary)))

        execute.side_effect = hold
        monkeypatch.setattr(bear_server, 'check_task_cancelled', check)
        monkeypatch.setattr(bear_server, 'update_task_progress', progress)
        with ThreadPoolExecutor(max_workers=2) as pool:
            owner = pool.submit(request)
            try:
                assert holding.wait(timeout=5)
                waiter = pool.submit(request, True)
                assert waiting.wait(timeout=5)
                cancelled.set()
                with pytest.raises(RuntimeError, match='cancelled'):
                    waiter.result(timeout=2)
            finally:
                release.set()
            assert owner.result(timeout=5)['success']
        assert execute.call_count == 1

    def test_changed_during_analysis_is_not_reused(self, ghidra_files, client):
        binary, _, execute = ghidra_files
        success = execute.return_value

        def mutate(*args, **kwargs):
            binary.write_bytes(b'changed while Ghidra was running')
            return success

        execute.side_effect = mutate
        result = client.post('/api/tools/ghidra/functions', json={'binary': str(binary)}).json()
        assert not result['success'] and 'changed' in result['error']
        execute.side_effect = None
        assert client.post('/api/tools/ghidra/functions', json={'binary': str(binary)}).json()['success']
        assert '-import' in execute.call_args.args[0]

    def test_missing_project_files_are_not_marked_ready(self, ghidra_files, client, monkeypatch):
        binary, _, output = ghidra_files
        real_fixture_execute = bear_server.execute_command
        execute = MagicMock(return_value=output.return_value)
        monkeypatch.setattr(bear_server, 'execute_command', execute)
        result = client.post('/api/tools/ghidra/functions', json={'binary': str(binary)}).json()
        assert not result['success'] and 'save' in result['error']
        failed = execute.call_args.args[0][1]
        monkeypatch.setattr(bear_server, 'execute_command', real_fixture_execute)
        assert client.post('/api/tools/ghidra/functions', json={'binary': str(binary)}).json()['success']
        recovered = output.call_args.args[0]
        assert '-import' in recovered and recovered[1] != failed

    def test_hidden_project_path_rejected_before_launch(self, ghidra_files, client, monkeypatch, tmp_path):
        binary, _, execute = ghidra_files
        monkeypatch.setenv('BEAR_GHIDRA_PROJECT_DIR', str(tmp_path / '.cache' / 'ghidra'))
        response = client.post('/api/tools/ghidra/functions', json={'binary': str(binary)})
        assert response.status_code == 400
        assert 'hidden path' in response.json()['error']
        execute.assert_not_called()

    def test_explicit_objdump_does_not_discover_ghidra(self, ghidra_files, client, monkeypatch):
        binary, _, _ = ghidra_files
        discover = MagicMock(side_effect=AssertionError('must not discover Ghidra'))
        execute = MagicMock(return_value={'success': True, 'stdout': 'assembly'})
        monkeypatch.setattr(bear_server, 'find_ghidra_headless', discover)
        monkeypatch.setattr(bear_server, 'execute_command', execute)
        response = client.post('/api/tools/disassemble', json={'binary': str(binary), 'backend': 'objdump'})
        assert response.json()['backend'] == 'objdump'
        discover.assert_not_called()


class TestGDBEndpoints:
    """Tests for GDB-related endpoints"""

    def test_gdb_missing_params(self, client):
        """Test gdb endpoint returns error when no params provided"""
        response = client.post('/api/tools/gdb', json={})
        assert response.status_code == 400
        data = response.json()
        assert 'error' in data

    @patch('bear.server.execute_command')
    def test_gdb_with_binary(self, mock_execute, client):
        """Test gdb with binary parameter"""
        mock_execute.return_value = {
            'success': True,
            'stdout': 'GNU gdb output',
            'stderr': '',
            'return_code': 0
        }

        response = client.post('/api/tools/gdb', json={'binary': '/bin/ls'})
        assert response.status_code == 200
        mock_execute.assert_called_once()


class TestRadare2Endpoints:
    """Tests for Radare2-related endpoints"""

    def test_radare2_missing_binary(self, client):
        """Test radare2 endpoint returns error when binary is missing"""
        response = client.post('/api/tools/radare2', json={})
        assert response.status_code == 400
        data = response.json()
        assert 'error' in data

    @patch('bear.server.execute_command')
    @patch('os.path.exists')
    @patch('builtins.open', create=True)
    def test_radare2_with_commands(self, mock_open, mock_exists, mock_execute, client):
        """Test radare2 with commands"""
        mock_exists.return_value = True
        mock_execute.return_value = {
            'success': True,
            'stdout': 'radare2 output',
            'stderr': '',
            'return_code': 0
        }
        mock_open.return_value.__enter__ = MagicMock()
        mock_open.return_value.__exit__ = MagicMock()

        response = client.post('/api/tools/radare2', json={'binary': '/bin/ls', 'commands': 'aaa; afl'})
        assert response.status_code == 200


class TestBinwalkEndpoints:
    """Tests for Binwalk-related endpoints"""

    def test_binwalk_missing_file(self, client):
        """Test binwalk endpoint returns error when file is missing"""
        response = client.post('/api/tools/binwalk', json={})
        assert response.status_code == 400
        data = response.json()
        assert 'error' in data

    @patch('bear.server.execute_command')
    def test_binwalk_basic(self, mock_execute, client):
        """Test basic binwalk analysis"""
        mock_execute.return_value = {
            'success': True,
            'stdout': 'DECIMAL       HEXADECIMAL     DESCRIPTION',
            'stderr': '',
            'return_code': 0
        }

        response = client.post('/api/tools/binwalk', json={'file_path': '/tmp/firmware.bin'})
        assert response.status_code == 200


class TestChecksecEndpoints:
    """Tests for Checksec-related endpoints"""

    def test_checksec_missing_binary(self, client):
        """Test checksec endpoint returns error when binary is missing"""
        response = client.post('/api/tools/checksec', json={})
        assert response.status_code == 400
        data = response.json()
        assert 'error' in data

    @patch('bear.server.execute_command')
    def test_checksec_basic(self, mock_execute, client):
        """Test basic checksec"""
        mock_execute.return_value = {
            'success': True,
            'stdout': 'RELRO: Full RELRO\nStack: Canary found\nNX: NX enabled\nPIE: PIE enabled',
            'stderr': '',
            'return_code': 0
        }

        response = client.post('/api/tools/checksec', json={'binary': '/bin/ls'})
        assert response.status_code == 200


class TestROPgadgetEndpoints:
    """Tests for ROPgadget-related endpoints"""

    def test_ropgadget_missing_binary(self, client):
        """Test ropgadget endpoint returns error when binary is missing"""
        response = client.post('/api/tools/ropgadget', json={})
        assert response.status_code == 400
        data = response.json()
        assert 'error' in data

    @patch('bear.server.execute_command')
    def test_ropgadget_basic(self, mock_execute, client):
        """Test basic ROPgadget search"""
        mock_execute.return_value = {
            'success': True,
            'stdout': '0x0000000000401234 : pop rdi ; ret',
            'stderr': '',
            'return_code': 0
        }

        response = client.post('/api/tools/ropgadget', json={'binary': '/bin/ls'})
        assert response.status_code == 200


class TestStringsEndpoints:
    """Tests for Strings-related endpoints"""

    def test_strings_missing_file(self, client):
        """Test strings endpoint returns error when file is missing"""
        response = client.post('/api/tools/strings', json={})
        assert response.status_code == 400
        data = response.json()
        assert 'error' in data

    @patch('bear.server.execute_command')
    def test_strings_basic(self, mock_execute, client):
        """Test basic strings extraction"""
        mock_execute.return_value = {
            'success': True,
            'stdout': '/lib64/ld-linux-x86-64.so.2\nlibc.so.6\nputs',
            'stderr': '',
            'return_code': 0
        }

        response = client.post('/api/tools/strings', json={'file_path': '/bin/ls'})
        assert response.status_code == 200


class TestObjdumpEndpoints:
    """Tests for Objdump-related endpoints"""

    def test_objdump_missing_binary(self, client):
        """Test objdump endpoint returns error when binary is missing"""
        response = client.post('/api/tools/objdump', json={})
        assert response.status_code == 400
        data = response.json()
        assert 'error' in data

    @patch('bear.server.execute_command')
    def test_objdump_disassemble(self, mock_execute, client):
        """Test objdump disassembly"""
        mock_execute.return_value = {
            'success': True,
            'stdout': '0000000000401000 <main>:\n  401000: 55    push   %rbp',
            'stderr': '',
            'return_code': 0
        }

        response = client.post('/api/tools/objdump', json={'binary': '/bin/ls', 'disassemble': True})
        assert response.status_code == 200


class TestOneGadgetEndpoints:
    """Tests for One-Gadget-related endpoints"""

    def test_one_gadget_missing_libc(self, client):
        """Test one-gadget endpoint returns error when libc_path is missing"""
        response = client.post('/api/tools/one-gadget', json={})
        assert response.status_code == 400
        data = response.json()
        assert 'error' in data

    @patch('bear.server.execute_command')
    def test_one_gadget_basic(self, mock_execute, client):
        """Test basic one-gadget search"""
        mock_execute.return_value = {
            'success': True,
            'stdout': '0x4f2a5 execve("/bin/sh", rsp+0x40, environ)',
            'stderr': '',
            'return_code': 0
        }

        response = client.post('/api/tools/one-gadget', json={'libc_path': '/lib/x86_64-linux-gnu/libc.so.6'})
        assert response.status_code == 200



class TestAsyncTasks:
    """Tests for async task submission and polling endpoints"""

    def test_list_tasks_empty(self, client):
        """Test /api/tasks returns empty list when no tasks submitted"""
        original = dict(tasks.task_results)
        tasks.task_results.clear()
        response = client.get('/api/tasks')
        assert response.status_code == 200
        data = response.json()
        assert data['success'] is True
        assert data['total'] == 0
        assert data['tasks'] == []
        tasks.task_results.update(original)

    def test_get_task_not_found(self, client):
        """Test GET /api/tasks/<task_id> returns 404 for unknown task"""
        response = client.get('/api/tasks/nonexistent_task_id')
        assert response.status_code == 404
        data = response.json()
        assert 'error' in data

    def test_cancel_task_not_found(self, client):
        """Test DELETE /api/tasks/<task_id> returns 404 for unknown task"""
        response = client.delete('/api/tasks/nonexistent_task_id')
        assert response.status_code == 404
        data = response.json()
        assert 'error' in data

    def test_get_task_queued(self, client):
        """Test GET /api/tasks/<task_id> returns queued status"""
        task_id = 'test_task_queued_123'
        tasks.task_results[task_id] = {
            'task_id': task_id, 'status': 'queued',
            'submitted_at': 1000.0, 'started_at': None,
            'completed_at': None, 'command': 'python3 /tmp/test.py', 'result': None,
        }
        response = client.get(f'/api/tasks/{task_id}')
        assert response.status_code == 200
        data = response.json()
        assert data['task_id'] == task_id
        assert data['status'] == 'queued'
        assert 'result' not in data
        del tasks.task_results[task_id]

    def test_get_task_completed(self, client):
        """Test GET /api/tasks/<task_id> returns result when completed"""
        task_id = 'test_task_done_456'
        tasks.task_results[task_id] = {
            'task_id': task_id, 'status': 'completed',
            'submitted_at': 1000.0, 'started_at': 1001.0, 'completed_at': 1060.0,
            'command': 'python3 /tmp/ghidra_analysis.py',
            'result': {'success': True, 'stdout': 'done', 'execution_time': 59.0},
        }
        response = client.get(f'/api/tasks/{task_id}')
        assert response.status_code == 200
        data = response.json()
        assert data['status'] == 'completed'
        assert data['result']['success'] is True
        del tasks.task_results[task_id]

    def test_cancel_completed_task_fails(self, client):
        """Test that cancelling a completed task returns 400"""
        task_id = 'test_task_cancel_789'
        tasks.task_results[task_id] = {
            'task_id': task_id, 'status': 'completed',
            'submitted_at': 1000.0, 'started_at': 1001.0, 'completed_at': 1060.0,
            'command': 'python3 /tmp/test.py', 'result': {'success': True},
        }
        response = client.delete(f'/api/tasks/{task_id}')
        assert response.status_code == 400
        data = response.json()
        assert data['success'] is False
        del tasks.task_results[task_id]

    def test_list_tasks_with_entries(self, client):
        """Test /api/tasks lists all submitted tasks"""
        task_id = 'test_list_task_abc'
        tasks.task_results[task_id] = {
            'task_id': task_id, 'status': 'running',
            'submitted_at': 1000.0, 'started_at': 1001.0,
            'completed_at': None, 'command': 'python3 /tmp/ghidra.py', 'result': None,
        }
        response = client.get('/api/tasks')
        assert response.status_code == 200
        data = response.json()
        assert data['success'] is True
        task_ids = [t['task_id'] for t in data['tasks']]
        assert task_id in task_ids
        del tasks.task_results[task_id]


@pytest.fixture
def task_client(tmp_path, monkeypatch):
    monkeypatch.setenv('BEAR_ARTIFACT_DIR', str(tmp_path / 'artifacts'))
    monkeypatch.setattr(tasks, 'task_results', {})
    monkeypatch.setattr(tasks, 'task_executor', None)
    monkeypatch.setattr(tasks, 'TASK_WORKERS', 2)
    monkeypatch.setattr(tasks, 'MAX_PENDING_TASKS', 10)
    monkeypatch.setattr(bear_server, 'python_env_manager', bear_server.PythonEnvironmentManager(str(tmp_path / 'envs')))
    with TestClient(app, base_url="http://127.0.0.1", client=("127.0.0.1", 50000)) as test_client:
        yield test_client


def wait_for_task(client, task_id, predicate=lambda result: result['status'] in ('completed', 'failed', 'cancelled')):
    import time

    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        response = client.get(f'/api/tasks/{task_id}')
        assert response.status_code == 200
        result = response.json()
        if predicate(result):
            return result
        time.sleep(0.01)
    pytest.fail(f'Task did not reach expected state: {result}')


class TestTaskExecution:
    def test_command_async_has_bounded_result_and_lossless_artifacts(self, task_client):
        import base64
        import json
        import sys
        from bear import artifacts

        command = shlex.join([sys.executable, '-c', 'print("x" * 100000)'])
        submission = task_client.post('/api/command', json={
            'command': command, 'use_cache': False, 'async_mode': True}).json()
        result = wait_for_task(task_client, submission['task_id'])
        assert result['status'] == 'completed'
        assert result['progress_percent'] == 100
        assert len(json.dumps(result)) < 16000
        handle = result['result']['stdout_artifact']['artifact_id']
        chunks, offset = [], 0
        while True:
            page = task_client.get(f'/api/artifacts/{handle}', params={'offset': offset, 'limit': 8192}).json()
            chunks.append(base64.b64decode(page['data']))
            if page['eof']:
                break
            offset = page['next_offset']
        assert b''.join(chunks) == b'x' * 100000 + b'\n'
        assert artifacts.artifact_path(handle).is_file()

    def test_cancel_identical_commands_targets_only_one_job(self, task_client):
        import sys

        command = shlex.join([sys.executable, '-u', '-c', 'import time; print("ready"); time.sleep(60)'])
        submissions = [task_client.post('/api/command', json={
            'command': command, 'use_cache': False, 'async_mode': True}).json() for _ in range(2)]
        ids = [result['task_id'] for result in submissions]
        assert ids[0] != ids[1]
        for task_id in ids:
            status = wait_for_task(task_client, task_id, lambda result: 'ready' in result.get('stdout_preview', ''))
            assert status['progress_percent'] is None
        response = task_client.delete(f'/api/tasks/{ids[0]}').json()
        assert response['cancel_requested'] is True
        assert wait_for_task(task_client, ids[0])['status'] == 'cancelled'
        assert task_client.get(f'/api/tasks/{ids[1]}').json()['status'] == 'running'
        task_client.delete(f'/api/tasks/{ids[1]}')
        assert wait_for_task(task_client, ids[1])['status'] == 'cancelled'
        assert not bear_server.active_processes

    def test_cancel_queued_job_does_not_run_and_queue_is_bounded(self, task_client, monkeypatch):
        import threading

        monkeypatch.setattr(tasks, 'TASK_WORKERS', 1)
        monkeypatch.setattr(tasks, 'MAX_PENDING_TASKS', 2)
        entered, release = threading.Event(), threading.Event()
        operation = MagicMock(return_value={'success': True})

        def block():
            entered.set()
            assert release.wait(10)
            return {'success': True}

        first = bear_server.submit_task(block, 'block')
        assert entered.wait(10)
        try:
            second = bear_server.submit_task(operation, 'queued')
            rejected = task_client.post('/api/command', json={'command': 'true', 'async_mode': True})
            assert rejected.status_code == 503
            task_client.delete(f'/api/tasks/{second["task_id"]}')
        finally:
            release.set()
        assert wait_for_task(task_client, first['task_id'])['status'] == 'completed'
        assert wait_for_task(task_client, second['task_id'])['status'] == 'cancelled'
        operation.assert_not_called()
        page = task_client.get('/api/tasks', params={'offset': 0, 'limit': 1}).json()
        assert len(page['tasks']) == 1
        assert page['total'] == 2 and page['next_offset'] == 1

    def test_failed_operation_and_expired_task_history(self, task_client, monkeypatch):
        monkeypatch.setattr(tasks, 'MAX_TASKS', 1)
        operation = MagicMock(side_effect=ValueError('bad analysis'))
        first = bear_server.submit_task(operation, 'failure')
        result = wait_for_task(task_client, first['task_id'])
        assert result['status'] == 'failed' and result['result']['error'] == 'bad analysis'
        second = bear_server.submit_task(lambda: {'success': True}, 'success')
        assert wait_for_task(task_client, second['task_id'])['status'] == 'completed'
        assert task_client.get(f'/api/tasks/{first["task_id"]}').status_code == 404

    def test_python_has_prepared_analyzers_and_unique_script_files(self, task_client):
        script = 'from __future__ import annotations\nimport pefile, capstone\nprint(pefile.__name__, capstone.__name__)'
        submissions = [task_client.post('/api/python/execute', json={
            'script': script, 'filename': 'same.py', 'async_mode': True}).json() for _ in range(2)]
        results = [wait_for_task(task_client, item['task_id']) for item in submissions]
        assert all(item['status'] == 'completed' for item in results), results
        assert all(item['result']['stdout'].strip() == 'pefile capstone' for item in results)
        paths = [item['result']['command'][-1] for item in results]
        assert len(set(paths)) == 2
        assert not any(os.path.exists(path) for path in paths)

    @pytest.mark.parametrize('route', ['triage', 'strings'])
    def test_native_analysis_can_run_asynchronously(self, task_client, tmp_path, route):
        binary = tmp_path / 'raw'
        binary.write_bytes(b'hello\0world')
        params = {'binary' if route == 'triage' else 'file_path': str(binary), 'async_mode': True}
        response = task_client.post(f'/api/tools/{route}', json=params).json()
        status = wait_for_task(task_client, response['task_id'])
        assert status['status'] == 'completed'
        assert status['result']['success'] is True

    def test_python_rejects_path_components(self, task_client):
        for params in ({'env_name': '../outside'}, {'filename': '../outside.py'}):
            response = task_client.post('/api/python/execute', json={'script': 'pass', **params})
            assert response.status_code == 400


if __name__ == '__main__':
    pytest.main([__file__, '-v'])
