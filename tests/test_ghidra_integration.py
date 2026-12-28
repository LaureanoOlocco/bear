"""Opt-in Ghidra runtime checks. All samples are generated, never executed."""

import asyncio
import os

import pytest
from fastapi.testclient import TestClient
from fastmcp import Client

from bear import mcp, server
from bear.ghidra_cache import ResultCache
from bear.ghidra_sessions import SessionPool

pytestmark = pytest.mark.skipif(
    os.getenv("BEAR_TEST_GHIDRA") != "1", reason="requires Ghidra, the pyghidra extra, gcc and GNU ld"
)


@pytest.fixture
def ghidra_api(tmp_path, monkeypatch):
    monkeypatch.setenv("BEAR_GHIDRA_PROJECT_DIR", str(tmp_path / "projects"))
    monkeypatch.setenv("BEAR_ARTIFACT_DIR", str(tmp_path / "artifacts"))
    monkeypatch.setenv("BEAR_GHIDRA_CACHE_ENABLED", "false")
    monkeypatch.setattr(server, "ghidra_cache", ResultCache(tmp_path / "results", 60, 1024**2))
    monkeypatch.setattr(server, "ghidra_sessions", SessionPool(1, 120, 1024))
    headers = {"Authorization": f"Bearer {server.API_TOKEN}"} if server.API_TOKEN else {}
    with TestClient(server.app, base_url="http://127.0.0.1", client=("127.0.0.1", 50000),
                    headers=headers) as api:
        yield api
    assert not list(tmp_path.glob("projects/*/session-*"))


@pytest.mark.parametrize("fmt", ["elf", "pe"])
def test_real_inspections(ghidra_api, tmp_path, monkeypatch, fmt):
    from benchmarks.ghidra import fixture

    binary = str(fixture(tmp_path, 8, fmt))

    def inspect(operation, **params):
        response = ghidra_api.post(f"/api/tools/ghidra/{operation}", json={"binary": binary, **params})
        assert response.status_code == 200, response.text[:500]
        return response.json()

    monkeypatch.setenv("BEAR_GHIDRA_BACKEND", "headless")
    listing = inspect("functions")
    assert listing["success"] and len(listing["functions"]) >= 2
    rows = listing["functions"]
    first = rows[0]
    address = "0x" + first["address"]
    if fmt == "elf":
        assert first["name"] == "add0"
    targets = ["main", first["name"], address]
    reference = inspect("decompile", functions=targets)
    assert reference["success"], reference
    expected = reference["decompiled"]["functions"]
    assert [item["name"] for item in expected] == ["main", first["name"], first["name"]]
    assert expected[1] == expected[2]

    monkeypatch.delenv("BEAR_GHIDRA_BACKEND")
    status = ghidra_api.get("/api/tools/ghidra/pyghidra").json()
    assert status["configured_backend"] == "auto" and status["effective_backend"] == "pyghidra", status
    assert status["sessions"]["active"] == 0
    assert inspect("functions") == listing
    assert ghidra_api.get("/api/tools/ghidra/pyghidra").json()["sessions"]["active"] == 1
    assert inspect("decompile", functions=targets) == reference
    assert inspect("disassemble", function=first["name"])["disassembled"]["functions"][0]["instructions"]
    projected = []
    offset = 0
    while offset is not None:
        page = inspect("functions", fields=["name"], limit=3, offset=offset)
        assert page["success"] and page["offset"] == offset and len(page["functions"]) <= 3
        projected.extend(page["functions"])
        offset = page["next_offset"]
        assert offset is None or offset == len(projected) <= len(rows) and offset > page["offset"]
    assert projected == [{"name": row["name"]} for row in rows]
    assert inspect("functions", fields=["name"], address=address)["functions"] == projected[:1]

    monkeypatch.setenv("BEAR_GHIDRA_CACHE_ENABLED", "true")
    partial = inspect("decompile", functions=[address, "absent_function"])
    assert not partial["success"] and partial["partial"]
    assert partial["decompiled"]["functions"][0] == expected[1]
    assert partial["decompiled"]["functions"][1]["error"]
    assert server.ghidra_cache.stats()["size"] == 0
    assert inspect("decompile", functions=targets) == reference
    server.ghidra_sessions.close()

    # Exercise the MCP tool schema and API route together, with in-process HTTP.
    async def cached_batch():
        backend = mcp.BearClient("http://127.0.0.1")
        with backend.session:
            def request(method, url, *, timeout, allow_redirects, **kwargs):
                return ghidra_api.request(method, url, follow_redirects=allow_redirects, **kwargs)

            monkeypatch.setattr(backend.session, "request", request)
            async with Client(mcp.setup_mcp_server(backend)) as client:
                status = (await client.call_tool("ghidra_pyghidra", {})).structured_content
                assert status["effective_backend"] == "pyghidra" and status["sessions"]["active"] == 0
                assert status["cache_enabled"] and status["custom_scripts"] is False
                assert set(status["inspection_tools"]) == {
                    tool.name for tool in await client.list_tools()
                    if tool.name.startswith("ghidra_") and tool.name != "ghidra_pyghidra"
                }
                result = await client.call_tool("ghidra_decompile", {"binary": binary, "functions": targets})
                return result.structured_content

    assert asyncio.run(cached_batch()) == reference
    assert server.ghidra_cache.stats()["hits"] == 1
    assert server.ghidra_sessions.stats()["active"] == 0
