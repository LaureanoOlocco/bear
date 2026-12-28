"""Cache completed static inspections, never process output or artifact handles."""

import hashlib
import json
import logging
import os
import sqlite3
import threading
from pathlib import Path

from diskcache import Cache, Timeout

from bear.files import private_directory

logger = logging.getLogger(__name__)
MAX_ENTRY_BYTES = 4 * 1024 * 1024
CACHE_ERRORS = (OSError, Timeout, sqlite3.Error, ValueError)


def cache_enabled() -> bool:
    return os.getenv("BEAR_GHIDRA_CACHE_ENABLED", "true").lower() in {"1", "true", "yes", "on"}


def result_key(generation: str, fingerprint: dict, query: dict) -> str:
    identity = [1, generation, fingerprint, query]
    return hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest()


def successful_inspection(result: dict) -> bool:
    if result.get("success") is not True or result.get("partial") or result.get("truncated"):
        return False
    payload = result.get("decompiled", result.get("disassembled", result))
    if not isinstance(payload, dict) or payload.get("error"):
        return False
    rows = payload.get("functions", [])
    return isinstance(rows, list) and all(isinstance(row, dict) and not row.get("error") for row in rows)


class ResultCache:
    """A separate, bounded JSON-only namespace. Cache failures are non-fatal."""

    def __init__(self, directory: Path, ttl: int, size_limit: int):
        self.directory = directory
        self.ttl = ttl
        self.size_limit = size_limit
        self._store: Cache | None = None
        self._init_lock = threading.Lock()

    def _open(self) -> Cache:
        path = private_directory(str(self.directory))
        # Initialize the schema once. Diskcache manages SQLite connections per thread.
        with self._init_lock:
            if self._store is None:
                self._store = Cache(str(path), timeout=0.2, size_limit=self.size_limit, statistics=True)
            return self._store

    def get(self, key: str) -> dict | None:
        try:
            with self._open() as store:
                raw = store.get(key)
                if isinstance(raw, bytes) and len(raw) <= MAX_ENTRY_BYTES:
                    result = json.loads(raw)
                    if isinstance(result, dict) and successful_inspection(result):
                        return result
        except (*CACHE_ERRORS, TypeError, RecursionError):
            logger.warning("Could not read Ghidra result cache")
        return None

    def put(self, key: str, result: dict) -> None:
        if not successful_inspection(result):
            return
        encoded = bytearray()
        for part in json.JSONEncoder(separators=(",", ":")).iterencode(result):
            if len(encoded) + len(part) > min(MAX_ENTRY_BYTES, self.size_limit):
                return
            encoded.extend(part.encode("ascii"))
        try:
            with self._open() as store:
                store.set(key, bytes(encoded), expire=self.ttl)
        except CACHE_ERRORS:
            logger.warning("Could not write Ghidra result cache")

    def stats(self) -> dict:
        try:
            with self._open() as store:
                hits, misses = store.stats()
                return {"enabled": cache_enabled(), "hits": hits, "misses": misses,
                        "size": len(store), "volume_bytes": store.volume(),
                        "size_limit_bytes": self.size_limit, "ttl_seconds": self.ttl}
        except CACHE_ERRORS:
            return {"enabled": cache_enabled(), "error": "Ghidra result cache unavailable"}

    def clear(self) -> None:
        with self._open() as store:
            store.clear()
            store.stats(reset=True)
