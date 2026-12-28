"""Cache completed static inspections, never process output or artifact handles."""

import hashlib
import json
import logging
import os
import sqlite3
from pathlib import Path

from diskcache import Cache, Timeout

from bear.files import private_directory

logger = logging.getLogger(__name__)
MAX_ENTRY_BYTES = 4 * 1024 * 1024


def cache_enabled() -> bool:
    return os.getenv("BEAR_GHIDRA_CACHE_ENABLED", "true").lower() in {"1", "true", "yes", "on"}


def result_key(generation: str, fingerprint: dict, query: dict) -> str:
    identity = [1, generation, fingerprint, query]
    return hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest()


def successful_inspection(result: dict) -> bool:
    if result.get("success") is not True or result.get("partial") or result.get("truncated"):
        return False
    payload = result.get("decompiled", result.get("disassembled", result))
    return not payload.get("error") and not any(f.get("error") for f in payload.get("functions", []))


class ResultCache:
    """A separate, bounded JSON-only namespace. Cache failures are non-fatal."""

    def __init__(self, directory: Path, ttl: int, size_limit: int):
        self.directory = directory
        self.ttl = ttl
        self.size_limit = size_limit

    def _open(self) -> Cache:
        path = private_directory(str(self.directory))
        return Cache(str(path), timeout=0.2, size_limit=self.size_limit, statistics=True)

    def get(self, key: str) -> dict | None:
        try:
            with self._open() as store:
                raw = store.get(key)
                if isinstance(raw, bytes) and len(raw) <= MAX_ENTRY_BYTES:
                    result = json.loads(raw)
                    if isinstance(result, dict) and successful_inspection(result):
                        return result
        except (OSError, Timeout, sqlite3.Error, ValueError, AttributeError, TypeError, RecursionError):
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
        except (OSError, Timeout, sqlite3.Error, ValueError):
            logger.warning("Could not write Ghidra result cache")

    def stats(self) -> dict:
        with self._open() as store:
            hits, misses = store.stats()
            return {"enabled": cache_enabled(), "hits": hits, "misses": misses,
                    "size": len(store), "volume_bytes": store.volume(),
                    "size_limit_bytes": self.size_limit, "ttl_seconds": self.ttl}

    def clear(self) -> None:
        with self._open() as store:
            store.clear()
            store.stats(reset=True)
