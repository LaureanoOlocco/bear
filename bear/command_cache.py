"""Disk-backed command results. Ghidra inspection results have a separate store."""

import hashlib
import json
import os
import threading

from diskcache import Cache

CACHE_SIZE = int(os.environ.get("BEAR_CACHE_SIZE", "1000"))
CACHE_TTL = int(os.environ.get("BEAR_CACHE_TTL", "3600"))
CACHE_DIR = os.environ.get("BEAR_CACHE_DIR", ".bear_cache")
CACHE_SIZE_LIMIT = int(os.environ.get("BEAR_CACHE_SIZE_LIMIT", "1073741824"))


class BearCache:
    def __init__(self, directory: str = CACHE_DIR, max_size: int = CACHE_SIZE,
                 ttl: int = CACHE_TTL, size_limit: int = CACHE_SIZE_LIMIT):
        self.cache = Cache(directory, size_limit=size_limit)
        self.directory = directory
        self.max_size = max_size
        self.ttl = ttl
        self.lock = threading.Lock()
        self.stats = {"hits": 0, "misses": 0, "evictions": 0}

    def _fingerprint_file(self, path: str) -> dict:
        if not path or not os.path.exists(path):
            return {"path": path, "exists": False}
        stat = os.stat(path)
        return {
            "path": os.path.abspath(path),
            "exists": True,
            "size": stat.st_size,
            "mtime_ns": stat.st_mtime_ns,
        }

    def _normalize_params(self, params: dict) -> dict:
        normalized = dict(params or {})
        fingerprints = {}
        for field in ("binary", "file_path", "libc_path", "libc", "ld", "script_file"):
            if normalized.get(field):
                fingerprints[field] = self._fingerprint_file(str(normalized[field]))
        if fingerprints:
            normalized["_file_fingerprints"] = fingerprints
        return normalized

    def _generate_key(self, command: str | list[str], params: dict) -> str:
        key_data = json.dumps({
            "command": command,
            "params": self._normalize_params(params),
        }, sort_keys=True, default=str)
        return hashlib.sha256(key_data.encode()).hexdigest()

    def get(self, command: str | list[str], params: dict) -> dict | None:
        data = self.cache.get(self._generate_key(command, params))
        with self.lock:
            self.stats["misses" if data is None else "hits"] += 1
        return data

    def set(self, command: str | list[str], params: dict, result: dict) -> None:
        key = self._generate_key(command, params)
        self.cache.set(key, result, expire=self.ttl)
        while len(self.cache) > self.max_size:
            oldest_key = next(self.cache.iterkeys(), None)
            if oldest_key is None:
                break
            if self.cache.delete(oldest_key):
                with self.lock:
                    self.stats["evictions"] += 1

    def clear(self) -> None:
        self.cache.clear()
        with self.lock:
            self.stats = {"hits": 0, "misses": 0, "evictions": 0}

    def get_stats(self) -> dict:
        with self.lock:
            stats = dict(self.stats)
        total = stats["hits"] + stats["misses"]
        hit_rate = stats["hits"] / total * 100 if total else 0
        return {
            "backend": "diskcache",
            "directory": self.directory,
            "size": len(self.cache),
            "max_size": self.max_size,
            "size_limit_bytes": self.cache.size_limit,
            "volume_bytes": self.cache.volume(),
            "ttl_seconds": self.ttl,
            "hit_rate": f"{hit_rate:.1f}%",
            **stats,
        }
