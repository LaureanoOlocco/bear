"""File API operations relative to a private directory on POSIX."""

import os
import stat
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path


def private_directory(directory: str) -> Path:
    base = Path(directory).absolute()
    base.mkdir(mode=0o700, exist_ok=True)
    info = base.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o022:
        raise ValueError(f"Unsafe BEAR directory: {base}")
    return base


_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


@contextmanager
def _directory(base: Path, parts: tuple[str, ...], *, create: bool = False) -> Iterator[int]:
    """Open each component relative to the previous fd; never follow a symlink."""
    fd = os.open(base, _DIR_FLAGS)
    try:
        for part in parts:
            if create:
                try:
                    os.mkdir(part, mode=0o700, dir_fd=fd)
                except FileExistsError:
                    pass
            child = os.open(part, _DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


def _parts(name: str, *, allow_root: bool = False) -> tuple[str, ...]:
    path = Path(name)
    if path.is_absolute() or ".." in path.parts or "\0" in name or (not path.parts and not allow_root):
        raise ValueError("Expected a relative path inside the BEAR file directory")
    return path.parts


def _remove(parent: int, name: str, *, nested: bool = False) -> None:
    info = os.stat(name, dir_fd=parent, follow_symlinks=False)
    if stat.S_ISLNK(info.st_mode) and not nested:
        raise ValueError("Cannot delete through a symbolic link")
    if not stat.S_ISDIR(info.st_mode):
        os.unlink(name, dir_fd=parent)
        return
    # shutil.rmtree only gained dir_fd in Python 3.11.
    child = os.open(name, _DIR_FLAGS, dir_fd=parent)
    try:
        with os.scandir(child) as entries:
            for entry in entries:
                _remove(child, entry.name, nested=True)
    finally:
        os.close(child)
    os.rmdir(name, dir_fd=parent)


class FileOperationsManager:
    def __init__(self, base_dir: str = "/tmp/bear_files"):
        self.base_dir = private_directory(base_dir)
        self.max_file_size = 100 * 1024 * 1024

    def _write(self, filename: str, content: bytes, *, create: bool, append: bool) -> dict:
        try:
            parts = _parts(filename)
            if len(content) > self.max_file_size:
                raise ValueError(f"File size exceeds {self.max_file_size} bytes")
            flags = os.O_WRONLY | os.O_NOFOLLOW | os.O_NONBLOCK
            if create:
                flags |= os.O_CREAT
            if append:
                flags |= os.O_APPEND
            with _directory(self.base_dir, parts[:-1], create=create) as parent:
                fd = os.open(parts[-1], flags, mode=0o600, dir_fd=parent)
                with os.fdopen(fd, "wb") as target:
                    info = os.fstat(fd)
                    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                        raise ValueError("Expected a regular file without hard links")
                    if append and info.st_size + len(content) > self.max_file_size:
                        raise ValueError(f"File size exceeds {self.max_file_size} bytes")
                    if not append:
                        target.truncate(0)
                    target.write(content)
            return {"success": True, "path": str(self.base_dir / filename), "size": len(content)}
        except (OSError, ValueError) as exc:
            return {"success": False, "error": str(exc)}

    def create_file(self, filename: str, content: str, binary: bool = False) -> dict:
        payload = content if binary and isinstance(content, bytes) else content.encode()
        return self._write(filename, payload, create=True, append=False)

    def modify_file(self, filename: str, content: str, append: bool = False) -> dict:
        return self._write(filename, content.encode(), create=False, append=append)

    def delete_file(self, filename: str) -> dict:
        try:
            parts = _parts(filename)
            with _directory(self.base_dir, parts[:-1]) as parent:
                _remove(parent, parts[-1])
            return {"success": True}
        except (OSError, ValueError) as exc:
            return {"success": False, "error": str(exc)}

    def list_files(self, directory: str = ".") -> dict:
        try:
            files = []
            with _directory(self.base_dir, _parts(directory, allow_root=True)) as fd, os.scandir(fd) as entries:
                for entry in entries:
                    info = entry.stat(follow_symlinks=False)
                    if stat.S_ISLNK(info.st_mode):
                        continue
                    files.append({
                        "name": entry.name,
                        "type": "directory" if stat.S_ISDIR(info.st_mode) else "file",
                        "size": info.st_size if stat.S_ISREG(info.st_mode) else 0,
                        "modified": datetime.fromtimestamp(info.st_mtime).isoformat(),
                    })
            return {"success": True, "files": files}
        except (OSError, ValueError) as exc:
            return {"success": False, "error": str(exc)}
