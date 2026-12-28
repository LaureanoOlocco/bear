"""One optional PyGhidra JVM. Only the parent has a handle to the socket."""

import json
import shutil
import socket
import sys
import time
from pathlib import Path

from bear.ghidra_backend import SCRIPTS


def _reject_links(directory: str, names: list[str]) -> set[str]:
    if any((Path(directory) / name).is_symlink() for name in names):
        raise ValueError("Unexpected link in Ghidra project")
    return set()


def serve(channel: socket.socket, install: Path, source: Path, snapshot: Path, heap_mb: int) -> None:
    import pyghidra
    from pyghidra.launcher import HeadlessPyGhidraLauncher

    start = time.monotonic()
    launcher = HeadlessPyGhidraLauncher(install_dir=install)
    launcher.add_vmargs(f"-Xmx{heap_mb}m")
    launcher.start()
    from generic.jar import ResourceFile
    from ghidra.app.script import GhidraScriptUtil

    timings = {"jvm_ms": round((time.monotonic() - start) * 1000, 3)}
    start = time.monotonic()
    # Never keep a lock on BEAR's authoritative project across requests.
    if source.is_symlink():
        raise ValueError("Unexpected project link")
    shutil.copytree(source, snapshot, ignore=_reject_links)
    host = GhidraScriptUtil.acquireBundleHostReference()
    try:
        host.add(ResourceFile(str(SCRIPTS)), True, True)
        with pyghidra.open_project(str(snapshot), "bear_project") as project:
            program_file, = project.getProjectData().getRootFolder().getFiles()
            with pyghidra.program_context(project, program_file.getPathname()) as program:
                timings["open_snapshot_ms"] = round((time.monotonic() - start) * 1000, 3)
                with channel.makefile("rb") as requests:
                    while line := requests.readline(65537):
                        if len(line) > 65536:
                            raise ValueError("Request too large")
                        script, args, limit = json.loads(line)
                        if script not in {"InspectBinary.java", "DecompileFunction.java",
                                          "DisassembleFunction.java"}:
                            raise ValueError("Unexpected inspection script")
                        start = time.monotonic()
                        stdout, stderr = pyghidra.ghidra_script(
                            str(SCRIPTS / script), project, program, script_args=args,
                            echo_stdout=False, echo_stderr=False,
                        )
                        timings["script_ms"] = round((time.monotonic() - start) * 1000, 3)
                        output = stdout.encode()
                        if len(output) + len(stderr.encode()) > limit:
                            raise ValueError("Output too large")
                        channel.sendall(json.dumps([len(output), timings]).encode() + b"\n")
                        channel.sendall(output)
                        del output, stdout, stderr
                        timings = {}
    finally:
        GhidraScriptUtil.releaseBundleHostReference()


if __name__ == "__main__":
    with socket.socket(fileno=int(sys.argv[1])) as connection:
        try:
            serve(connection, Path(sys.argv[2]), Path(sys.argv[3]), Path(sys.argv[4]), int(sys.argv[5]))
        except Exception as exc:
            # Avoid sending local paths, script data or Java exception text to clients.
            connection.sendall(json.dumps({"failure": type(exc).__name__}).encode() + b"\n")
            raise SystemExit(1) from None
