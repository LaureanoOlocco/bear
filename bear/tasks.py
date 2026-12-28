"""Single-process task queue, progress, cancellation and result history."""

import logging
import os
import threading
import time
import uuid
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor

from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import JSONResponse

from bear.artifacts import bounded_result

logger = logging.getLogger(__name__)
router = APIRouter()
task_results: dict[str, dict] = {}
task_lock = threading.Lock()
task_context = threading.local()
task_executor: ThreadPoolExecutor | None = None
TASK_WORKERS = max(1, int(os.environ.get("BEAR_TASK_WORKERS", "4")))
MAX_TASKS = max(1, int(os.environ.get("BEAR_MAX_TASKS", "1000")))
MAX_PENDING_TASKS = max(1, int(os.environ.get("BEAR_MAX_PENDING_TASKS", "100")))
TASK_TTL = max(1, int(os.environ.get("BEAR_TASK_TTL", "86400")))
ACTIVE = ("queued", "running")


class TaskCancelled(Exception):
    """Cooperative cancellation, raised only on the thread owning a task."""


def check_task_cancelled() -> None:
    event = getattr(task_context, "cancel_event", None)
    if event is not None and event.is_set():
        raise TaskCancelled()


def update_task_progress(**fields) -> None:
    task_id = getattr(task_context, "task_id", None)
    if task_id is None:
        return
    check_task_cancelled()
    if "partial_results" in fields:
        partial = bounded_result(fields["partial_results"])
        if isinstance(partial, dict) and partial.get("truncated"):
            fields["partial_results"] = []
            fields["partial_results_artifact"] = partial["artifact"]
        else:
            fields["partial_results"] = partial
    with task_lock:
        info = task_results[task_id]
        if info["status"] == "running":
            info.update(fields, updated_at=time.time())


def _run(task_id: str, label: str, event: threading.Event, operation: Callable[[], dict]) -> None:
    task_context.task_id = task_id
    task_context.cancel_event = event
    status, result = "failed", None
    try:
        with task_lock:
            check_task_cancelled()
            task_results[task_id].update(status="running", started_at=time.time())
        result = bounded_result(operation())
        check_task_cancelled()
        status = "completed" if result.get("success") else "failed"
    except TaskCancelled:
        status = "cancelled"
    except Exception as exc:
        logger.exception("Task %s (%s) failed", task_id, label)
        result = {"success": False, "error": str(exc)[:4096]}
    finally:
        with task_lock:
            # A cancellation racing with completion must not be overwritten.
            if event.is_set():
                status, result = "cancelled", None
            info = task_results[task_id]
            info.update(status=status, stage=status, result=result, completed_at=time.time())
            if status == "completed":
                info["progress_percent"] = 100.0
            info.pop("_cancel_event", None)
        task_context.__dict__.clear()
        logger.info("Task task_id=%s operation=%s status=%s", task_id, label, status)


def _ensure_capacity(now: float) -> None:
    """Prune expired results and evict the oldest completed tasks under task_lock."""
    finished = sorted((key for key, info in task_results.items() if info["status"] not in ACTIVE),
                      key=lambda key: task_results[key]["completed_at"] or 0)
    active = len(task_results) - len(finished)
    for key in finished:
        if len(task_results) < MAX_TASKS and now - (task_results[key]["completed_at"] or 0) <= TASK_TTL:
            break
        del task_results[key]
    if active >= MAX_PENDING_TASKS or len(task_results) >= MAX_TASKS:
        raise HTTPException(503, "Task queue is full; wait for existing tasks to finish")


def submit_task(operation: Callable[[], dict], label: str) -> dict:
    global task_executor
    task_id = uuid.uuid4().hex
    event = threading.Event()
    with task_lock:
        now = time.time()
        _ensure_capacity(now)
        if task_executor is None:
            task_executor = ThreadPoolExecutor(max_workers=TASK_WORKERS, thread_name_prefix="bear-task")
        task_results[task_id] = {
            "task_id": task_id, "status": "queued", "stage": "queued", "command": label,
            "submitted_at": now, "started_at": None, "completed_at": None,
            "result": None, "progress_percent": None, "cancel_requested": False,
            "_cancel_event": event,
        }
        try:
            task_executor.submit(_run, task_id, label, event, operation)
        except Exception:
            del task_results[task_id]
            raise
    return {"success": True, "async": True, "task_id": task_id, "status": "queued",
            "message": f"Poll GET /api/tasks/{task_id} for progress and results"}


def shutdown() -> None:
    global task_executor
    with task_lock:
        for info in task_results.values():
            if info["status"] in ACTIVE:
                info["cancel_requested"] = True
                info["_cancel_event"].set()
        executor, task_executor = task_executor, None
    if executor is not None:
        executor.shutdown(wait=True)


@router.get("/api/tasks")
def list_tasks(offset: int = Query(0, ge=0), limit: int = Query(50, ge=1, le=200)):
    """Page task summaries without duplicating their results."""
    with task_lock:
        tasks = []
        entries = list(task_results.items())
        for task_id, info in entries[offset:offset + limit]:
            entry = {
                "task_id": task_id,
                "status": info["status"],
                "submitted_at": info["submitted_at"],
                "started_at": info["started_at"],
                "completed_at": info["completed_at"],
                "command": info["command"],
                "progress_percent": info.get("progress_percent"),
                "stage": info.get("stage", info["status"]),
                "cancel_requested": info.get("cancel_requested", False),
            }
            if info["status"] == "running" and info["started_at"]:
                entry["runtime_seconds"] = round(time.time() - info["started_at"], 1)
            tasks.append(entry)
    end = min(len(entries), offset + limit)
    return {"success": True, "total": len(entries), "tasks": tasks,
            "offset": offset, "next_offset": end if end < len(entries) else None}


@router.get("/api/tasks/{task_id}")
def get_task(task_id: str):
    """Get the status and result of a specific async task."""
    with task_lock:
        info = task_results.get(task_id)
        if info is None:
            raise HTTPException(404, f"Task not found: {task_id}")
        response = {key: value for key, value in info.items()
                    if not key.startswith("_") and key not in ("result", "command")}
        if info["status"] == "running" and info["started_at"]:
            response["runtime_seconds"] = round(time.time() - info["started_at"], 1)
        if info["status"] in ("completed", "failed") and info["result"] is not None:
            response["result"] = info["result"]
    return response


@router.delete("/api/tasks/{task_id}")
def cancel_task(task_id: str):
    """Request cancellation; report cancelled only once the worker has cleaned up."""
    with task_lock:
        info = task_results.get(task_id)
        if info is None:
            raise HTTPException(404, f"Task not found: {task_id}")
        status = info["status"]
        if status not in ACTIVE:
            return JSONResponse(status_code=400, content={
                "success": False, "task_id": task_id, "error": f"Task already {status}, cannot cancel"})
        info["cancel_requested"] = True
        info["_cancel_event"].set()
    return {"success": True, "task_id": task_id, "status": status, "cancel_requested": True}
