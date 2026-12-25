from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field


@dataclass
class ScanProgress:
    scan_id: str
    owner_session_hash: str | None
    status: str = "queued"  # queued | running | completed | failed
    stage: str = "Starting scan..."
    completed_steps: int = 0
    total_steps: int = 1
    percent: int = 0
    error_message: str | None = None
    updated_at: float = field(default_factory=time.time)

    def to_dict(self) -> dict:
        return {
            "scan_id": self.scan_id,
            "status": self.status,
            "stage": self.stage,
            "completed_steps": self.completed_steps,
            "total_steps": self.total_steps,
            "percent": self.percent,
            "error_message": self.error_message,
        }


class ProgressStore:
    """
    Scan progress tracker backed by the database (`scans` table) when a DB session
    is provided, so progress survives restarts and works across separate API/worker
    containers. Also keeps a small in-memory mirror for fast local fallback.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._items: dict[str, ScanProgress] = {}

    def init(self, scan_id: str, owner_session_hash: str | None, total_steps: int, stage: str = "Queued", db=None) -> None:
        total = max(1, total_steps)
        with self._lock:
            self._prune_old_locked()
            self._items[scan_id] = ScanProgress(
                scan_id=scan_id,
                owner_session_hash=owner_session_hash,
                status="queued" if stage.lower().startswith("queued") else "running",
                stage=stage,
                completed_steps=0,
                total_steps=total,
                percent=0,
                updated_at=time.time(),
            )
        if db is not None:
            from app.db.models import Scan

            scan = db.query(Scan).filter(Scan.id == scan_id).first()
            if scan is not None:
                scan.progress_stage = stage[:255]
                scan.progress_completed = 0
                scan.progress_total = total
                scan.progress_percent = 0
                db.commit()

    def update(
        self,
        scan_id: str,
        *,
        stage: str,
        completed_steps: int | None = None,
        total_steps: int | None = None,
        status: str | None = None,
        error_message: str | None = None,
        db=None,
    ) -> None:
        with self._lock:
            item = self._items.get(scan_id)
            if item is not None:
                if total_steps is not None:
                    item.total_steps = max(1, total_steps)
                if completed_steps is not None:
                    item.completed_steps = max(0, min(completed_steps, item.total_steps))
                if status is not None:
                    item.status = status
                if error_message is not None:
                    item.error_message = error_message
                item.stage = stage
                item.percent = int(round((item.completed_steps / item.total_steps) * 100))
                if item.status == "completed":
                    item.completed_steps = item.total_steps
                    item.percent = 100
                item.updated_at = time.time()

        if db is not None:
            from app.db.models import Scan

            scan = db.query(Scan).filter(Scan.id == scan_id).first()
            if scan is not None:
                if total_steps is not None:
                    scan.progress_total = max(1, total_steps)
                tot = max(1, scan.progress_total or 1)
                if completed_steps is not None:
                    scan.progress_completed = max(0, min(completed_steps, tot))
                done = scan.progress_completed or 0
                if status is not None:
                    scan.status = status
                if error_message is not None:
                    scan.error_message = error_message
                scan.progress_stage = stage[:255]
                scan.progress_percent = 100 if (status == "completed") else int(round((done / tot) * 100))
                if status == "completed":
                    scan.progress_completed = tot
                db.commit()

    def get(self, scan_id: str) -> ScanProgress | None:
        with self._lock:
            return self._items.get(scan_id)

    def _prune_old_locked(self) -> None:
        cutoff = time.time() - 3600  # keep completed entries for 1 hour
        stale = [k for k, v in self._items.items() if v.updated_at < cutoff]
        for k in stale:
            self._items.pop(k, None)


progress_store = ProgressStore()
