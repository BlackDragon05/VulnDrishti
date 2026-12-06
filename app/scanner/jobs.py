"""Abstract job runner and local thread-backed background worker with cancellation."""

from __future__ import annotations

import logging
import threading
from abc import ABC, abstractmethod
from collections.abc import Callable

logger = logging.getLogger(__name__)


class JobRunner(ABC):
    """Abstract interface allowing future swap to Redis/RQ or Celery if needed."""

    @abstractmethod
    def submit(self, job_id: int, fn: Callable[[threading.Event], None]) -> None:
        """Schedule background execution for job_id receiving a cancellation Event."""

    @abstractmethod
    def cancel(self, job_id: int) -> bool:
        """Signal cooperative cancellation for job_id."""

    @abstractmethod
    def is_running(self, job_id: int) -> bool:
        """Return True if job_id is currently active."""


class LocalThreadJobRunner(JobRunner):
    """Lightweight daemon-thread worker for single-node local dashboard runs."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._cancel_events: dict[int, threading.Event] = {}
        self._threads: dict[int, threading.Thread] = {}

    def submit(self, job_id: int, fn: Callable[[threading.Event], None]) -> None:
        cancel_event = threading.Event()

        def _wrapper() -> None:
            try:
                fn(cancel_event)
            except Exception:
                logger.exception("Background scan job %s raised unhandled exception", job_id)
            finally:
                with self._lock:
                    self._threads.pop(job_id, None)

        thread = threading.Thread(
            target=_wrapper,
            name=f"vulndrishti-scan-{job_id}",
            daemon=True,
        )
        with self._lock:
            self._cancel_events[job_id] = cancel_event
            self._threads[job_id] = thread
        thread.start()

    def cancel(self, job_id: int) -> bool:
        with self._lock:
            ev = self._cancel_events.get(job_id)
            if ev is None:
                return False
            ev.set()
            return True

    def is_running(self, job_id: int) -> bool:
        with self._lock:
            thread = self._threads.get(job_id)
            return bool(thread and thread.is_alive())
