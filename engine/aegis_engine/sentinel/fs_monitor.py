"""Real-time filesystem monitoring (watchdog) and removable drive insertion detector.

Note: User-mode filesystem notifications do not provide kernel-level pre-execution
blocking. AEGIS pairs this monitor with Windows Defender's on-access engine.
"""

from __future__ import annotations

import logging
import threading
import time
from pathlib import Path
from typing import Callable

import psutil
from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

logger = logging.getLogger(__name__)


class _AegisEventHandler(FileSystemEventHandler):
    def __init__(
        self,
        on_file_event: Callable[[str, str, str | None], None],
        ignore_prefixes: list[str],
    ) -> None:
        super().__init__()
        self.on_file_event = on_file_event
        self.ignore_prefixes = [p.lower() for p in ignore_prefixes]
        self._recent: dict[str, float] = {}

    def _should_ignore(self, path: str) -> bool:
        pl = path.lower()
        for pref in self.ignore_prefixes:
            if pl.startswith(pref):
                return True
        return False

    def _debounced_emit(self, event_type: str, src_path: str, dest_path: str | None = None) -> None:
        target = dest_path or src_path
        if self._should_ignore(target):
            return
        now = time.monotonic()
        key = f"{event_type}:{target}"
        if now - self._recent.get(key, 0.0) < 0.4:
            return
        self._recent[key] = now
        if len(self._recent) > 2000:
            cutoff = now - 10.0
            self._recent = {k: v for k, v in self._recent.items() if v >= cutoff}
        try:
            self.on_file_event(event_type, src_path, dest_path)
        except Exception as exc:
            logger.debug("FS callback error: %s", exc)

    def on_created(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._debounced_emit("created", str(event.src_path))

    def on_modified(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._debounced_emit("modified", str(event.src_path))

    def on_moved(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._debounced_emit("moved", str(event.src_path), str(event.dest_path))

    def on_deleted(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._debounced_emit("deleted", str(event.src_path))


class FilesystemMonitor:
    """Watches configured user directories and detects newly inserted removable drives."""

    def __init__(
        self,
        directories: list[str],
        ignore_prefixes: list[str],
        on_file_event: Callable[[str, str, str | None], None],
        on_removable_drive: Callable[[str], None] | None = None,
    ) -> None:
        self.directories = directories
        self.ignore_prefixes = ignore_prefixes
        self.on_file_event = on_file_event
        self.on_removable_drive = on_removable_drive

        self._observer: Observer | None = None
        self._watched_dirs: list[str] = []
        self._running = False
        self._drive_thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        self._known_removable: set[str] = set()

    @property
    def running(self) -> bool:
        return self._running

    @property
    def watched_directories(self) -> list[str]:
        return list(self._watched_dirs)

    def start(self) -> None:
        if self._running:
            return
        self._stop_event.clear()
        self._observer = Observer()
        handler = _AegisEventHandler(self.on_file_event, self.ignore_prefixes)
        self._watched_dirs = []

        for d in self.directories:
            p = Path(d)
            if p.exists() and p.is_dir():
                try:
                    self._observer.schedule(handler, str(p), recursive=True)
                    self._watched_dirs.append(str(p))
                except Exception as exc:
                    logger.warning("Could not watch directory %s: %s", p, exc)

        self._observer.start()
        self._running = True

        self._known_removable = self._current_removable_drives()
        self._drive_thread = threading.Thread(
            target=self._poll_removable_drives, daemon=True, name="aegis-removable-watch"
        )
        self._drive_thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._observer:
            try:
                self._observer.stop()
                self._observer.join(timeout=3)
            except Exception:
                pass
            self._observer = None
        self._running = False

    @staticmethod
    def _current_removable_drives() -> set[str]:
        drives: set[str] = set()
        try:
            for part in psutil.disk_partitions(all=False):
                if "removable" in part.opts.lower():
                    drives.add(part.mountpoint)
        except Exception:
            pass
        return drives

    def _poll_removable_drives(self) -> None:
        while not self._stop_event.is_set():
            if self._stop_event.wait(5.0):
                break
            current = self._current_removable_drives()
            added = current - self._known_removable
            self._known_removable = current
            for mount in added:
                if self.on_removable_drive:
                    try:
                        self.on_removable_drive(mount)
                    except Exception as exc:
                        logger.error("Removable drive handler error for %s: %s", mount, exc)
