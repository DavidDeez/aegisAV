"""Autonomous scan and threat intelligence scheduler with missed-scan recovery."""

from __future__ import annotations

import logging
import threading
from datetime import datetime, timedelta, timezone
from typing import Callable

from aegis_engine.config import AegisConfig
from aegis_engine.database import AegisDatabase
from aegis_engine.models import ScanMode, utc_now_iso

logger = logging.getLogger(__name__)


class AegisScheduler:
    """Manages daily quick scans, weekly Sunday deep scans, startup inspections, and 6h TI checks."""

    def __init__(
        self,
        db: AegisDatabase,
        config: AegisConfig,
        trigger_scan_cb: Callable[[ScanMode], None],
        trigger_ti_refresh_cb: Callable[[], None],
        trigger_startup_inspection_cb: Callable[[], None],
    ) -> None:
        self.db = db
        self.config = config
        self.trigger_scan_cb = trigger_scan_cb
        self.trigger_ti_refresh_cb = trigger_ti_refresh_cb
        self.trigger_startup_inspection_cb = trigger_startup_inspection_cb
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._startup_done = False

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._init_schedules()
        self._thread = threading.Thread(target=self._loop, daemon=True, name="aegis-scheduler")
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread:
            self._thread.join(timeout=3)

    def _init_schedules(self) -> None:
        now = datetime.now(timezone.utc)
        defaults = {
            "quick_scan_daily": self._next_daily_run(now, self.config.scheduler.quick_scan_daily_hour),
            "deep_scan_weekly": self._next_weekly_run(
                now,
                self.config.scheduler.deep_scan_weekday,
                self.config.scheduler.deep_scan_hour,
            ),
            "ti_update_6h": (now + timedelta(hours=self.config.scheduler.ti_update_interval_hours)).isoformat(),
        }
        for name, next_iso in defaults.items():
            existing = self.db.get_scheduler_state(name)
            if not existing:
                self.db.upsert_scheduler_state(name, None, next_iso, "scheduled", 0)

    @staticmethod
    def _next_daily_run(now: datetime, hour: int) -> str:
        candidate = now.replace(hour=hour, minute=0, second=0, microsecond=0)
        if candidate <= now:
            candidate += timedelta(days=1)
        return candidate.isoformat()

    @staticmethod
    def _next_weekly_run(now: datetime, weekday: int, hour: int) -> str:
        days_ahead = (weekday - now.weekday()) % 7
        candidate = (now + timedelta(days=days_ahead)).replace(hour=hour, minute=0, second=0, microsecond=0)
        if candidate <= now:
            candidate += timedelta(days=7)
        return candidate.isoformat()

    def evaluate_due_tasks(self, now: datetime | None = None) -> list[str]:
        """Check all scheduled tasks and run any that are due (including missed-scan recovery)."""
        now = now or datetime.now(timezone.utc)
        executed: list[str] = []

        if self.config.scheduler.startup_inspection_enabled and not self._startup_done:
            self._startup_done = True
            try:
                self.trigger_startup_inspection_cb()
                self.db.upsert_scheduler_state("startup_inspection", utc_now_iso(), None, "completed", 0)
                executed.append("startup_inspection")
            except Exception as exc:
                logger.error("Startup inspection failed: %s", exc)

        for task_name in ("quick_scan_daily", "deep_scan_weekly", "ti_update_6h"):
            state = self.db.get_scheduler_state(task_name)
            if not state or not state.get("next_run_at"):
                continue
            try:
                next_dt = datetime.fromisoformat(state["next_run_at"])
            except ValueError:
                continue

            if now >= next_dt:
                missed = int(state.get("missed_count", 0))
                if (now - next_dt) > timedelta(minutes=30):
                    missed += 1
                    if not self.config.scheduler.missed_scan_recovery:
                        # Skip and advance schedule
                        self._advance_task(task_name, now, "skipped_missed", missed)
                        continue

                try:
                    if task_name == "quick_scan_daily":
                        self.trigger_scan_cb(ScanMode.QUICK)
                    elif task_name == "deep_scan_weekly":
                        self.trigger_scan_cb(ScanMode.FULL)
                    elif task_name == "ti_update_6h":
                        self.trigger_ti_refresh_cb()
                    self._advance_task(task_name, now, "completed", missed)
                    executed.append(task_name)
                except RuntimeError:
                    # Another scan is already active; retry on next tick without losing recovery
                    logger.debug("Deferring %s because another scan is active", task_name)
                except Exception as exc:
                    logger.error("Scheduled task %s failed: %s", task_name, exc)
                    self._advance_task(task_name, now, f"failed: {exc}", missed)

        return executed

    def _advance_task(self, task_name: str, now: datetime, status: str, missed: int) -> None:
        if task_name == "quick_scan_daily":
            next_iso = self._next_daily_run(now, self.config.scheduler.quick_scan_daily_hour)
        elif task_name == "deep_scan_weekly":
            next_iso = self._next_weekly_run(
                now,
                self.config.scheduler.deep_scan_weekday,
                self.config.scheduler.deep_scan_hour,
            )
        else:
            next_iso = (now + timedelta(hours=self.config.scheduler.ti_update_interval_hours)).isoformat()
        self.db.upsert_scheduler_state(task_name, now.isoformat(), next_iso, status, missed)

    def get_schedule_overview(self) -> list[dict]:
        return self.db.list_scheduler_states()

    def _loop(self) -> None:
        # Delay initial tick slightly so API/monitors finish starting
        if self._stop_event.wait(2.0):
            return
        while not self._stop_event.is_set():
            try:
                self.evaluate_due_tasks()
            except Exception as exc:
                logger.error("Scheduler loop error: %s", exc)
            if self._stop_event.wait(30.0):
                break
