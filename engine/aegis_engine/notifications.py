"""Rate-limited Windows desktop notifications for critical AEGIS AV events."""

from __future__ import annotations

import os
import subprocess
import time
from typing import Any


class DesktopNotifier:
    """Sends non-spammy Windows toast notifications for high-priority security events."""

    def __init__(self, enabled: bool = True, min_interval_seconds: float = 15.0) -> None:
        self.enabled = enabled
        self.min_interval_seconds = min_interval_seconds
        self._last_sent: dict[str, float] = {}
        self.history: list[dict[str, Any]] = []

    def notify(self, category: str, title: str, message: str, severity: str = "info") -> bool:
        now = time.monotonic()
        last = self._last_sent.get(category, 0.0)
        if now - last < self.min_interval_seconds:
            return False

        self._last_sent[category] = now
        self.history.append(
            {
                "category": category,
                "title": title,
                "message": message,
                "severity": severity,
                "timestamp": time.time(),
            }
        )
        self.history = self.history[-100:]

        if not self.enabled or os.name != "nt" or os.environ.get("AEGIS_HEADLESS") == "1":
            return True

        safe_title = title.replace("'", "''")[:120]
        safe_msg = message.replace("'", "''")[:240]
        ps = (
            "[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null; "
            "$template = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent("
            "[Windows.UI.Notifications.ToastTemplateType]::ToastText02); "
            "$nodes = $template.GetElementsByTagName('text'); "
            f"$nodes.Item(0).AppendChild($template.CreateTextNode('{safe_title}')) | Out-Null; "
            f"$nodes.Item(1).AppendChild($template.CreateTextNode('{safe_msg}')) | Out-Null; "
            "$toast = [Windows.UI.Notifications.ToastNotification]::new($template); "
            "[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('AEGIS AV').Show($toast)"
        )
        try:
            subprocess.Popen(
                ["powershell.exe", "-NoProfile", "-WindowStyle", "Hidden", "-Command", ps],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            return True
        except Exception:
            return False
