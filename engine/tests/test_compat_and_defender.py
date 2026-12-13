"""Tests for cross-platform compatibility detection and Windows Defender bridge."""

import platform

from aegis_engine.compat import check_compatibility
from aegis_engine.defender import WindowsDefenderBridge


def test_platform_compatibility_report():
    report = check_compatibility()
    assert report.os_name in ("Windows", "Darwin", "Linux")
    assert report.is_64bit is True
    assert report.supported is True
    assert report.yara_available is True
    assert report.pefile_available is True
    assert report.ml_available is True
    if platform.system() == "Windows":
        assert report.build_number >= 17763


def test_defender_status_reports_honestly():
    bridge = WindowsDefenderBridge()
    status = bridge.get_status()
    assert status.service_status in ("Running", "Stopped", "NotInstalled", "Unknown", "StartPending", "StopPending")
    if status.service_status != "Running":
        assert status.available is False
        assert status.error is not None
    else:
        assert status.available is True
