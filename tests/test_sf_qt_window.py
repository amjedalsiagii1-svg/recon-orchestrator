"""Headless integration tests for the focused eight-step SF workflow."""
from __future__ import annotations

import pytest

pytest.importorskip("PySide6")

from PySide6.QtWidgets import QApplication

from sf_desktop.local_audit import LocalAuditSnapshot, NeighborSnapshot
from sf_desktop.window import MainWindow


@pytest.fixture(scope="module")
def qapp():
    application = QApplication.instance() or QApplication([])
    yield application


def local_snapshot(command_runner=None):
    return LocalAuditSnapshot(
        collected_at="2026-12-10T00:00:00+00:00",
        hostname="kali-test",
        interfaces=({
            "name": "eth0",
            "state": "UP",
            "mac": "aa:bb:cc:dd:ee:20",
            "addresses": ["192.168.8.20"],
        },),
        assets=({
            "ip": "192.168.8.20",
            "hostname": "kali-test",
            "mac": "aa:bb:cc:dd:ee:20",
            "vendor": None,
            "state": "up",
        },),
        services=({
            "ip": "192.168.8.20",
            "protocol": "tcp",
            "port": 8080,
            "state": "listening",
            "name": "مستمع TCP محلي",
            "product": None,
            "version": None,
            "extra_info": "عناوين الربط المحلية: 0.0.0.0، 127.0.0.1",
        },),
        default_gateway="192.168.8.1",
        default_interface="eth0",
        dns_servers=("192.168.8.1",),
        warnings=(),
    )


def test_window_contains_exactly_eight_steps(qapp, tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    window = MainWindow()
    try:
        assert window.stack.count() == 8
        assert len(window.nav_buttons) == 8
        assert [button.text().split("  ", 1)[-1] for button in window.nav_buttons] == [
            "بيئة الشبكة", "الأجهزة", "النطاق", "الخدمات",
            "تقييم المخاطر", "المعالجة", "التقرير", "ضمان الجودة",
        ]
        assert window.current_step == 0
        assert not hasattr(window, "commands_table")
        assert not hasattr(window, "diagnostics_table")
        assert window.store is not None
    finally:
        window.close()


def test_full_eight_step_workflow_produces_evidence_plan_and_report(
    qapp, tmp_path, monkeypatch
):
    from sf_desktop import environment, reporting, window as window_module

    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg-flow"))
    monkeypatch.setattr(window_module, "collect_local_snapshot", local_snapshot)
    monkeypatch.setattr(
        window_module,
        "collect_neighbor_snapshot",
        lambda command_runner=None: NeighborSnapshot(
            collected_at="2026-12-10T00:01:00+00:00",
            devices=({
                "ip": "192.168.8.1",
                "hostname": None,
                "mac": "aa:bb:cc:dd:ee:01",
                "vendor": None,
                "state": "up",
            },),
            warnings=(),
        ),
    )
    monkeypatch.setattr(reporting, "PROJECT_ROOT", tmp_path)
    monkeypatch.setattr(environment, "PROJECT_ROOT", tmp_path)

    window = MainWindow()
    try:
        window.network_profile.setCurrentText("شبكة منزلية")
        window._start_or_refresh_assessment()
        assert window.session_id
        assert "kali-test" in window.environment_summary.text()

        window.neighbor_authorization.setChecked(True)
        window._read_neighbor_cache()
        assert window.neighbor_table.rowCount() == 1
        assert window.neighbor_table.item(0, 0).text() == "192.168.8.1"

        window.neighbor_authorization.setChecked(True)
        window.scope_input.setText("192.168.8.0/24")
        window._add_scope_entry()
        assert window.scope_values == ["192.168.8.0/24"]

        window._refresh_services_view()
        assert window.assets_table.rowCount() == 2
        assert window.services_table.rowCount() == 1

        window._run_risk_review()
        assert window.risk_table.rowCount() == 1
        assert "مراجعة إعداد" in window.risk_table.item(0, 1).text()
        assert "0.0.0.0" in window.risk_table.item(0, 2).text()

        window._save_remediation_plan()
        assert window.remediation_table.rowCount() == 1

        window._generate_report()
        report_path = tmp_path / "reports" / "output" / f"SF-{window.session_id}.html"
        assert report_path.is_file()
        report_text = report_path.read_text(encoding="utf-8")
        assert "192.168.8.1" in report_text
        assert "عناوين الربط المحلية" in report_text

        window._run_quality_review()
        assert window.quality_table.rowCount() == 7
        assert "اكتملت 7 من 7" in window.quality_summary.text()
    finally:
        window.close()

    resumed = MainWindow()
    try:
        assert resumed.session_id is not None
        assert resumed.neighbor_table.rowCount() == 1
        assert resumed.neighbor_table.item(0, 0).text() == "192.168.8.1"
        assert resumed.scope_values == ["192.168.8.0/24"]
        assert resumed.risk_table.rowCount() == 1
        assert resumed.remediation_table.rowCount() == 1
        assert "يوجد تقرير محفوظ" in resumed.report_status.text()
    finally:
        resumed.close()


def test_scope_step_rejects_unconfirmed_and_public_targets(qapp, tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg-scope"))
    monkeypatch.setattr(window_module := __import__(
        "sf_desktop.window", fromlist=["collect_local_snapshot"]
    ), "collect_local_snapshot", local_snapshot)
    monkeypatch.setattr(
        window_module.QMessageBox,
        "warning",
        lambda *args, **kwargs: window_module.QMessageBox.StandardButton.Ok,
    )
    window = MainWindow()
    try:
        window._start_or_refresh_assessment()
        window.scope_input.setText("192.168.1.0/24")
        window._add_scope_entry()
        assert not window.scope_values

        window.neighbor_authorization.setChecked(True)
        window.scope_input.setText("8.8.8.8")
        window._add_scope_entry()
        assert not window.scope_values

        window.scope_input.setText("192.168.1.0/24")
        window._add_scope_entry()
        assert window.scope_values == ["192.168.1.0/24"]
    finally:
        window.close()
