"""Headless tests for SF's scope-first eight-stage assessment flow."""
from __future__ import annotations

import subprocess

import pytest

pytest.importorskip("PySide6")

from PySide6.QtWidgets import QApplication

from sf_desktop.execution import CommandExecutor as RealCommandExecutor
from sf_desktop.local_audit import LocalAuditSnapshot, NeighborSnapshot
from sf_desktop.window import MainWindow


DISCOVERY_XML = b"""<?xml version="1.0"?>
<nmaprun scanner="nmap">
  <host>
    <status state="up"/>
    <address addr="192.168.8.10" addrtype="ipv4"/>
    <address addr="aa:bb:cc:dd:ee:10" addrtype="mac" vendor="Example Vendor"/>
    <hostnames><hostname name="web-node.local" type="PTR"/></hostnames>
  </host>
</nmaprun>
"""

SERVICE_XML = b"""<?xml version="1.0"?>
<nmaprun scanner="nmap">
  <host>
    <status state="up"/>
    <address addr="192.168.8.10" addrtype="ipv4"/>
    <address addr="aa:bb:cc:dd:ee:10" addrtype="mac" vendor="Example Vendor"/>
    <ports>
      <port protocol="tcp" portid="8080">
        <state state="open"/>
        <service name="http" product="Example HTTP" version="1.2"
                 cpe="cpe:2.3:a:example:http_server:1.2:*:*:*:*:*:*:*"/>
      </port>
    </ports>
  </host>
</nmaprun>
"""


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
            "port": 631,
            "state": "listening",
            "name": "مستمع TCP محلي",
            "product": None,
            "version": None,
            "extra_info": "عناوين الربط المحلية: 127.0.0.1",
        },),
        default_gateway="192.168.8.1",
        default_interface="eth0",
        dns_servers=("192.168.8.1",),
        warnings=(),
    )


def neighbor_snapshot(command_runner=None):
    return NeighborSnapshot(
        collected_at="2026-12-10T00:01:00+00:00",
        devices=({
            "ip": "192.168.8.1",
            "hostname": None,
            "mac": "aa:bb:cc:dd:ee:01",
            "vendor": None,
            "state": "up",
        },),
        warnings=(),
    )


def install_fake_executor(monkeypatch, window_module):
    calls = []

    def runner(argv, timeout):
        args = tuple(argv)
        calls.append(args)
        if "route" in args and "get" in args:
            return subprocess.CompletedProcess(
                args, 0,
                "192.168.8.10 dev eth0 src 192.168.8.20",
                "",
            )
        if "-sn" in args:
            return subprocess.CompletedProcess(args, 0, DISCOVERY_XML.decode(), "")
        if "-sT" in args:
            return subprocess.CompletedProcess(args, 0, SERVICE_XML.decode(), "")
        if args and str(args[0]).endswith("curl"):
            return subprocess.CompletedProcess(
                args,
                0,
                "HTTP/1.1 200 OK\\r\\nServer: example-http\\r\\n"
                "X-Content-Type-Options: nosniff\\r\\n\\n"
                "SF_HTTP_STATUS:200\\nSF_REMOTE_IP:192.168.8.10\\n",
                "",
            )
        raise AssertionError(f"Unexpected command: {args}")

    monkeypatch.setattr(
        "sf_desktop.execution.shutil.which",
        lambda program: f"/usr/bin/{program}",
    )

    class FakeExecutor(RealCommandExecutor):
        def __init__(self, store, session_id, **kwargs):
            super().__init__(
                store, session_id, process_runner=runner, **kwargs
            )

    monkeypatch.setattr(window_module, "CommandExecutor", FakeExecutor)
    return calls


def test_window_has_correct_scope_first_eight_stages(qapp, tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    window = MainWindow()
    try:
        assert window.stack.count() == 8
        assert len(window.nav_buttons) == 8
        assert [button.text().split("  ", 1)[-1] for button in window.nav_buttons] == [
            "تحليل بيئة الشبكة",
            "النطاق وسياسة التقييم",
            "اكتشاف الأصول",
            "اختيار الأهداف",
            "المنافذ والخدمات",
            "التحقق من الخدمات",
            "المخاطر والمعالجة",
            "التقرير وضمان الجودة",
        ]
        assert window.current_step == 0
        assert window.store is not None
        assert window.discovery_button.isEnabled()
        assert window.authorization_checkbox.isChecked() is False
    finally:
        window.close()


def test_complete_scope_first_workflow_records_outputs_and_resumes(
    qapp, tmp_path, monkeypatch
):
    from sf_desktop import environment, reporting, window as window_module

    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg-flow"))
    monkeypatch.setattr(window_module, "collect_local_snapshot", local_snapshot)
    monkeypatch.setattr(window_module, "collect_neighbor_snapshot", neighbor_snapshot)
    monkeypatch.setattr(reporting, "PROJECT_ROOT", tmp_path)
    monkeypatch.setattr(environment, "PROJECT_ROOT", tmp_path)
    calls = install_fake_executor(monkeypatch, window_module)
    cpe_value = "cpe:2.3:a:example:http_server:1.2:*:*:*:*:*:*:*"
    monkeypatch.setattr(
        window_module,
        "fetch_kev_catalog",
        lambda: {
            "catalog_version": "test-2026.12",
            "catalog_date": "2026-12-10",
            "count": 1,
            "index": {
                "CVE-2026-12345": {
                    "vendor": "Example",
                    "product": "HTTP Server",
                    "required_action": "Apply vendor updates.",
                    "date_added": "2026-12-01",
                }
            },
            "retrieved_at": "2026-12-10T00:00:00+00:00",
        },
    )
    monkeypatch.setattr(
        window_module,
        "lookup_exact_cpe",
        lambda selected_cpe, **kwargs: {
            "cpe": selected_cpe,
            "nvd_url": "https://services.nvd.nist.gov/rest/json/cves/2.0",
            "nvd_timestamp": "2026-12-10T00:00:00.000",
            "nvd_total_results": 1,
            "nvd_results_truncated": False,
            "retrieved_at": "2026-12-10T00:00:01+00:00",
            "candidate_count": 1,
            "kev_catalog_version": "test-2026.12",
            "kev_catalog_date": "2026-12-10",
            "kev_warning": None,
            "assessment_note": "مرشح يتطلب مراجعة شروط الانطباق.",
            "results": [{
                "cve_id": "CVE-2026-12345",
                "description": "Synthetic test candidate only.",
                "published": "2026-12-01T00:00:00.000",
                "last_modified": "2026-12-09T00:00:00.000",
                "vuln_status": "Analyzed",
                "cvss": {"base_score": 8.1, "severity": "HIGH", "version": "3.1"},
                "cwes": ["CWE-79"],
                "configuration_matches": [{
                    "criteria": "cpe:2.3:a:example:http_server:*:*:*:*:*:*:*:*",
                    "vulnerable": True,
                    "logic_path": ["OR"],
                    "version_end_excluding": "1.3",
                }],
                "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-12345"],
                "nvd_url": "https://nvd.nist.gov/vuln/detail/CVE-2026-12345",
                "cpe": selected_cpe,
                "assessment_state": "candidate-needs-configuration-review",
                "assessment_note": "مرشح فقط؛ راجع شروط الانطباق.",
                "kev_status": "yes",
                "kev": {"required_action": "Apply vendor updates."},
                "kev_catalog_version": "test-2026.12",
            }],
        },
    )

    window = MainWindow()
    try:
        # Stage 1: session and observed local environment.
        window.network_profile.setCurrentText("شبكة منزلية")
        window._start_or_refresh_assessment()
        assert window.session_id
        assert "kali-test" in window.environment_summary.text()

        # Stage 2: scope and explicit authorisation before discovery.
        window.authorization_checkbox.setChecked(True)
        window.scope_input.setText("192.168.8.0/24")
        window._add_scope_entry()
        assert window.scope_values == ["192.168.8.0/24"]
        assert window.discovery_network_combo.currentData() == "192.168.8.0/24"

        # Stage 3: passive cache plus active, bounded in-scope discovery.
        window._read_neighbor_cache()
        window._run_host_discovery()
        assert window.discovery_table.rowCount() == 2
        assert any("-sn" in call for call in calls)

        # Stage 4: choose the device discovered by Nmap, not the local Kali host.
        selected_row = None
        for row in range(window.targets_table.rowCount()):
            if window.targets_table.item(row, 1).text() == "192.168.8.10":
                selected_row = row
                break
        assert selected_row is not None
        window.targets_table.item(selected_row, 0).setCheckState(
            window_module.Qt.CheckState.Checked
        )
        window._save_selected_targets()
        assert window.selected_targets == ["192.168.8.10"]
        assert window.scan_target_combo.currentData() == "192.168.8.10"

        # Stage 5: scan only the selected target with a bounded TCP profile.
        window._run_service_scan()
        assert window.scan_services_table.rowCount() == 1
        assert window.scan_services_table.item(0, 2).text() == "8080"
        assert window.scan_services_table.item(0, 7).text() == cpe_value
        assert window.advisory_cpe_combo.count() == 1
        assert window.advisory_cpe_combo.currentData() == (
            "192.168.8.10", 8080, cpe_value
        )
        assert window.service_playbook_table.rowCount() == 1
        assert "curl --head" in window.service_playbook_table.item(0, 2).text()
        assert window.service_playbook_table.item(0, 2).data(
            window_module.Qt.ItemDataRole.UserRole
        )
        assert any("-sT" in call for call in calls)

        # Stage 6: HTTP HEAD is available only for the open service just observed.
        assert window.verify_service_combo.count() == 1
        window._run_protocol_verification()
        assert any(call and str(call[0]).endswith("curl") for call in calls)
        assert window.verification_table.rowCount() == 1
        assert "رمز HTTP: 200" in window.verification_table.item(0, 3).text()
        assert "نُفّذ: نجاح العملية" in window.service_playbook_table.item(0, 4).text()
        assert "/usr/bin/curl" in window.service_playbook_table.item(0, 2).text()
        assert not window.copy_service_playbook_button.isEnabled()

        # Stage 7: query exact observed CPE against references; keep it a candidate.
        window._lookup_selected_cpe_advisories()
        assert window.advisory_table.rowCount() == 1
        assert "مرشحات NVD: 1" in window.advisory_status.text()
        assert "مرشح" in window.advisory_table.item(0, 3).text()

        # Interpret protocol observations and the CPE candidate into a review plan.
        window._analyze_session_evidence()
        assert window.remediation_table.rowCount() == 2
        assert "مرشح CPE: CVE-2026-12345" in window.remediation_table.item(1, 1).text()
        assert "شروط NVD المركبة" in window.remediation_table.item(1, 3).text()

        # Stage 8: report and QA.
        window._generate_report()
        report_path = tmp_path / "reports" / "output" / f"SF-{window.session_id}.html"
        assert report_path.is_file()
        report_text = report_path.read_text(encoding="utf-8")
        assert "سجل تنفيذ الفحوص والأوامر" in report_text
        assert "Nmap host discovery" in report_text
        assert "Nmap TCP services" in report_text
        assert "curl" in report_text
        assert "الأمر الفعلي المسجل" in report_text
        assert "نُفّذ بنجاح على مستوى العملية" in report_text
        assert "SF_HTTP_STATUS:200" in report_text
        assert "CVE-2026-12345" in report_text
        assert cpe_value in report_text
        assert "مدرج في CISA KEV" in report_text
        assert "مرشح مرجعي غير محسوم" in report_text
        assert "الخطوة التالية" in report_text
        window._run_quality_review()
        assert window.quality_table.rowCount() == 9
        assert "اجتاز التقييم" in window.quality_summary.text()
    finally:
        window.close()

    resumed = MainWindow()
    try:
        assert resumed.session_id is not None
        assert resumed.authorization_checkbox.isChecked()
        assert resumed.scope_values == ["192.168.8.0/24"]
        assert resumed.selected_targets == ["192.168.8.10"]
        assert resumed.scan_services_table.rowCount() == 1
        assert resumed.service_playbook_table.rowCount() == 1
        assert resumed.verification_table.rowCount() == 1
        assert resumed.advisory_table.rowCount() == 1
        assert "يوجد تقرير محفوظ" in resumed.report_status.text()
    finally:
        resumed.close()


def test_discovery_cannot_start_without_scope_and_authorisation(
    qapp, tmp_path, monkeypatch
):
    from sf_desktop import window as window_module

    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg-guard"))
    monkeypatch.setattr(window_module, "collect_local_snapshot", local_snapshot)
    monkeypatch.setattr(window_module.QMessageBox, "warning", lambda *a, **k: None)
    calls = install_fake_executor(monkeypatch, window_module)

    window = MainWindow()
    try:
        window._start_or_refresh_assessment()
        # No consent and no scope: discovery is blocked before any Nmap call.
        window._run_host_discovery()
        assert not any("-sn" in call for call in calls)

        window.authorization_checkbox.setChecked(True)
        window.scope_input.setText("8.8.8.8")
        window._add_scope_entry()
        assert not window.scope_values
        window._run_host_discovery()
        assert not any("-sn" in call for call in calls)
    finally:
        window.close()


def test_service_scan_and_verification_require_selected_observed_targets(
    qapp, tmp_path, monkeypatch
):
    from sf_desktop import window as window_module

    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg-stage-gates"))
    monkeypatch.setattr(window_module, "collect_local_snapshot", local_snapshot)
    monkeypatch.setattr(window_module.QMessageBox, "warning", lambda *a, **k: None)
    calls = install_fake_executor(monkeypatch, window_module)

    window = MainWindow()
    try:
        window._start_or_refresh_assessment()
        window.authorization_checkbox.setChecked(True)
        window.scope_input.setText("192.168.8.0/24")
        window._add_scope_entry()
        # No target selected yet: service scan does not run.
        window._run_service_scan()
        assert not any("-sT" in call for call in calls)
        # No observed open service yet: HTTP verification control remains empty.
        assert window.verify_service_combo.count() == 0
        window._run_protocol_verification()
        assert not any(call and str(call[0]).endswith("curl") for call in calls)
    finally:
        window.close()
