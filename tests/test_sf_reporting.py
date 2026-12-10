"""Security and behavior tests for standalone SF HTML reports."""
from pathlib import Path

import pytest

from sf_desktop.execution import CommandExecutor
from sf_desktop.reporting import ReportError, generate_session_report
from sf_desktop.storage import SFStore


def test_empty_session_report_is_honest_and_standalone(tmp_path):
    store = SFStore(tmp_path / "sf.sqlite3")
    session = store.create_session("جلسة بلا فحص")
    report = generate_session_report(store, session["id"], tmp_path / "out")
    content = report.read_text(encoding="utf-8")
    assert report.suffix == ".html"
    assert "لا توجد أدلة مسجلة" in content
    assert "لا يمثل نتيجة فحص" in content
    assert "default-src 'none'" in content
    assert "<script" not in content.lower()


def test_report_escapes_untrusted_evidence_and_refreshes_same_file(tmp_path):
    store = SFStore(tmp_path / "sf.sqlite3")
    session = store.create_session("تقرير آمن")
    store.add_evidence(
        session["id"],
        source="manual-note",
        category="ملاحظة",
        title='<img src=x onerror="alert(1)">',
        detail="<script>alert('x')</script>",
        confidence=0.75,
        payload={"input": "<svg onload=alert(1)>"},
    )
    output_dir = tmp_path / "out"
    report_one = generate_session_report(store, session["id"], output_dir)
    first = report_one.read_text(encoding="utf-8")
    report_two = generate_session_report(store, session["id"], output_dir)
    second = report_two.read_text(encoding="utf-8")

    assert report_one == report_two
    for rendered in (first, second):
        assert "&lt;script&gt;" in rendered
        assert "&lt;img" in rendered
        assert "&lt;svg" in rendered
        assert "<script>alert" not in rendered
        assert "default-src 'none'" in rendered
    assert len(list(output_dir.glob("*.html"))) == 1


def test_report_rejects_symlink_output_directory(tmp_path):
    store = SFStore(tmp_path / "sf.sqlite3")
    session = store.create_session("symlink")
    outside = tmp_path / "outside"
    outside.mkdir()
    link = tmp_path / "linked"
    try:
        link.symlink_to(outside, target_is_directory=True)
    except OSError:
        pytest.skip("symlinks not available")
    with pytest.raises(ReportError):
        generate_session_report(store, session["id"], link)
    assert not list(outside.iterdir())


def test_report_rejects_missing_session(tmp_path):
    store = SFStore(tmp_path / "sf.sqlite3")
    with pytest.raises(ReportError):
        generate_session_report(store, "missing", tmp_path / "out")


def test_report_contains_scope_and_session_remediation_without_generic_command_catalog(tmp_path):
    store = SFStore(tmp_path / "sf.sqlite3")
    session = store.create_session("جلسة مراجعة خدمة")
    store.add_evidence(
        session["id"],
        source="user-entered",
        category="service",
        title="خدمة محلية",
        detail="خدمة تستمع محلياً وتحتاج إلى مراجعة سبب تشغيلها.",
        confidence=0.7,
        payload={"severity": "high", "verification_status": "unverified"},
    )
    store.add_evidence(
        session["id"],
        source="user-approved-scope",
        category="asset",
        title="نطاق التقييم المعتمد",
        detail="تم تأكيد تفويض المستخدم لهذا النطاق.",
        confidence=1.0,
        payload={"scope": "192.168.8.0/24", "authorization_confirmed": True},
    )
    store.add_evidence(
        session["id"],
        source="remediation-plan",
        category="note",
        title="خطة المعالجة: مراجعة خدمة محلية",
        detail="سبب المعالجة: الربط على جميع الواجهات.",
        confidence=0.9,
        payload={
            "status": "planned",
            "recommended_action": "راجع واجهة الربط والحاجة إليها.",
        },
    )
    report = generate_session_report(store, session["id"], tmp_path / "out")
    content = report.read_text(encoding="utf-8")

    assert "192.168.8.0/24" in content
    assert "خطة المعالجة" in content
    assert "راجع واجهة الربط والحاجة إليها" in content
    assert "unverified" in content
    assert "لا تُعرض نتائج فحص لم تُنفذ" in content
    assert "ip -br address" not in content
    assert "ss -lntup" not in content


def test_report_includes_imported_assets_services_and_provenance(tmp_path):
    import hashlib

    store = SFStore(tmp_path / "sf.sqlite3")
    session = store.create_session("تقرير أصول")
    store.import_inventory(
        session["id"],
        source_name="inventory.xml",
        sha256=hashlib.sha256(b"inventory").hexdigest(),
        assets=[{
            "ip": "192.168.8.22",
            "hostname": "asset.local",
            "mac": "aa:bb:cc:dd:ee:22",
            "vendor": "Example",
            "state": "up",
        }],
        services=[{
            "ip": "192.168.8.22",
            "protocol": "tcp",
            "port": 443,
            "state": "open",
            "name": "https",
            "product": "Web",
            "version": "2.0",
            "extra_info": "عنوان الربط المحلي: 0.0.0.0",
        }],
        authorization_confirmed=True,
    )
    report = generate_session_report(store, session["id"], tmp_path / "out")
    content = report.read_text(encoding="utf-8")
    assert "192.168.8.22" in content
    assert "asset.local" in content
    assert "inventory.xml" in content
    assert "Web" in content
    assert "عنوان الربط المحلي: 0.0.0.0" in content
    assert "سجل ملفات الاستيراد" in content



def test_report_marks_local_snapshot_as_local_not_file_import(tmp_path):
    import hashlib

    store = SFStore(tmp_path / "sf.sqlite3")
    session = store.create_session("تحليل الجهاز")
    store.import_inventory(
        session["id"],
        source_name="قراءة محلية لجهاز Kali",
        source_type="local-readonly",
        sha256=hashlib.sha256(b"snapshot").hexdigest(),
        assets=[{"ip": "192.168.8.30", "hostname": "kali", "state": "up"}],
        services=[],
        authorization_confirmed=False,
    )
    report = generate_session_report(store, session["id"], tmp_path / "out")
    content = report.read_text(encoding="utf-8")
    assert "تحليل محلي" in content
    assert "لا ينطبق؛ جهازك المحلي" in content



def test_report_includes_actual_command_output_exit_state_and_next_step(
    tmp_path, monkeypatch
):
    import subprocess

    store = SFStore(tmp_path / "sf.sqlite3")
    session = store.create_session("سجل أوامر الفحص")

    monkeypatch.setattr(
        "sf_desktop.execution.shutil.which",
        lambda program: f"/usr/bin/{program}",
    )

    def successful_runner(argv, timeout):
        return subprocess.CompletedProcess(
            argv,
            0,
            stdout='[{"dst":"default","gateway":"192.168.8.1","dev":"eth0"}]',
            stderr="",
        )

    executor = CommandExecutor(
        store, session["id"], process_runner=successful_runner
    )
    executor.run_local("network.routes")

    def failing_runner(argv, timeout):
        return subprocess.CompletedProcess(
            argv, 2, stdout="", stderr="permission denied"
        )

    failed_executor = CommandExecutor(
        store, session["id"], process_runner=failing_runner
    )
    failed_executor.run_local("network.listeners")

    report = generate_session_report(store, session["id"], tmp_path / "out")
    content = report.read_text(encoding="utf-8")

    assert "سجل تنفيذ الفحوص والأوامر" in content
    assert "جدول المسارات" in content
    assert "/usr/bin/ip" in content
    assert "table main" in content
    assert "192.168.8.1" in content
    assert "المخرجات المتوقعة" in content
    assert "الخطوة التالية" in content
    assert "اكتمل الأمر" in content
    assert "فشل التنفيذ" in content
    assert "permission denied" in content
    assert "رمز الخروج" in content
    assert "وقت الانتهاء" in content
    assert "المهلة" in content
    assert "تحليل بيئة الشبكة" in content
    assert "SHA-256 للخرج" in content



def test_report_builds_service_specific_unexecuted_playbook_with_branches(tmp_path):
    import hashlib

    store = SFStore(tmp_path / "sf.sqlite3")
    session = store.create_session("خطة تحقق خدمة HTTP")
    store.import_inventory(
        session["id"],
        source_name="Nmap TCP services 192.168.8.10",
        source_type="authorized-scan",
        sha256=hashlib.sha256(b"authorized-http-scan").hexdigest(),
        assets=[{"ip": "192.168.8.10", "state": "up"}],
        services=[{
            "ip": "192.168.8.10",
            "protocol": "tcp",
            "port": 8080,
            "state": "open",
            "name": "http",
            "product": "Example HTTP",
            "version": "1.2",
        }],
        authorization_confirmed=True,
    )
    run_id = store.start_command_run(
        session["id"],
        phase_id="p5",
        check_id="services.nmap-quick",
        title="فحص خدمات TCP",
        target="192.168.8.10",
        argv=["/usr/bin/nmap", "-sT", "-sV", "192.168.8.10"],
        started_at="2026-12-10T01:00:00+00:00",
        timeout_seconds=90,
        purpose="فحص خدمات مصرح ومحدود.",
        expected=["XML of observed service ports."],
        metadata={
            "profile": "quick",
            "egress_interface": "eth0",
            "source_ip": "192.168.8.20",
            "route_lookup_run_id": 9,
        },
    )
    store.finish_command_run(
        run_id,
        status="success",
        finished_at="2026-12-10T01:00:01+00:00",
        duration_ms=1000,
        return_code=0,
        stdout="<nmaprun/>",
        stderr="",
        output_sha256=hashlib.sha256(b"<nmaprun/>").hexdigest(),
        interpretation="اكتمل الفحص المحدود.",
        next_step="راجع الخدمة ثم اختر تحققاً خاصاً ببروتوكولها.",
    )

    report = generate_session_report(store, session["id"], tmp_path / "out")
    content = report.read_text(encoding="utf-8")

    assert "خطط التحقق المقترحة حسب الخدمات المرصودة" in content
    assert "192.168.8.10 · http · tcp/8080" in content
    assert "curl" in content
    assert "--interface 192.168.8.20" in content
    assert "المخرجات المتوقعة عند النجاح" in content
    assert "حالات الفشل وكيفية معالجتها" in content
    assert "curl: (28)" in content
    assert "ما بعد النجاح" in content
    assert "ما بعد الفشل" in content
    assert "مقترح — لم يُنفّذ" in content
    assert "هذا أمر مقترح لم يُنفذ" in content


def test_report_shows_observed_cpe_and_conservative_nvd_kev_candidates(tmp_path):
    import hashlib

    store = SFStore(tmp_path / "sf.sqlite3")
    session = store.create_session("مطابقة مرجعية CPE")
    cpe = "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"
    store.import_inventory(
        session["id"],
        source_name="Nmap service identification",
        source_type="authorized-scan",
        sha256=hashlib.sha256(b"service-with-cpe").hexdigest(),
        authorization_confirmed=True,
        assets=[{"ip": "192.168.8.10", "state": "up"}],
        services=[{
            "ip": "192.168.8.10",
            "protocol": "tcp",
            "port": 80,
            "state": "open",
            "name": "http",
            "product": "Apache httpd",
            "version": "2.4.49",
            "cpes": [cpe],
        }],
    )
    candidate = {
        "cve_id": "CVE-2021-41773",
        "description": "Example advisory used by the report test.",
        "published": "2021-10-05T00:00:00.000",
        "last_modified": "2026-11-20T00:00:00.000",
        "vuln_status": "Analyzed",
        "cpe": cpe,
        "cvss": {
            "base_score": 9.8,
            "severity": "CRITICAL",
            "version": "3.1",
        },
        "kev_status": "yes",
        "kev_catalog_version": "2026.12.08",
        "kev": {
            "required_action": "Apply vendor updates and mitigations.",
        },
        "configuration_matches": [{
            "criteria": "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
            "vulnerable": True,
            "logic_path": ["AND", "OR"],
            "version_end_excluding": "2.4.50",
        }],
        "cwes": ["CWE-22"],
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2021-41773"],
        "assessment_note": (
            "مرشح فقط؛ راجع شروط applicability ولا تعتبره إثباتاً أن الأصل متأثر."
        ),
    }
    store.add_evidence(
        session["id"],
        source="nvd-cpe-correlation",
        category="candidate",
        title=f"مرشح CPE: CVE-2021-41773 · {cpe}",
        detail="مطابقة CPE مرجعية غير محسومة.",
        confidence=0.5,
        payload={
            "target": "192.168.8.10",
            "port": 80,
            "cpe": cpe,
            "candidate": candidate,
            "match_state": "candidate-needs-manual-configuration-review",
            "confidence_semantics": "قيمة محايدة؛ ليست احتمال إصابة.",
        },
    )

    report = generate_session_report(store, session["id"], tmp_path / "out")
    content = report.read_text(encoding="utf-8")

    assert "مطابقة الثغرات والمراجع — مرشحات CPE" in content
    assert cpe in content
    assert "CVE-2021-41773" in content
    assert "9.8 / CRITICAL" in content
    assert "مدرج في CISA KEV" in content
    assert "version_end_excluding=2.4.50" in content
    assert "مرشح مرجعي غير محسوم" in content
    assert "ليس تأكيداً أن الأصل متأثر" in content
    assert "Apply vendor updates and mitigations." in content
