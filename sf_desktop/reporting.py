"""Safe standalone HTML report generation for SF local sessions.

Only data already stored in a selected local session is rendered. All values
are escaped; no remote assets, scripts, or executable user content are added.
A session report has a stable filename and is atomically replaced on refresh.
"""
from __future__ import annotations

import html
import json
import os
import shlex
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sf_desktop.environment import PROJECT_ROOT
from sf_desktop.service_playbooks import build_service_playbooks
from sf_desktop.storage import SFStore, StoreError


REPORT_VERSION = "0.4"
MAX_REPORT_EVIDENCE = 5000


class ReportError(RuntimeError):
    """Raised when a standalone report cannot be safely written."""


def _e(value: Any) -> str:
    return html.escape(str(value if value is not None else "—"), quote=True)


def _render(
    session: dict[str, str],
    evidence: list[dict[str, Any]],
    assets: list[dict[str, Any]],
    services: list[dict[str, Any]],
    imports: list[dict[str, Any]],
    command_runs: list[dict[str, Any]],
) -> str:
    rows: list[str] = []
    for index, item in enumerate(evidence, start=1):
        confidence = float(item.get("confidence", 0.0))
        confidence_label = (
            "مرشح مرجعي غير محسوم"
            if item.get("source") == "nvd-cpe-correlation"
            else f"{confidence * 100:.0f}%"
        )
        payload = json.dumps(
            item.get("payload", {}),
            ensure_ascii=False,
            indent=2,
            sort_keys=True,
        )
        rows.append(
            "<tr>"
            f"<td>{index}</td>"
            f"<td>{_e(item.get('category'))}</td>"
            f"<td>{_e(item.get('title'))}</td>"
            f"<td>{_e(item.get('detail'))}</td>"
            f"<td>{_e(item.get('source'))}</td>"
            f"<td>{_e(item.get('observed_at'))}</td>"
            f"<td><span class='confidence'>{_e(confidence_label)}</span></td>"
            "</tr>"
            "<tr class='payload-row'><td colspan='7'>"
            "<details><summary>تفاصيل منظمة إضافية</summary>"
            f"<pre>{_e(payload)}</pre>"
            "</details></td></tr>"
        )

    evidence_body = "".join(rows) if rows else (
        "<tr><td colspan='7' class='empty'>"
        "لا توجد أدلة مسجلة في هذه الجلسة حتى الآن. "
        "هذا التقرير يوثق حالة الجلسة ولا يمثل نتيجة فحص."
        "</td></tr>"
    )
    created = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    status = "جلسة مفتوحة" if session.get("status") == "open" else "جلسة مغلقة"
    asset_rows = "".join(
        "<tr>"
        f"<td>{_e(item.get('ip'))}</td><td>{_e(item.get('hostname'))}</td>"
        f"<td>{_e(item.get('mac'))}</td><td>{_e(item.get('vendor'))}</td>"
        f"<td>{_e(item.get('state'))}</td><td>{_e(item.get('service_count'))}</td>"
        f"<td>{_e({'local-readonly': 'تحليل محلي للجهاز', 'neighbor-readonly': 'اكتشاف سلبي من الذاكرة المحلية', 'authorized-scan': 'فحص شبكي مصرح'}.get(item.get('source_type'), item.get('source_name')))}</td></tr>"
        for item in assets
    ) or "<tr><td colspan='7' class='empty'>لا توجد أصول مستوردة في هذه الجلسة.</td></tr>"

    service_rows = "".join(
        "<tr>"
        f"<td>{_e(item.get('ip'))}</td><td>{_e(item.get('protocol'))}</td>"
        f"<td>{_e(item.get('port'))}</td><td>{_e(item.get('state'))}</td>"
        f"<td>{_e(item.get('name'))}</td><td>{_e(item.get('product'))}</td>"
        f"<td>{_e(item.get('version'))}</td>"
        f"<td>{_e('، '.join(item.get('cpes') or []))}</td>"
        f"<td>{_e(item.get('cpe_last_seen'))}</td>"
        f"<td>{_e(item.get('extra_info'))}</td>"
        f"<td>{_e({'local-readonly': 'تحليل محلي للجهاز', 'neighbor-readonly': 'اكتشاف سلبي من الذاكرة المحلية', 'authorized-scan': 'فحص شبكي مصرح'}.get(item.get('source_type'), item.get('source_name')))}</td></tr>"
        for item in services
    ) or "<tr><td colspan='11' class='empty'>لا توجد خدمات مستوردة في هذه الجلسة.</td></tr>"

    import_rows = "".join(
        "<tr>"
        f"<td>{_e(item.get('source_name'))}</td><td>{_e(item.get('imported_at'))}</td>"
        f"<td>{ {'local-readonly': 'تحليل محلي', 'neighbor-readonly': 'اكتشاف سلبي مصرح', 'authorized-scan': 'فحص شبكي مصرح', 'file': 'ملف نتائج'}.get(item.get('source_type'), 'مصدر غير معروف') }</td>"
        f"<td>{_e(item.get('asset_count'))}</td><td>{_e(item.get('service_count'))}</td>"
        f"<td>{_e(item.get('skipped_host_count'))}</td>"
        f"<td>{'لا ينطبق؛ جهازك المحلي' if item.get('source_type') == 'local-readonly' else ('مؤكد' if item.get('authorization_confirmed') else 'غير مؤكد')}</td>"
        f"<td>{_e(item.get('authorization_recorded_at')) if item.get('authorization_recorded_at') else '—'}</td>"
        f"<td><code>{_e(item.get('sha256'))}</code></td></tr>"
        for item in imports
    ) or "<tr><td colspan='9' class='empty'>لا توجد مصادر بيانات مسجلة.</td></tr>"

    scope_rows = "".join(
        "<tr>"
        f"<td>{_e((item.get('payload') or {}).get('scope'))}</td>"
        f"<td>{_e(item.get('observed_at'))}</td>"
        "<td>تأكيد المستخدم</td>"
        "</tr>"
        for item in evidence
        if item.get("source") == "user-approved-scope"
    ) or "<tr><td colspan='3' class='empty'>لم يُسجل نطاق معتمد في هذه الجلسة.</td></tr>"

    remediation_rows = "".join(
        "<tr>"
        f"<td>{_e(item.get('title'))}</td>"
        f"<td>{_e(item.get('detail'))}</td>"
        f"<td>{_e((item.get('payload') or {}).get('recommended_action'))}</td>"
        "</tr>"
        for item in evidence
        if item.get("source") == "remediation-plan"
        and (item.get("payload") or {}).get("status") == "planned"
    ) or "<tr><td colspan='3' class='empty'>لم تُحفظ بنود معالجة لهذه الجلسة بعد.</td></tr>"

    phase_labels = {
        "p1": "تحليل بيئة الشبكة",
        "p2": "النطاق والمسار",
        "p3": "اكتشاف الأصول",
        "p4": "اختيار الأهداف",
        "p5": "المنافذ والخدمات",
        "p6": "التحقق من الخدمات",
        "p7": "المخاطر والمعالجة",
        "p8": "التقرير وضمان الجودة",
    }
    status_labels = {
        "running": "جارٍ التنفيذ / لم يُحسم",
        "success": "اكتمل الأمر",
        "failed": "فشل التنفيذ",
        "timeout": "انتهت المهلة / نتيجة غير مكتملة",
        "blocked": "ممنوع بسياسة النطاق",
        "skipped": "تم تخطيه",
    }
    execution_blocks: list[str] = []
    for run in command_runs:
        argv = run.get("argv") if isinstance(run.get("argv"), list) else []
        command_text = shlex.join(str(part) for part in argv)
        expected_items = run.get("expected") if isinstance(run.get("expected"), list) else []
        expected_html = "".join(f"<li>{_e(item)}</li>" for item in expected_items)
        if not expected_html:
            expected_html = "<li>لم تُسجل نتيجة متوقعة لهذا الأمر.</li>"
        metadata = json.dumps(
            run.get("metadata") or {}, ensure_ascii=False, indent=2, sort_keys=True
        )
        stdout = run.get("stdout") or "لم يُسجل خرج قياسي."
        stderr = run.get("stderr") or "لا يوجد خرج خطأ مسجل."
        run_status = str(run.get("status", "running"))
        status_label = status_labels.get(run_status, "حالة غير معروفة")
        execution_blocks.append(
            "<article class='execution-card'>"
            "<div class='execution-head'>"
            f"<strong>#{_e(run.get('id'))} · {_e(run.get('title'))}</strong>"
            f"<span class='execution-status status-{_e(run_status)}'>{_e(status_label)}</span>"
            "</div>"
            "<div class='execution-meta'>"
            f"<span>المرحلة: {_e(phase_labels.get(str(run.get('phase_id')), run.get('phase_id')))}</span>"
            f"<span>المعرّف: {_e(run.get('check_id'))}</span>"
            f"<span>الهدف: {_e(run.get('target'))}</span>"
            f"<span>رمز الخروج: {_e(run.get('return_code'))}</span>"
            f"<span>المهلة: {_e(run.get('timeout_seconds'))} s</span>"
            f"<span>المدة الفعلية: {_e(run.get('duration_ms'))} ms</span>"
            f"<span>وقت البدء: {_e(run.get('started_at'))}</span>"
            f"<span>وقت الانتهاء: {_e(run.get('finished_at'))}</span>"
            "</div>"
            "<h3>الأمر الفعلي</h3>"
            f"<pre class='command'>{_e(command_text)}</pre>"
            f"<p><strong>سبب التنفيذ:</strong> {_e(run.get('purpose'))}</p>"
            f"<h3>المخرجات المتوقعة</h3><ul>{expected_html}</ul>"
            f"<h3>تفسير النتيجة</h3><p>{_e(run.get('interpretation'))}</p>"
            "<div class='output-grid'>"
            f"<div><h3>stdout</h3><pre>{_e(stdout)}</pre></div>"
            f"<div><h3>stderr</h3><pre>{_e(stderr)}</pre></div>"
            "</div>"
            f"<h3>الخطوة التالية</h3><p>{_e(run.get('next_step'))}</p>"
            f"<details><summary>بيانات المصدر والبصمة</summary><pre>{_e(metadata)}</pre>"
            f"<p>SHA-256 للخرج قبل تنقيح الأسرار: <code>{_e(run.get('output_sha256'))}</code></p>"
            "</details></article>"
        )
    execution_body = "".join(execution_blocks) or (
        "<p class='empty'>لم تُنفذ أوامر مسجلة في هذه الجلسة. "
        "لا يعرض هذا التقرير أوامر افتراضية على أنها نُفذت.</p>"
    )

    advisory_rows: list[str] = []
    for item in evidence:
        if item.get("source") != "nvd-cpe-correlation":
            continue
        payload = item.get("payload") or {}
        candidate = payload.get("candidate") or {}
        if not candidate:
            advisory_rows.append(
                "<tr>"
                f"<td>{_e(item.get('title'))}</td>"
                "<td>لا توجد نتائج NVD لهذا CPE وقت الاستعلام</td>"
                f"<td>{_e(payload.get('cpe'))}</td>"
                "<td>غير معروف</td>"
                f"<td>{_e(item.get('detail'))}</td>"
                "</tr>"
            )
            continue
        cvss = candidate.get("cvss") or {}
        cvss_label = (
            f"{_e(cvss.get('base_score'))} / {_e(cvss.get('severity'))} "
            f"(CVSS {_e(cvss.get('version'))})"
            if cvss.get("base_score") is not None else "غير متوفر في NVD"
        )
        kev_label = {
            "yes": "مدرج في CISA KEV",
            "no": "غير مدرج وقت جلب الكتالوج",
            "unknown": "لم يتوفر مؤشر CISA",
        }.get(candidate.get("kev_status"), "غير معروف")
        conditions = []
        for condition in candidate.get("configuration_matches", [])[:25]:
            logic = " → ".join(str(value) for value in condition.get("logic_path", []))
            bounds = [
                f"{name}={condition.get(key)}"
                for name, key in (
                    ("من", "version_start_including"),
                    ("من بعد", "version_start_excluding"),
                    ("حتى", "version_end_including"),
                    ("قبل", "version_end_excluding"),
                )
                if condition.get(key)
            ]
            conditions.append(
                f"{condition.get('criteria')} · vulnerable={condition.get('vulnerable')} · "
                f"{logic} · {'، '.join(bounds)}"
            )
        condition_html = (
            "<ul>" + "".join(f"<li>{_e(value)}</li>" for value in conditions) + "</ul>"
            if conditions else "<p class='muted'>لم تُرفق شروط applicability محللة في الاستجابة.</p>"
        )
        references = candidate.get("references") or []
        reference_html = (
            "<ul>" + "".join(f"<li>{_e(value)}</li>" for value in references[:12]) + "</ul>"
            if references else "<p class='muted'>لم تُرفق مراجع إضافية.</p>"
        )
        kev = candidate.get("kev") or {}
        kev_action = kev.get("required_action") if isinstance(kev, dict) else None
        advisory_rows.append(
            "<tr>"
            f"<td><strong>{_e(candidate.get('cve_id'))}</strong><br>{_e(candidate.get('vuln_status'))}</td>"
            f"<td>{cvss_label}</td>"
            f"<td>{_e(kev_label)}<br>{_e(candidate.get('kev_catalog_version'))}</td>"
            f"<td>{_e(candidate.get('cpe'))}</td>"
            f"<td>{_e(candidate.get('published'))}<br>{_e(candidate.get('last_modified'))}</td>"
            "</tr>"
            "<tr><td colspan='5'>"
            f"<p>{_e(candidate.get('description'))}</p>"
            "<strong>شروط الانطباق كما وردت من NVD (راجع AND/OR):</strong>"
            f"{condition_html}"
            f"<p><strong>مؤشرات الضعف:</strong> {_e('، '.join(candidate.get('cwes') or []))}</p>"
            f"<p><strong>إجراء CISA المطلوب عند وجود KEV:</strong> {_e(kev_action) if kev_action else 'لا يوجد إجراء KEV مرتبط أو لم يتوفر مؤشر KEV.'}</p>"
            f"<strong>المراجع:</strong>{reference_html}"
            f"<p class='muted'>{_e(candidate.get('assessment_note'))}</p>"
            "</td></tr>"
        )
    advisory_body = "".join(advisory_rows) or (
        "<tr><td colspan='5' class='empty'>لم تُجر مطابقة CPE مع NVD في هذه الجلسة.</td></tr>"
    )

    # Service playbooks are recommendations generated from observed, authorized
    # open TCP services. They are deliberately separate from the execution ledger.
    playbook_cards: list[str] = []
    playbook_status_labels = {
        "recommended": "مقترح — لم يُنفّذ",
        "blocked-context": "محجوب — سياق المسار غير مكتمل",
        "unsupported": "لا توجد خطة مخصصة",
        "executed-success": "نُفّذ بنجاح على مستوى العملية",
        "executed-failed": "نُفّذ وفشل",
        "executed-timeout": "نُفّذ وانتهت مهلته",
        "execution-incomplete": "سجل التنفيذ غير مكتمل",
    }
    for plan in build_service_playbooks(services, command_runs):
        expected_success = "".join(
            f"<li>{_e(item)}</li>" for item in plan.get("expected_success", [])
        )
        expected_failure = "".join(
            "<tr>"
            f"<td><code>{_e(item.get('signature'))}</code></td>"
            f"<td>{_e(item.get('meaning'))}</td>"
            f"<td>{_e(item.get('recovery'))}</td>"
            "</tr>"
            for item in plan.get("expected_failure", [])
        )
        prerequisites = "".join(
            f"<li>{_e(item)}</li>" for item in plan.get("prerequisites", [])
        )
        success_next = "".join(
            f"<li>{_e(item)}</li>" for item in plan.get("success_next", [])
        )
        failure_next = "".join(
            f"<li>{_e(item)}</li>" for item in plan.get("failure_next", [])
        )
        route = plan.get("route") or {}
        route_text = (
            f"الواجهة: {_e(route.get('interface'))} · "
            f"عنوان المصدر: {_e(route.get('source_ip'))} · "
            f"سجل المسار: {_e(route.get('route_lookup_run_id'))}"
            if route else "لم يتوفر سجل مسار صالح لهذا الهدف."
        )
        execution = plan.get("execution") or {}
        if plan.get("executed"):
            actual_argv = execution.get("argv") if isinstance(execution.get("argv"), list) else []
            actual_command = shlex.join(str(part) for part in actual_argv)
            command_html = (
                f"<pre class='command'>{_e(actual_command)}</pre>"
                if actual_command else
                "<p class='muted'>لا تتوفر معاملات الأمر في سجل التنفيذ.</p>"
            )
            command_heading = "الأمر الفعلي المسجل"
            execution_html = (
                f"<p><strong>سجل التنفيذ:</strong> #{_e(execution.get('run_id'))} · "
                f"<strong>الحالة:</strong> {_e(execution.get('status'))} · "
                f"<strong>رمز الخروج:</strong> {_e(execution.get('return_code'))} · "
                f"<strong>المدة:</strong> {_e(execution.get('duration_ms'))} ms</p>"
                f"<p><strong>التفسير الفعلي:</strong> {_e(execution.get('interpretation'))}</p>"
                f"<p><strong>الخطوة التالية المسجلة:</strong> {_e(execution.get('next_step'))}</p>"
            )
            not_executed_html = ""
        else:
            command_html = (
                f"<pre class='command'>{_e(plan['command'])}</pre>"
                if plan.get("command") else
                "<p class='muted'>لم يُنشأ أمر قابل للنسخ؛ سياق المسار غير مكتمل أو لا توجد خطة بروتوكولية معتمدة.</p>"
            )
            command_heading = "الأمر المقترح — ليس ضمن سجل التنفيذ"
            execution_html = ""
            not_executed_html = f"<p class='muted'>{_e(plan.get('not_executed_note'))}</p>"
        failure_table = (
            "<table><thead><tr><th>علامة الفشل</th><th>التفسير</th><th>المعالجة المقترحة</th></tr></thead>"
            f"<tbody>{expected_failure}</tbody></table>"
            if expected_failure else
            "<p class='muted'>لا توجد حالة فشل موثقة لهذا النوع من التحقق.</p>"
        )
        playbook_cards.append(
            "<article class='playbook-card'>"
            "<div class='execution-head'>"
            f"<strong>{_e(plan.get('target'))} · {_e(plan.get('service'))} · "
            f"{_e(plan.get('protocol'))}/{_e(plan.get('port'))}</strong>"
            f"<span class='execution-status status-{_e(plan.get('status'))}'>"
            f"{_e(playbook_status_labels.get(plan.get('status'), 'حالة غير معروفة'))}</span>"
            "</div>"
            f"<p><strong>المنتج والإصدار المرصودان:</strong> {_e(plan.get('product'))} / {_e(plan.get('version'))}</p>"
            f"<p><strong>مصدر الدليل:</strong> {_e(plan.get('source'))} · "
            f"<strong>آخر رصد:</strong> {_e(plan.get('observed_at'))}</p>"
            f"<p><strong>سبب انطباق الخطة:</strong> {_e(plan.get('reason'))}</p>"
            f"<p><strong>طريقة التحقق:</strong> {_e(plan.get('method'))}</p>"
            f"<p><strong>الغرض:</strong> {_e(plan.get('purpose'))}</p>"
            f"<h3>المتطلبات والسياق الشبكي</h3><ul>{prerequisites}</ul>"
            f"<p>{route_text}</p>"
            f"<h3>{command_heading}</h3>{command_html}{execution_html}"
            f"<h3>المخرجات المتوقعة عند النجاح</h3><ul>{expected_success}</ul>"
            f"<h3>حالات الفشل وكيفية معالجتها</h3>{failure_table}"
            f"<h3>ما بعد النجاح</h3><ul>{success_next}</ul>"
            f"<h3>ما بعد الفشل</h3><ul>{failure_next}</ul>"
            f"<p><strong>الأثر المتوقع:</strong> {_e(plan.get('impact'))}</p>"
            f"{not_executed_html}"
            "</article>"
        )
    service_playbook_body = "".join(playbook_cards) or (
        "<p class='empty'>لا توجد خدمات TCP مفتوحة من فحص مصرح يمكن بناء خطط تحقق مخصصة لها. "
        "لن يُنشئ SF أوامر اعتماداً على أرقام المنافذ وحدها.</p>"
    )

    return f"""<!doctype html>
<html lang="ar" dir="rtl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy"
 content="default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'">
<meta name="referrer" content="no-referrer">
<title>تقرير SF — {_e(session.get('name'))}</title>
<style>
:root {{ color-scheme: dark; --bg:#0b1220; --panel:#111d2e; --line:#293b53;
  --text:#e7eef7; --muted:#9aacc2; --accent:#72ddca; }}
* {{ box-sizing:border-box; }}
body {{ margin:0; padding:34px; background:var(--bg); color:var(--text);
  font-family:"Noto Sans Arabic","Noto Sans",sans-serif; line-height:1.8; }}
main {{ max-width:1200px; margin:auto; }}
header,.panel {{ background:var(--panel); border:1px solid var(--line);
  border-radius:16px; padding:24px; margin-bottom:18px; }}
.brand {{ color:var(--accent); font-size:15px; font-weight:800; letter-spacing:2px; }}
h1 {{ margin:8px 0; font-size:30px; }}
h2 {{ margin:0 0 14px; font-size:19px; }}
.muted {{ color:var(--muted); }}
.grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(190px,1fr)); gap:12px; }}
.metric {{ background:#0c1727; border:1px solid var(--line); border-radius:12px;
  padding:14px; }}
.metric strong {{ display:block; color:var(--accent); font-size:19px; overflow-wrap:anywhere; }}
table {{ width:100%; border-collapse:collapse; font-size:13px; }}
th,td {{ text-align:right; vertical-align:top; padding:12px; border-bottom:1px solid var(--line);
  overflow-wrap:anywhere; }}
th {{ color:var(--accent); background:#0c1727; }}
.empty {{ text-align:center; color:var(--muted); padding:28px; }}
.confidence {{ color:var(--accent); font-weight:800; }}
.execution-card {{ border:1px solid var(--line); border-radius:12px; padding:16px; margin:14px 0; background:#0c1727; break-inside:avoid; }}
.execution-head {{ display:flex; flex-wrap:wrap; justify-content:space-between; gap:10px; }}
.execution-status {{ border-radius:8px; padding:3px 9px; font-weight:700; }}
.status-success {{ color:#8ee4d5; background:#173b43; }}
.status-failed,.status-timeout {{ color:#ffd0c9; background:#512522; }}
.status-running,.status-blocked,.status-skipped {{ color:#f3d28d; background:#3d321d; }}
.execution-meta {{ display:flex; flex-wrap:wrap; gap:8px 18px; color:var(--muted); font-size:12px; margin:10px 0; }}
.command {{ color:#9de6c0; border:1px solid #286c55; }}
.output-grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(260px,1fr)); gap:12px; }}
.output-grid pre {{ max-height:360px; overflow:auto; }}
.execution-card h3, .playbook-card h3 {{ font-size:14px; margin:14px 0 6px; color:#b9c9dc; }}
.playbook-card {{ border:1px solid var(--line); border-radius:12px; padding:16px; margin:14px 0; background:#0c1727; break-inside:avoid; }}
.status-recommended {{ color:#8ee4d5; background:#173b43; }}
.status-blocked-context {{ color:#f3d28d; background:#3d321d; }}
.status-unsupported {{ color:#c4cbd5; background:#273142; }}
.status-executed-success {{ color:#8ee4d5; background:#173b43; }}
.status-executed-failed, .status-executed-timeout {{ color:#ffd0c9; background:#512522; }}
.status-execution-incomplete {{ color:#f3d28d; background:#3d321d; }}
.playbook-card table {{ margin:10px 0; }}
.playbook-card .command {{ color:#9de6c0; border:1px solid #286c55; }}
.execution-card p,.execution-card li {{ overflow-wrap:anywhere; }}
.payload-row td {{ padding-top:0; }}
summary {{ cursor:pointer; color:var(--muted); }}
pre {{ white-space:pre-wrap; overflow-wrap:anywhere; background:#09111e;
  border-radius:8px; padding:12px; direction:ltr; text-align:left; }}
footer {{ color:var(--muted); text-align:center; font-size:12px; padding:18px; }}
@media print {{ body {{ background:#fff; color:#111; padding:10px; }}
  header,.panel {{ break-inside:avoid; background:#fff; color:#111; border-color:#bbb; }}
  th,td {{ border-color:#ccc; }} .metric {{ background:#f5f7fa; color:#111; }} }}
</style>
</head>
<body>
<main>
<header>
  <div class="brand">SF · SECURITY ASSESSMENT</div>
  <h1>تقرير جلسة التقييم</h1>
  <div class="muted">تقرير مستقل بصيغة HTML — لا يحتوي على موارد خارجية أو شيفرات تشغيلية</div>
</header>
<section class="panel">
  <h2>ملخص الجلسة</h2>
  <div class="grid">
    <div class="metric"><span class="muted">اسم الجلسة</span><strong>{_e(session.get('name'))}</strong></div>
    <div class="metric"><span class="muted">معرّف الجلسة</span><strong>{_e(session.get('id'))}</strong></div>
    <div class="metric"><span class="muted">الحالة</span><strong>{_e(status)}</strong></div>
    <div class="metric"><span class="muted">عدد الأدلة المسجلة</span><strong>{len(evidence)}</strong></div>
    <div class="metric"><span class="muted">الأصول</span><strong>{len(assets)}</strong></div>
    <div class="metric"><span class="muted">الخدمات</span><strong>{len(services)}</strong></div>
  </div>
  <p class="muted">تاريخ الإنشاء: {_e(session.get('created_at'))}</p>
  <p class="muted">آخر تحديث: {_e(session.get('updated_at'))}</p>
  <p class="muted">وقت إنشاء التقرير: {_e(created)}</p>
</section>
<section class="panel">
  <h2>الأصول والأجهزة</h2>
  <p class="muted">يعرض هذا القسم الأجهزة التي رصدها النظام محلياً أو أُدخلت من مصدر محفوظ. الاكتشاف السلبي يقرأ جدول الجوار الموجود مسبقاً ولا يضمن ظهور كل أجهزة الشبكة.</p>
  <table>
    <thead><tr><th>IP</th><th>اسم المضيف</th><th>MAC</th><th>الشركة</th><th>الحالة</th><th>الخدمات</th><th>المصدر</th></tr></thead>
    <tbody>{asset_rows}</tbody>
  </table>
</section>
<section class="panel">
  <h2>الخدمات والمنافذ</h2>
  <p class="muted">الحالة والإصدار كما وردا في المصدر. في التحليل المحلي تعني listening/bound وجود مقبس محلي، ولا تثبت وحدها إمكانية الوصول من شبكة أخرى أو من الإنترنت.</p>
  <table>
    <thead><tr><th>الأصل</th><th>البروتوكول</th><th>المنفذ</th><th>الحالة</th><th>الخدمة</th><th>المنتج</th><th>الإصدار</th><th>CPE المرصود</th><th>آخر رصد CPE</th><th>معلومات إضافية / عنوان الربط</th><th>المصدر</th></tr></thead>
    <tbody>{service_rows}</tbody>
  </table>
</section>
<section class="panel">
  <h2>مطابقة الثغرات والمراجع — مرشحات CPE</h2>
  <p class="muted">كل سجل أدناه مرشح أعادته NVD عند الاستعلام عن CPE مرصود. هذا ليس إثباتاً أن الأصل متأثر؛ راجع شروط AND/OR والإصدار الدقيق ومكونات النظام مع المالك أو المورّد. حالة CISA KEV مؤشر استغلال معروف على مستوى CVE ولا تثبت انطباق CVE على هذا الأصل.</p>
  <table>
    <thead><tr><th>CVE / حالة NVD</th><th>CVSS المرجعي</th><th>CISA KEV</th><th>CPE</th><th>تاريخ النشر / التعديل</th></tr></thead>
    <tbody>{advisory_body}</tbody>
  </table>
</section>
<section class="panel">
  <h2>سجل ملفات الاستيراد</h2>
  <table>
    <thead><tr><th>المصدر</th><th>التاريخ</th><th>نوع المصدر</th><th>الأصول</th><th>الخدمات</th><th>المستبعدة</th><th>تأكيد التفويض</th><th>وقت التأكيد</th><th>SHA-256</th></tr></thead>
    <tbody>{import_rows}</tbody>
  </table>
</section>
<section class="panel">
  <h2>خطط التحقق المقترحة حسب الخدمات المرصودة</h2>
  <p class="muted">تُبنى هذه الخطط من اسم الخدمة والبروتوكول والهدف ومصدر فحص مصرح، وليس من رقم المنفذ وحده. الأوامر أدناه مقترحة ولم تُنفّذ. اقرأ المتطلبات وسجل المسار وحالات الفشل قبل تشغيل أي أمر يدوياً.</p>
  {service_playbook_body}
</section>
<section class="panel">
  <h2>سجل تنفيذ الفحوص والأوامر</h2>
  <p class="muted">هذا السجل يوضح ما نفّذه SF فعلياً داخل هذه الجلسة. نجاح رمز العملية (exit code 0) يعني اكتمال الأمر تقنياً فقط، ولا يعني أن الهدف آمن. المخرجات المعروضة منقحة من القيم الحساسة الشائعة.</p>
  {execution_body}
</section>
<section class="panel">
  <h2>النطاق المعتمد</h2>
  <p class="muted">العناوين أو الشبكات التي أضافها المستخدم وأكد ملكيتها أو وجود تفويض له بشأنها. لا يعني التسجيل وحده أن فحصاً قد نُفذ.</p>
  <table>
    <thead><tr><th>النطاق</th><th>وقت التسجيل</th><th>مصدر التأكيد</th></tr></thead>
    <tbody>{scope_rows}</tbody>
  </table>
</section>
<section class="panel">
  <h2>الأدلة والملاحظات المسجلة</h2>
  <p class="muted">يعرض هذا القسم السجلات الموجودة في قاعدة بيانات SF لهذه الجلسة فقط.
  مستوى الثقة المنقول هو القيمة المسجلة، وليس حكماً مستقلاً من التقرير.</p>
  <table>
    <thead><tr><th>#</th><th>الفئة</th><th>العنوان</th><th>التفاصيل</th>
      <th>المصدر</th><th>وقت التسجيل</th><th>الثقة</th></tr></thead>
    <tbody>{evidence_body}</tbody>
  </table>
</section>
<section class="panel">
  <h2>خطة المعالجة</h2>
  <p class="muted">بنود مرتبطة بالملاحظات التي جرى تحليلها في هذه الجلسة. هي خطوات مقترحة للمراجعة ولا تُنفذ تلقائياً.</p>
  <table>
    <thead><tr><th>البند</th><th>سبب المعالجة</th><th>الإجراء المقترح</th></tr></thead>
    <tbody>{remediation_rows}</tbody>
  </table>
</section>
<section class="panel">
  <h2>حدود التقرير</h2>
  <ul>
    <li>هذا التقرير يعكس البيانات المحفوظة في الجلسة وقت إنشائه فقط.</li>
    <li>غياب الأدلة لا يعني أن النظام أو الشبكة خاليان من المشكلات.</li>
    <li>لا تُعرض نتائج فحص لم تُنفذ، ولا تُستنتج ثغرات من بيانات غير موجودة.</li>
    <li>يجب مراجعة الأدلة ومصدرها قبل اتخاذ قرارات أمنية أو تشغيلية.</li>
  </ul>
</section>
<footer>SF Report v{REPORT_VERSION} · Generated { _e(created) }</footer>
</main>
</body>
</html>
"""


def generate_session_report(
    store: SFStore,
    session_id: str,
    output_dir: str | Path | None = None,
) -> Path:
    """Create or atomically refresh the single HTML report for one session."""
    try:
        session = store.get_session(session_id)
        if session is None:
            raise ReportError("الجلسة المطلوبة غير موجودة")
        evidence = store.list_evidence(session_id)
        assets = store.list_assets(session_id)
        services = store.list_services(session_id)
        imports = store.list_imports(session_id)
        command_runs = store.list_command_runs(session_id)
    except StoreError as exc:
        raise ReportError(str(exc)) from exc

    if len(evidence) > MAX_REPORT_EVIDENCE:
        raise ReportError(
            f"عدد الأدلة يتجاوز الحد الآمن للتقرير ({MAX_REPORT_EVIDENCE})"
        )
    if len(assets) > 256 or len(services) > 5000 or len(imports) > 100 or len(command_runs) > 1000:
        raise ReportError("حجم سجل الأصول أو الخدمات أو الاستيرادات يتجاوز الحد الآمن للتقرير")

    destination = Path(output_dir) if output_dir is not None else (
        PROJECT_ROOT / "reports" / "output"
    )
    reports_parent = destination.parent
    try:
        if reports_parent.is_symlink() or destination.is_symlink():
            raise ReportError("مسار التقرير يحتوي على رابط رمزي غير مسموح")
        destination.mkdir(parents=True, exist_ok=True)
        if not destination.is_dir() or destination.is_symlink():
            raise ReportError("مجلد مخرجات التقرير غير صالح")
    except OSError as exc:
        raise ReportError(f"تعذر تجهيز مجلد التقرير: {exc}") from exc

    filename = f"SF-{session['id']}.html"
    final_path = destination / filename
    if final_path.is_symlink():
        raise ReportError("رفض الكتابة فوق ملف تقرير مرتبط برابط رمزي")

    temporary_path: Path | None = None
    try:
        fd, temp_name = tempfile.mkstemp(
            prefix=f".{session['id']}-",
            suffix=".tmp",
            dir=destination,
            text=True,
        )
        temporary_path = Path(temp_name)
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(_render(session, evidence, assets, services, imports, command_runs))
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary_path, final_path)
        temporary_path = None
        if os.name == "posix":
            final_path.chmod(0o600)
        return final_path
    except (OSError, ValueError) as exc:
        raise ReportError(f"تعذر إنشاء تقرير HTML: {exc}") from exc
    finally:
        if temporary_path is not None:
            try:
                temporary_path.unlink(missing_ok=True)
            except OSError:
                pass
