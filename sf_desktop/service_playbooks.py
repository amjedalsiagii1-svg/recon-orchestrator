"""Evidence-driven, non-destructive service check playbooks.

A playbook is a recommendation, not an executed check. It is generated only
from an open TCP service imported from an authorized SF scan and a recorded
kernel-selected route for the same target. It never infers a service from a
port number alone.
"""
from __future__ import annotations

import ipaddress
import shlex
from typing import Any


def _active_private_address(value: str) -> bool:
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    if address.is_loopback or address.is_link_local or address.is_multicast or address.is_global:
        return False
    if isinstance(address, ipaddress.IPv4Address):
        return any(address in ipaddress.ip_network(cidr) for cidr in (
            "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
        ))
    return address in ipaddress.ip_network("fc00::/7")


def _host_for_url(target: str) -> str:
    address = ipaddress.ip_address(target)
    return f"[{address.compressed}]" if address.version == 6 else address.compressed


def _route_for_target(
    target: str, command_runs: list[dict[str, Any]]
) -> dict[str, Any] | None:
    """Use the route context that was actually recorded for the Nmap service scan."""
    matches = [
        run for run in command_runs
        if run.get("check_id", "").startswith("services.nmap-")
        and run.get("target") == target
        and run.get("status") == "success"
        and isinstance(run.get("metadata"), dict)
    ]
    for run in reversed(matches):
        meta = run["metadata"]
        source_ip = meta.get("source_ip")
        interface = meta.get("egress_interface")
        if source_ip and interface:
            try:
                if ipaddress.ip_address(source_ip).version == ipaddress.ip_address(target).version:
                    return {
                        "source_ip": str(ipaddress.ip_address(source_ip)),
                        "interface": str(interface),
                        "service_scan_run_id": run.get("id"),
                        "route_lookup_run_id": meta.get("route_lookup_run_id"),
                        "profile": meta.get("profile"),
                    }
            except ValueError:
                continue
    return None


def _base_plan(
    service: dict[str, Any],
    route: dict[str, Any] | None,
    *,
    method: str,
    command_argv: tuple[str, ...] | None,
    purpose: str,
    prerequisites: list[str],
    expected_success: list[str],
    expected_failure: list[dict[str, str]],
    success_next: list[str],
    failure_next: list[str],
    impact: str,
) -> dict[str, Any]:
    target = str(service["ip"])
    name = str(service.get("name") or "unknown")
    product = str(service.get("product") or "غير محدد")
    version = str(service.get("version") or "غير محدد")
    command = shlex.join(command_argv) if command_argv else None
    return {
        "target": target,
        "protocol": str(service.get("protocol") or "").lower(),
        "port": int(service["port"]),
        "service": name,
        "product": product,
        "version": version,
        "source": service.get("source_name") or "مصدر غير محدد",
        "observed_at": service.get("last_seen"),
        "method": method,
        "command_argv": list(command_argv) if command_argv else [],
        "command": command,
        "executed": False,
        "status": (
            "recommended" if command
            else ("unsupported" if route else "blocked-context")
        ),
        "purpose": purpose,
        "prerequisites": prerequisites,
        "expected_success": expected_success,
        "expected_failure": expected_failure,
        "success_next": success_next,
        "failure_next": failure_next,
        "impact": impact,
        "route": route or {},
        "reason": (
            f"انطبقت الخطة على خدمة TCP/{service['port']} المسماة '{name}' "
            f"كما وردت في مصدر الفحص المصرح. المنتج/الإصدار المرصودان: {product} / {version}. "
            "لم يتم استنتاج نوع الخدمة من رقم المنفذ."
        ),
        "not_executed_note": (
            "هذا أمر مقترح لم يُنفذ. لا يظهر في سجل التنفيذ إلا بعد تشغيل فحص SF الفعلي."
        ),
    }


def build_service_playbooks(
    services: list[dict[str, Any]],
    command_runs: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Build a small, explicit check plan for each eligible observed service."""
    plans: list[dict[str, Any]] = []
    seen: set[tuple[str, str, int]] = set()

    for service in services:
        if (
            service.get("source_type") != "authorized-scan"
            or str(service.get("protocol") or "").lower() != "tcp"
            or str(service.get("state") or "").lower() != "open"
        ):
            continue

        target = str(service.get("ip") or "")
        if not _active_private_address(target):
            continue
        try:
            port = int(service.get("port"))
        except (TypeError, ValueError):
            continue
        if not 1 <= port <= 65535:
            continue

        service_name = str(service.get("name") or "").strip().lower()
        identity = (target, service_name, port)
        if identity in seen:
            continue
        seen.add(identity)

        route = _route_for_target(target, command_runs)
        name = service_name

        if name in {"http", "http-alt", "https", "ssl/http"}:
            scheme = "https" if name in {"https", "ssl/http"} else "http"
            url = f"{scheme}://{_host_for_url(target)}:{port}/"
            argv = None
            if route:
                argv = (
                    "curl", "--head", "--silent", "--show-error",
                    "--noproxy", "*",
                    "--interface", route["source_ip"],
                    "--connect-timeout", "4", "--max-time", "8",
                    "--max-redirs", "0",
                    "--proto", "=http,https",
                    "--url", url,
                )
            plan = _base_plan(
                service, route,
                method=f"طلب {scheme.upper()} HEAD واحد، مع التحقق الافتراضي من شهادة TLS عند HTTPS",
                command_argv=argv,
                purpose=(
                    "قراءة رمز الحالة وترويسات HTTP فقط. لا ينزّل جسم الصفحة، "
                    "ولا يرسل بيانات دخول أو Cookies، ولا يتبع التحويلات."
                ),
                prerequisites=[
                    "وجود curl.",
                    "بقاء عنوان المصدر المسجل ضمن الواجهة نفسها؛ الأمر يربط الاتصال بعنوان المصدر الذي استخدمه فحص الخدمة.",
                    "الخدمة ما تزال مفتوحة؛ نتيجة Nmap سابقة وليست ضماناً لحالتها الآن.",
                ],
                expected_success=[
                    "يظهر سطر HTTP/... ثم رمز الحالة وترويسات مثل Server وLocation وStrict-Transport-Security وContent-Security-Policy إن أرسلها الخادم.",
                    "رموز 2xx تعني استجابة HTTP ناجحة؛ 3xx تحويل لم يتبعه SF؛ 401/403 سياسة وصول؛ 404 مورد غير موجود؛ 5xx خطأ من جهة الخادم.",
                    "رمز خروج curl = 0 يعني اكتمال الطلب تقنياً، وليس دليلاً على سلامة التطبيق.",
                ],
                expected_failure=[
                    {"signature": "curl: (7)", "meaning": "تعذر إنشاء اتصال TCP؛ قد تكون الخدمة توقفت أو أن جداراً نارياً يمنع الاتصال.", "recovery": "أعد قراءة المسار، ثم تحقق من أن المنفذ ما زال مفتوحاً ضمن النطاق نفسه."},
                    {"signature": "curl: (28)", "meaning": "انتهت المهلة؛ النتيجة غير مكتملة ولا تعني أن الخدمة آمنة أو غير موجودة.", "recovery": "تحقق من استقرار الشبكة وحالة الخدمة، ثم أعد المحاولة مرة واحدة ضمن نفس المهلة المحددة."},
                    {"signature": "curl: (35) أو (60)", "meaning": "تعذر تفاوض TLS أو التحقق من الشهادة.", "recovery": "راجع وقت الجهاز واسم النطاق/SAN وسلسلة الشهادة وصلاحيتها. لا تستخدم --insecure أو -k لتجاوز الفشل."},
                    {"signature": "Cannot assign requested address", "meaning": "عنوان المصدر الذي استُخدم في الفحص السابق لم يعد مرتبطاً بالواجهة.", "recovery": "أعد قراءة الواجهات والمسار ثم أعد فحص الخدمة لتحديث مصدر الشبكة؛ لا تحذف ربط المصدر."},
                ],
                success_next=[
                    "قارن الترويسات مع خط أساس التطبيق أو متطلبات مالكه، وسجّل كل ترويسة مفقودة كملاحظة سياقية لا كثغرة مؤكدة.",
                    "إذا كانت الخدمة HTTPS، راجع صلاحية الشهادة واسمها وسلسلة الثقة قبل أي استنتاج عن TLS.",
                    "لا تستنتج CVE من ترويسة Server وحدها؛ يلزم إثبات المنتج والإصدار ونطاق النسخ المتأثرة.",
                ],
                failure_next=[
                    "حدد أولاً هل الفشل اتصال TCP أم مهلة أم TLS أم سياسة HTTP؛ لا تخلط فشل الأمر مع نتيجة أمنية.",
                    "عالج السبب التشغيلي ثم أعد نفس التحقق، وسجّل المحاولة الجديدة كسجل مستقل.",
                ],
                impact="منخفض: طلب HEAD واحد إلى خدمة سبق رصدها مفتوحة؛ لا يرسل بيانات اعتماد ولا يحمّل المحتوى.",
            )
        elif name == "ssh":
            argv = (
                "nc", "-nv", "-w", "5", "-s", route["source_ip"], target, str(port)
            ) if route else None
            plan = _base_plan(
                service, route,
                method="قراءة تعريف SSH الأولي فقط عبر اتصال TCP واحد",
                command_argv=argv,
                purpose=(
                    "قراءة سطر التعريف الذي يرسله خادم SSH عند الاتصال. لا يرسل اسم مستخدم أو كلمة مرور "
                    "ولا ينفذ تفاوض مصادقة."
                ),
                prerequisites=[
                    "وجود netcat (nc) الذي يدعم الخيار -s لربط عنوان المصدر.",
                    "المسار المسجل للهدف ما زال يستخدم عنوان المصدر نفسه.",
                ],
                expected_success=[
                    "سطر يبدأ عادةً بـ SSH-2.0- متبوعاً بتعريف الخادم إذا كان يعلن عنه.",
                    "عدم ظهور إصدار لا يثبت خللاً؛ قد تتأخر الخدمة أو تمنع قراءة Banner قبل انتهاء المهلة.",
                ],
                expected_failure=[
                    {"signature": "Connection refused", "meaning": "المنفذ لم يعد يقبل اتصالاً وقت الاختبار.", "recovery": "أعد فحص الخدمة أولاً وتحقق من سياسة الاستماع."},
                    {"signature": "timed out", "meaning": "لم يصل رد ضمن المهلة؛ قد يكون المسار أو الجدار الناري أو الخدمة سبباً.", "recovery": "راجع route lookup وقواعد الشبكة ثم أعد المحاولة ضمن النطاق."},
                    {"signature": "nc: invalid option -s", "meaning": "نسخة netcat المثبتة لا تدعم ربط عنوان المصدر بهذه الصيغة.", "recovery": "لا تحذف ربط المصدر؛ استخدم نسخة أداة متوافقة أو اترك هذا التحقق غير منفذ."},
                ],
                success_next=[
                    "احتفظ بسطر التعريف كدليل خدمة فقط، وليس دليلاً كافياً على إصدار الحزمة أو وجود CVE.",
                    "إذا ظهرت خوارزميات/معلومات إضافية في مصدر آخر، قارنها بخط أساس المالك؛ لا تحاول تسجيل الدخول أو تخمين بيانات اعتماد.",
                ],
                failure_next=[
                    "تحقق من المسار والواجهة وحالة المنفذ، ثم أعد فحص TCP المحدود إن تغيرت الحالة.",
                    "لا تحوّل فشل قراءة Banner إلى محاولة مصادقة أو تخمين كلمات مرور.",
                ],
                impact="منخفض: اتصال TCP واحد وقراءة Banner فقط؛ لا مصادقة ولا أوامر SSH.",
            )
        elif name in {"ftp", "smtp"}:
            label = "FTP" if name == "ftp" else "SMTP"
            argv = (
                "nc", "-nv", "-w", "5", "-s", route["source_ip"], target, str(port)
            ) if route else None
            plan = _base_plan(
                service, route,
                method=f"قراءة رسالة الترحيب الأولية لخدمة {label}",
                command_argv=argv,
                purpose=(
                    f"فتح اتصال TCP واحد وقراءة رسالة الترحيب التي يرسلها خادم {label}. "
                    "لا يرسل أوامر بروتوكولية ولا بيانات اعتماد."
                ),
                prerequisites=[
                    "وجود netcat (nc) الذي يدعم الخيار -s لربط عنوان المصدر.",
                    "تأكيد أن الخدمة ما زالت مفتوحة وأن المسار لم يتغير.",
                ],
                expected_success=[
                    f"قد يبدأ خرج {label} بسطر 220 ويتضمن اسم الخادم أو تعريف البرنامج.",
                    "ظهور Banner لا يثبت أن الخدمة مهيأة بأمان، ولا يعني السماح بالمصادقة أو استخدام الخدمة.",
                ],
                expected_failure=[
                    {"signature": "Connection refused", "meaning": "الخدمة لا تقبل الاتصال حالياً.", "recovery": "حدّث نتيجة فحص الخدمة وتحقق من حالة المنفذ والإعداد."},
                    {"signature": "timed out", "meaning": "لم تظهر رسالة ترحيب ضمن المهلة.", "recovery": "راجع سياسة الجدار الناري والواجهة والمسار، ثم أعد المحاولة مرة واحدة."},
                    {"signature": "nc: invalid option -s", "meaning": "الأداة المثبتة لا تدعم ربط المصدر المطلوب.", "recovery": "لا تنفذ اتصالاً من واجهة أخرى؛ استخدم أداة متوافقة أو اترك الفحص غير منفذ."},
                ],
                success_next=[
                    "سجّل اسم المنتج والإصدار فقط إذا ظهرا صراحةً، ثم طابقهما مع وثائق المورّد.",
                    "في FTP، تحقق من سياسة تعطيل النقل غير المشفر أو استخدام FTPS/SFTP حيث ينطبق؛ لا ترسل USER/PASS.",
                    "في SMTP، راجع متطلبات TLS وسياسة الإرسال مع مالك الخدمة؛ لا ترسل رسائل اختبار ولا بيانات اعتماد.",
                ],
                failure_next=[
                    "افصل فشل الاتصال عن غياب Banner؛ لا تعتبره دليلاً على إخفاء الخدمة أو سلامتها.",
                    "تحقق من أن الفحص السابق لم يصبح قديماً، ثم أعد فحص TCP المحدود إذا لزم.",
                ],
                impact="منخفض: اتصال TCP واحد وقراءة رسالة الترحيب فقط؛ لا أوامر FTP/SMTP ولا مصادقة.",
            )
        elif name in {"domain", "dns"}:
            argv = (
                "dig", "-b", route["source_ip"],
                "+tcp", "+time=2", "+tries=1",
                f"@{target}", "-p", str(port), "example.com", "A",
            ) if route else None
            plan = _base_plan(
                service, route,
                method="استعلام DNS واحد فوق TCP",
                command_argv=argv,
                purpose=(
                    "إرسال سؤال DNS قياسي واحد عن سجل A لاسم عام عبر TCP إلى خدمة DNS المرصودة. "
                    "لا ينفذ AXFR ولا جمع نطاق ولا اختبار تضخيم."
                ),
                prerequisites=[
                    "وجود dig ضمن حزمة dnsutils/bind-utils.",
                    "عنوان المصدر المسجل ما زال مرتبطاً بالواجهة نفسها.",
                ],
                expected_success=[
                    "يظهر HEADER برمز NOERROR وQUESTION SECTION، وقد يظهر ANSWER SECTION بعناوين A.",
                    "الجواب الفارغ مع NOERROR قد يكون صحيحاً حسب سياسة الخادم والاسم المطلوب.",
                ],
                expected_failure=[
                    {"signature": "status: REFUSED", "meaning": "الخادم رفض الاستعلام وفق سياسة الوصول؛ قد يكون خادماً سلطوياً لا يسمح بالاستعلامات العودية.", "recovery": "لا تعتبر الرفض ثغرة؛ قارن النتيجة بوظيفة الخادم وسياسة مالكه."},
                    {"signature": "status: SERVFAIL", "meaning": "الخادم لم يتمكن من إتمام الاستعلام؛ قد يكون السبب upstream أو تكوين DNS.", "recovery": "راجع سجل DNS ومصادر التحليل لدى المالك، ثم أعد استعلاماً واحداً بعد المعالجة."},
                    {"signature": "communications error / timed out", "meaning": "لم يصل رد TCP DNS ضمن المهلة.", "recovery": "تحقق من route lookup وقواعد TCP/53 وحالة الخدمة؛ لا توسّع الاستعلام إلى Zone Transfer."},
                ],
                success_next=[
                    "سجّل رمز الاستجابة والجواب الفعلي فقط، وقارن العودية المتاحة مع سياسة DNS المقصودة.",
                    "إذا كان الخادم مخصصاً للسلطة على نطاق بعينه، لا تعتبر REFUSED لاستعلام عام إخفاقاً أمنياً.",
                ],
                failure_next=[
                    "ميّز بين REFUSED وSERVFAIL والمهلة؛ لكل منها تفسير مختلف.",
                    "بعد تعديل إعداد DNS من مالكه، أعد نفس استعلام TCP وسجّل نتيجة التحقق الجديدة.",
                ],
                impact="منخفض: استعلام DNS واحد عبر TCP إلى خدمة مرصودة؛ لا AXFR ولا مسح سجلات ولا تغيير إعداد.",
            )
        else:
            plan = _base_plan(
                service, route,
                method="لا توجد خطة تحقق مخصصة معتمدة لهذا التعريف حتى الآن",
                command_argv=None,
                purpose=(
                    "تم رصد اسم خدمة لا يملك SF له فحصاً بروتوكولياً موثقاً في هذه النسخة. "
                    "لن يولّد SF أمراً عاماً اعتماداً على رقم المنفذ فقط."
                ),
                prerequisites=[
                    "يلزم تطوير مدقق خاص بالبروتوكول ومراجعته وحدوده واختباره قبل إضافته إلى قائمة الفحوص.",
                ],
                expected_success=[
                    "لا ينفذ أي أمر حالياً؛ تبقى الخدمة مرصودة في سجل Nmap فقط.",
                ],
                expected_failure=[
                    {"signature": "لا توجد خطة مخصصة", "meaning": "القدرة غير مدعومة حالياً، وليست نتيجة فشل للخدمة.", "recovery": "احتفظ بالأدلة الخام واطلب مراجعة فنية لبروتوكول الخدمة قبل أي اختبار إضافي."},
                ],
                success_next=[
                    "راجع المنتج والإصدار مع وثائق المورّد؛ لا تستنتج الضعف من رقم المنفذ.",
                ],
                failure_next=[
                    "لا تستبدل الخطة الناقصة بأمر عام أو سكربت غير مدقق.",
                ],
                impact="لا يوجد اتصال إضافي؛ لا تتوفر خطة تنفيذ آمنة مخصصة لهذا البروتوكول حالياً.",
            )

        check_ids = {
            "http": "service.http-head",
            "http-alt": "service.http-head",
            "http-proxy": "service.http-head",
            "https": "service.https-head",
            "ssl/http": "service.https-head",
            "ssh": "service.ssh-banner",
            "ftp": "service.ftp-banner",
            "smtp": "service.smtp-banner",
            "domain": "service.dns-query",
            "dns": "service.dns-query",
        }
        expected_check = check_ids.get(name)
        matching_runs = [
            run for run in command_runs
            if expected_check
            and run.get("check_id") == expected_check
            and run.get("target") in {target, f"{target}:{port}"}
        ]
        if matching_runs:
            latest = matching_runs[-1]
            execution_status = str(latest.get("status") or "running")
            plan["executed"] = True
            actual_argv = list(latest.get("argv") or [])
            plan["display_command"] = shlex.join(str(part) for part in actual_argv)
            plan["execution"] = {
                "run_id": latest.get("id"),
                "argv": actual_argv,
                "status": execution_status,
                "started_at": latest.get("started_at"),
                "finished_at": latest.get("finished_at"),
                "duration_ms": latest.get("duration_ms"),
                "return_code": latest.get("return_code"),
                "interpretation": latest.get("interpretation"),
                "next_step": latest.get("next_step"),
            }
            if execution_status == "success":
                plan["status"] = "executed-success"
            elif execution_status == "running":
                plan["status"] = "execution-incomplete"
            elif execution_status == "timeout":
                plan["status"] = "executed-timeout"
            else:
                plan["status"] = "executed-failed"
        else:
            plan["executed"] = False

        if name not in {
            "http", "http-alt", "http-proxy", "https", "ssl/http",
            "ssh", "ftp", "smtp", "domain", "dns",
        }:
            plan["status"] = "unsupported"

        plan.setdefault("display_command", plan.get("command"))
        plans.append(plan)

    return plans
