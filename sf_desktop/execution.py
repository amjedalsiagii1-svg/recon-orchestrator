"""Auditable, allowlisted assessment commands for SF.

No shell is used. Network checks require an explicit authorization assertion,
an immutable private/local scope policy, and a target fully contained in it.
The only network profiles here are bounded Nmap host discovery and TCP
connect/service identification; no scripts, credentials, exploitation, UDP,
stealth, or exhaustive-port profiles are exposed.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import shlex
import shutil
import subprocess
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Sequence

from sf_desktop.scope_guard import ScopePolicy, validate_scope_entry
from sf_desktop.storage import SFStore, StoreError


MAX_OUTPUT_BYTES = 256 * 1024
DEFAULT_LOCAL_TIMEOUT = 8.0
MAX_NETWORK_TIMEOUT = 180.0
LOCAL_CHECKS: dict[str, dict[str, Any]] = {
    "network.interfaces": {
        "phase_id": "p1",
        "title": "واجهات الشبكة والعناوين",
        "program": "ip",
        "arguments": ("-j", "address", "show"),
        "purpose": "قراءة الواجهات وعناوين IP وأقنعة الشبكات المسجلة محلياً.",
        "expected": [
            "JSON array containing interface names and address records.",
            "A successful empty/partial result is not proof that no network exists.",
        ],
        "success_next": "قارن العنوان والبادئة بالمسار الافتراضي قبل تحديد أي نطاق.",
        "failure_next": "تحقق من تثبيت iproute2 وصلاحية قراءة معلومات الواجهات، ثم أعد المحاولة.",
    },
    "network.routes": {
        "phase_id": "p1",
        "title": "جدول المسارات",
        "program": "ip",
        "arguments": ("-j", "route", "show", "table", "main"),
        "purpose": "قراءة المسارات المحلية لتحديد الواجهة والبوابة الفعليتين دون تخمين عنوان البوابة.",
        "expected": [
            "JSON route records; a default route may include gateway and dev.",
            "No default route can be a valid offline or restricted-network state.",
        ],
        "success_next": "اربط المسار الافتراضي بعنوان الواجهة المطابق؛ لا تستنتج بوابة .1 من عنوان الجهاز.",
        "failure_next": "راجع توفر iproute2 وحالة الواجهات، وسجّل أن البوابة غير معروفة بدلاً من تخمينها.",
    },
    "network.neighbors": {
        "phase_id": "p3",
        "title": "ذاكرة الجوار المحلية",
        "program": "ip",
        "arguments": ("-j", "neigh", "show"),
        "purpose": "قراءة سجلات ARP/NDP التي يحتفظ بها النظام مسبقاً دون إرسال طلبات اكتشاف.",
        "expected": [
            "JSON neighbor records with destination, interface, MAC and state when cached.",
            "An empty cache is inconclusive and does not mean the network has no devices.",
        ],
        "success_next": "طابق كل سجل مع الواجهة والنطاق المعتمد، وميّز السجلات القديمة عن النشطة.",
        "failure_next": "تحقق من iproute2؛ لا تستبدل القراءة السلبية بفحص نشط قبل اعتماد النطاق.",
    },
    "network.listeners": {
        "phase_id": "p1",
        "title": "مقابس الاستماع المحلية",
        "program": "ss",
        "arguments": ("-H", "-lntu"),
        "purpose": "قراءة مقابس TCP/UDP المحلية المستمعة أو المرتبطة على جهاز التقييم فقط.",
        "expected": [
            "Rows showing protocol, state, local bind address and port.",
            "No rows means no matching listening sockets were returned at collection time.",
        ],
        "success_next": "اربط المقبس بعملية الخدمة محلياً عند الحاجة، ثم قيّم عنوان الربط والجدار الناري.",
        "failure_next": "تحقق من توفر ss ونسخة iproute2؛ لا تستنتج أن الجهاز خالٍ من الخدمات.",
    },
}


@dataclass(frozen=True)
class ExecutionResult:
    run_id: int
    check_id: str
    phase_id: str
    status: str
    executed: bool
    command: str
    argv: tuple[str, ...]
    started_at: str
    finished_at: str
    duration_ms: int
    return_code: int | None
    stdout: str
    stderr: str
    purpose: str
    expected: tuple[str, ...]
    interpretation: str
    next_step: str
    output_sha256: str


ProcessRunner = Callable[[Sequence[str], float], subprocess.CompletedProcess[str]]


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def _redact(text: str) -> str:
    """Remove common secret-bearing values before local persistence/reporting."""
    patterns = (
        (r"(?im)^(authorization|proxy-authorization)\s*:\s*.*$", r"\1: [REDACTED]"),
        (r"(?im)^(cookie|set-cookie)\s*:\s*.*$", r"\1: [REDACTED]"),
        (r"(?i)\b(password|passwd|token|secret|api[_-]?key)\s*([=:])\s*([^\s,;]+)", r"\1\2[REDACTED]"),
    )
    result = text
    for pattern, replacement in patterns:
        result = re.sub(pattern, replacement, result)
    return result


def _bounded_text(value: str, maximum: int = MAX_OUTPUT_BYTES) -> str:
    encoded = value.encode("utf-8", errors="replace")
    if len(encoded) <= maximum:
        return value
    clipped = encoded[:maximum].decode("utf-8", errors="ignore")
    return clipped + "\n[SF: output truncated at configured safety limit]"


def _default_process_runner(
    argv: Sequence[str], timeout: float
) -> subprocess.CompletedProcess[str]:
    """Run a prebuilt argument vector; shell execution is intentionally impossible."""
    return subprocess.run(
        list(argv),
        shell=False,
        check=False,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        env={
            "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "LC_ALL": "C",
            "LANG": "C",
        },
        close_fds=True,
    )


def _interpret_success(check_id: str, output: str) -> str:
    """Summarise a successful tool response without turning it into a risk verdict."""
    try:
        if check_id == "network.interfaces":
            rows = json.loads(output)
            if not isinstance(rows, list):
                return "خرج ip address ليس قائمة JSON؛ يلزم مراجعة الخرج الخام."
            names = []
            addresses = []
            for row in rows:
                if not isinstance(row, dict):
                    continue
                name = str(row.get("ifname") or "واجهة غير مسماة")
                state = str(row.get("operstate") or "UNKNOWN")
                names.append(f"{name} ({state})")
                for item in row.get("addr_info", [])[:64]:
                    if isinstance(item, dict) and item.get("local"):
                        addresses.append(str(item["local"]))
            return (
                f"قرأ النظام {len(names)} واجهة: {'، '.join(names) or 'لا توجد واجهات في الخرج'}. "
                f"العناوين التي أعادها النظام: {'، '.join(addresses) or 'لم تُعد عناوين'}. "
                "حالة الواجهة وحدها لا تثبت أن المضيف قابل للوصول."
            )
        if check_id == "network.route-target":
            match = re.search(r"\bdev\s+([A-Za-z0-9_.:-]{1,32})", output)
            source = re.search(r"\bsrc\s+([^\s]+)", output)
            via = re.search(r"\bvia\s+([^\s]+)", output)
            if not match:
                return (
                    "ip route get لم يُعد واجهة خروج واضحة. أوقف SF الفحص الشبكي؛ "
                    "راجع جدول التوجيه والسياسات المحلية يدوياً."
                )
            return (
                f"المسار المحلي للهدف اختار الواجهة {match.group(1)}، "
                f"وعنوان المصدر {source.group(1) if source else 'غير محدد'}، "
                f"والقفزة التالية {via.group(1) if via else 'اتصال مباشر/غير محددة'}. "
                "هذا استعلام محلي لجدول التوجيه ولا يرسل حزم اختبار إلى الهدف."
            )
        if check_id == "network.routes":
            rows = json.loads(output)
            if not isinstance(rows, list):
                return "خرج جدول المسارات ليس قائمة JSON."
            defaults = [
                row for row in rows
                if isinstance(row, dict) and row.get("dst", "default") == "default"
            ]
            if defaults:
                values = [
                    f"gateway={row.get('gateway') or 'غير محددة'}, interface={row.get('dev') or 'غير محددة'}"
                    for row in defaults
                ]
                return (
                    f"قرأ النظام {len(rows)} مساراً، منها مسار افتراضي: {'؛ '.join(values)}. "
                    "هذه بيانات التوجيه المحلي المرصودة وليست استنتاجاً من عنوان IP."
                )
            return (
                f"قرأ النظام {len(rows)} مساراً ولم يعرض مساراً افتراضياً. "
                "قد يكون الجهاز معزولاً أو يستخدم جدول توجيه آخر؛ لا تفترض بوابة."
            )
        if check_id == "network.neighbors":
            rows = json.loads(output)
            if not isinstance(rows, list):
                return "خرج جدول الجوار ليس قائمة JSON."
            states: dict[str, int] = {}
            for row in rows:
                if isinstance(row, dict):
                    state = row.get("state", "unknown")
                    states[str(state)] = states.get(str(state), 0) + 1
            if not rows:
                return (
                    "جدول الجوار المحلي فارغ وقت القراءة. هذه نتيجة غير حاسمة؛ "
                    "قد توجد أجهزة لم يتواصل معها هذا الجهاز مؤخراً."
                )
            summary = "، ".join(f"{key}: {value}" for key, value in sorted(states.items()))
            return (
                f"قرأ النظام {len(rows)} سجلاً في ذاكرة ARP/NDP. توزيع الحالات: {summary}. "
                "السجلات قد تكون قديمة ولا تمثل جرداً كاملاً للشبكة."
            )
        if check_id == "network.listeners":
            rows = output.splitlines()
            tcp = sum(1 for line in rows if line.lstrip().lower().startswith("tcp"))
            udp = sum(1 for line in rows if line.lstrip().lower().startswith("udp"))
            if not rows:
                return (
                    "لم يُعد ss مقابس استماع مطابقة وقت الجمع. "
                    "هذا لا يثبت خلو الجهاز من الخدمات أو المنافذ الأخرى."
                )
            return (
                f"قرأ ss {len(rows)} سطراً: {tcp} TCP و{udp} UDP. "
                "هذه مقابس محلية على جهاز التقييم، وليست منافذ أجهزة الشبكة الأخرى."
            )
        if check_id == "discovery.nmap-ping" or check_id.startswith("services.nmap-"):
            root = ET.fromstring(output)
            if root.tag != "nmaprun":
                return "اكتمل Nmap لكن جذر XML غير معروف؛ لا تُعتمد النتائج قبل مراجعة الخرج."
            tool_version = root.get("version") or "غير مذكور"
            hosts = root.findall("./host")
            up_hosts = [
                item for item in hosts
                if (item.find("./status") is not None)
                and item.find("./status").get("state") == "up"
            ]
            if check_id == "discovery.nmap-ping":
                addresses = []
                for host in up_hosts:
                    for node in host.findall("./address"):
                        if node.get("addrtype") in {"ipv4", "ipv6"}:
                            addresses.append(node.get("addr", ""))
                return (
                    f"اكتمل اكتشاف Nmap {tool_version} وأعاد {len(up_hosts)} مضيفاً بحالة up "
                    f"من {len(hosts)} سجل مضيف. العناوين المرصودة: "
                    f"{'، '.join(addresses) or 'غير متاحة'}. "
                    "عدم الاستجابة لا يثبت غياب الجهاز."
                )
            open_ports = []
            for host in up_hosts:
                address = next(
                    (node.get("addr") for node in host.findall("./address")
                     if node.get("addrtype") in {"ipv4", "ipv6"}),
                    "هدف غير محدد",
                )
                for port_node in host.findall("./ports/port"):
                    state_node = port_node.find("./state")
                    if state_node is None or state_node.get("state") != "open":
                        continue
                    service_node = port_node.find("./service")
                    service = service_node.get("name", "unknown") if service_node is not None else "unknown"
                    product = service_node.get("product", "") if service_node is not None else ""
                    version = service_node.get("version", "") if service_node is not None else ""
                    open_ports.append(
                        f"{address}:{port_node.get('portid')}/{port_node.get('protocol')} "
                        f"{service} {product} {version}".strip()
                    )
            return (
                f"أعاد Nmap {tool_version} {len(up_hosts)} مضيفين بحالة up ووجد {len(open_ports)} "
                f"منفذاً مفتوحاً ضمن ملف المنافذ المحدد. "
                f"الخدمات المرصودة: {'؛ '.join(open_ports) or 'لم تظهر منافذ مفتوحة في هذا الملف'}. "
                "النتيجة محدودة بالمنافذ والطريقة والوقت المسجل في هذا الفحص."
            )
        if check_id == "service.ssh-banner":
            banner = next(
                (line.strip() for line in output.splitlines()
                 if line.strip().startswith(("SSH-2.0-", "SSH-1.99-"))),
                None,
            )
            if banner:
                return (
                    f"أعلن الخادم عن تعريف SSH: {banner}. "
                    "هذا Banner مرصود فقط، ولا يثبت إصدار الحزمة المثبتة أو انطباق CVE."
                )
            return (
                "اكتمل اتصال TCP على مستوى الأمر لكن لم يظهر سطر SSH identification قابل للتحليل. "
                "قد يكون Banner معطلاً أو متأخراً؛ النتيجة غير حاسمة."
            )
        if check_id in {"service.ftp-banner", "service.smtp-banner"}:
            banner = next(
                (line.strip() for line in output.splitlines() if line.strip()),
                None,
            )
            service_label = "FTP" if check_id == "service.ftp-banner" else "SMTP"
            if banner and banner.startswith("220"):
                return (
                    f"استقبل SF رسالة ترحيب {service_label}: {banner[:300]}. "
                    "سطر الترحيب دليل تعريف أولي وليس حكماً على أمان الخدمة."
                )
            if banner:
                return (
                    f"أعاد المنفذ نصاً أولياً لكنه لا يبدأ برمز الترحيب المتوقع 220: {banner[:300]}. "
                    "تحقق من تعريف الخدمة قبل أي استنتاج."
                )
            return (
                f"اكتمل اتصال TCP تقنياً دون استقبال رسالة ترحيب {service_label} قابلة للتحليل. "
                "النتيجة غير حاسمة."
            )
        if check_id == "service.dns-query":
            match = re.search(r"\bstatus:\s*([A-Z]+)", output)
            if not match:
                return (
                    "اكتمل dig تقنياً لكن لم يُستخرج رمز استجابة DNS من الخرج. "
                    "راجع stdout وstderr؛ لا تعتبره نجاحاً وظيفياً."
                )
            dns_status = match.group(1)
            explanation = {
                "NOERROR": "أعاد خادم DNS استجابة NOERROR؛ افحص ANSWER SECTION وعدد السجلات.",
                "REFUSED": "رفض الخادم الاستعلام وفق سياسته؛ قد يكون ذلك صحيحاً لخادم سلطوي.",
                "SERVFAIL": "تعذر على خادم DNS إكمال الاستعلام؛ راجع إعدادات upstream وسجلات الخادم.",
                "NXDOMAIN": "أفاد الخادم أن الاسم المطلوب غير موجود؛ الخدمة استجابت لكن الاسم غير موجود.",
            }.get(dns_status, "أعاد الخادم حالة DNS تحتاج إلى تفسير وفق وظيفته وسياسة مالكه.")
            return (
                f"حالة استجابة DNS: {dns_status}. {explanation} "
                "هذا استعلام واحد ولا يتضمن Zone Transfer أو تعداد سجلات."
            )
        if check_id in {"service.http-head", "service.https-head"}:
            match = re.search(r"SF_HTTP_STATUS:(\d{3})", output)
            remote = re.search(r"SF_REMOTE_IP:([^\s]+)", output)
            if not match:
                return (
                    "أكمل curl الأمر دون استخراج رمز HTTP. راجع stdout وstderr لمعرفة "
                    "ما إذا كان الخادم قد أعاد استجابة قابلة للتفسير."
                )
            status = int(match.group(1))
            explanation = (
                "استجابة ناجحة على مستوى HTTP."
                if 200 <= status < 300 else
                "استجابة تحويل؛ لم يتبع SF التحويل."
                if 300 <= status < 400 else
                "استجابة تتطلب تفسير سياسة الوصول أو المورد؛ لا تثبت ثغرة."
                if 400 <= status < 500 else
                "الخادم أعاد خطأ من فئة 5xx؛ يلزم فهم سياق التطبيق."
                if 500 <= status < 600 else
                "لم يُعد الخادم رمز HTTP تقليدياً قابلاً للتصنيف."
            )
            return (
                f"رمز HTTP: {status}. {explanation} "
                f"عنوان الطرف البعيد: {remote.group(1) if remote else 'غير متاح'}. "
                "تم طلب الترويسات فقط ولم يُحمّل جسم الصفحة."
            )
    except (ValueError, TypeError, ET.ParseError, json.JSONDecodeError) as exc:
        return f"نجح الأمر تقنياً لكن تعذر تفسير خرج الفحص آلياً: {exc}. راجع الخرج الخام."
    return "اكتمل الأمر تقنياً؛ راجع الخرج الخام وتفسيره ضمن سياق الأصل والخدمة."


class CommandExecutor:
    """Execute only named local checks or two bounded, authorized Nmap profiles."""

    def __init__(
        self,
        store: SFStore,
        session_id: str,
        *,
        scope: ScopePolicy | None = None,
        authorization_confirmed: bool = False,
        process_runner: ProcessRunner = _default_process_runner,
    ) -> None:
        self.store = store
        self.session_id = session_id
        self.scope = scope
        self.authorization_confirmed = authorization_confirmed is True
        self.process_runner = process_runner

    def run_local(self, check_id: str) -> ExecutionResult:
        spec = LOCAL_CHECKS.get(check_id)
        if spec is None:
            raise ValueError("معرّف الفحص المحلي غير موجود في القائمة المسموحة")
        executable = shutil.which(spec["program"])
        argv = (executable or spec["program"], *spec["arguments"])
        return self._execute(
            check_id=check_id,
            phase_id=spec["phase_id"],
            title=spec["title"],
            argv=argv,
            target=None,
            timeout=DEFAULT_LOCAL_TIMEOUT,
            purpose=spec["purpose"],
            expected=tuple(spec["expected"]),
            success_next=spec["success_next"],
            failure_next=spec["failure_next"],
            metadata={"execution_class": "local-read-only"},
        )

    def run_route_lookup(self, target: str) -> ExecutionResult:
        """Resolve the kernel-selected egress interface for one authorised IP."""
        self._require_authorized_target(target)
        executable = shutil.which("ip")
        argv = (executable or "ip", "route", "get", target)
        return self._execute(
            check_id="network.route-target",
            phase_id="p2",
            title=f"تحديد المسار المحلي إلى {target}",
            argv=argv,
            target=target,
            timeout=DEFAULT_LOCAL_TIMEOUT,
            purpose=(
                "استعلام محلي لجدول التوجيه لتحديد واجهة الخروج وعنوان المصدر نحو الهدف. "
                "الأمر لا يرسل حزم اكتشاف أو اتصال إلى الهدف."
            ),
            expected=(
                "A route record containing the selected egress device and usually a source IP.",
                "No selected device means the network check must stop before packet transmission.",
            ),
            success_next="استخدم الواجهة التي اختارها kernel في الفحص المحدود، وسجّلها ضمن مصدر النتيجة.",
            failure_next="راجع جدول التوجيه والواجهات وقواعد VPN/policy routing؛ لا تخمّن واجهة ولا تتابع الفحص.",
            metadata={"execution_class": "local-route-resolution"},
        )

    def _resolve_egress_interface(self, target: str) -> tuple[str, str | None, int]:
        route = self.run_route_lookup(target)
        if route.status != "success":
            raise RuntimeError(
                f"تعذر تحديد واجهة الخروج للهدف {target}: {route.interpretation} {route.stderr}".strip()
            )
        device = re.search(r"\bdev\s+([A-Za-z0-9_.:-]{1,32})", route.stdout)
        source = re.search(r"\bsrc\s+([^\s]+)", route.stdout)
        if not device:
            raise RuntimeError(
                f"لم يُعد جدول التوجيه واجهة خروج واضحة للهدف {target}؛ أُوقف الفحص قبل الإرسال."
            )
        if source:
            try:
                ipaddress.ip_address(source.group(1))
            except ValueError:
                source = None
        return device.group(1), source.group(1) if source else None, route.run_id

    def run_host_discovery(self, network: str) -> ExecutionResult:
        self._require_authorized_network(network)
        requested = ipaddress.ip_network(network, strict=True)
        first_host = next(requested.hosts(), None)
        if first_host is None:
            raise ValueError("لا يحتوي نطاق الاكتشاف على عنوان مضيف قابل للاستخدام")
        interface, source_ip, route_run_id = self._resolve_egress_interface(str(first_host))
        executable = shutil.which("nmap")
        argv = (
            executable or "nmap",
            "-e", interface,
            "-sn",
            "-T2",
            "--max-retries", "1",
            "--host-timeout", "45s",
            "--max-rate", "20",
            "-oX", "-",
            network,
        )
        return self._execute(
            check_id="discovery.nmap-ping",
            phase_id="p3",
            title="اكتشاف المضيفين ضمن النطاق المعتمد",
            argv=argv,
            target=network,
            timeout=90.0,
            purpose=(
                "تحقق محدود من استجابة المضيفين داخل CIDR المعتمد باستخدام اكتشاف Nmap "
                "الافتراضي فقط؛ لا يستخدم قوائم كلمات أو سكربتات أو محاولات دخول."
            ),
            expected=(
                "XML document with host status records.",
                "A completed scan with zero hosts is not proof that no devices exist; "
                "firewalls and host discovery policy can suppress responses.",
            ),
            success_next=(
                "راجع الأجهزة المكتشفة ومصادرها، ثم أعد التحقق من كل عنوان قبل اختياره."
            ),
            failure_next=(
                "تحقق من تثبيت Nmap والاتصال المحلي وقواعد الشبكة. لا توسّع النطاق "
                "ولا ترفع معدل الفحص تلقائياً."
            ),
            metadata={
                "execution_class": "authorized-bounded-discovery",
                "profile": "host-discovery",
                "max_hosts": 256,
                "egress_interface": interface,
                "source_ip": source_ip,
                "route_lookup_run_id": route_run_id,
            },
        )

    def run_tcp_service_scan(
        self, target: str, *, profile: str = "quick"
    ) -> ExecutionResult:
        profiles = {
            "quick": {"ports": 20, "timeout": 90.0},
            "standard": {"ports": 100, "timeout": 180.0},
        }
        selected = profiles.get(profile)
        if selected is None:
            raise ValueError("ملف الفحص غير معروف؛ الخيارات المتاحة quick أو standard")
        self._require_authorized_target(target)
        interface, source_ip, route_run_id = self._resolve_egress_interface(target)
        executable = shutil.which("nmap")
        argv = (
            executable or "nmap",
            "-e", interface,
            "-sT",
            "-sV",
            "--version-light",
            "--top-ports", str(selected["ports"]),
            "-T2",
            "--max-retries", "1",
            "--host-timeout", "90s",
            "--max-rate", "20",
            "-oX", "-",
            target,
        )
        return self._execute(
            check_id=f"services.nmap-{profile}",
            phase_id="p5",
            title=f"تحديد خدمات TCP ({profile})",
            argv=argv,
            target=target,
            timeout=selected["timeout"],
            purpose=(
                "فحص TCP من نوع connect لعدد محدود من المنافذ الشائعة مع تعريف خدمة خفيف. "
                "لا يشغّل NSE أو UDP أو فحص كلمات مرور أو استغلال."
            ),
            expected=(
                "XML containing port states and service fingerprints when responders expose them.",
                "No open ports is an observation limited to this profile, target, and scan time.",
            ),
            success_next=(
                "راجع كل خدمة وإصدار كما اكتُشفا، ثم نفّذ فحوص تحقق منخفضة الأثر خاصة بالبروتوكول."
            ),
            failure_next=(
                "تحقق من النطاق والاتصال وتوفر Nmap والمهلة. سجّل النتيجة غير المكتملة "
                "ولا تعتبرها دليلاً على غياب الخدمات."
            ),
            metadata={
                "execution_class": "authorized-bounded-service-identification",
                "profile": profile,
                "top_ports": selected["ports"],
                "egress_interface": interface,
                "source_ip": source_ip,
                "route_lookup_run_id": route_run_id,
            },
        )

    @staticmethod
    def _is_active_private_unicast(value: str) -> bool:
        """Limit active targets to RFC1918 IPv4 and IPv6 ULA only."""
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            return False
        if address.is_loopback or address.is_link_local or address.is_multicast:
            return False
        if isinstance(address, ipaddress.IPv4Address):
            return any(
                address in ipaddress.ip_network(network)
                for network in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
            )
        return address in ipaddress.ip_network("fc00::/7")

    def run_http_head_check(
        self, target: str, port: int, *, scheme: str = "http"
    ) -> ExecutionResult:
        """Request headers only from an already-observed open TCP service."""
        self._require_authorized_target(target)
        if scheme not in {"http", "https"}:
            raise ValueError("نوع HTTP غير مدعوم؛ اختر http أو https")
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise ValueError("منفذ الخدمة غير صالح")

        http_names = (
            {"http", "http-alt", "http-proxy"}
            if scheme == "http" else {"https", "ssl/http"}
        )
        observed = [
            item for item in self.store.list_services(self.session_id)
            if item.get("ip") == target
            and item.get("protocol") == "tcp"
            and item.get("port") == port
            and item.get("state") == "open"
            and item.get("source_type") == "authorized-scan"
            and str(item.get("name") or "").strip().lower() in http_names
        ]
        if not observed:
            raise PermissionError(
                "لا يمكن التحقق من الخدمة: المنفذ TCP لم يُرصد مفتوحاً لهذا الهدف في هذه الجلسة."
            )
        interface, source_ip, route_run_id = self._resolve_egress_interface(target)

        address = ipaddress.ip_address(target)
        host = f"[{address.compressed}]" if address.version == 6 else address.compressed
        url = f"{scheme}://{host}:{port}/"
        executable = shutil.which("curl")
        argv = (
            executable or "curl",
            "--head",
            "--silent",
            "--show-error",
            "--noproxy", "*",
            "--interface", source_ip or interface,
            "--connect-timeout", "4",
            "--max-time", "8",
            "--max-redirs", "0",
            "--proto", "=http,https",
            "--write-out", "\\nSF_HTTP_STATUS:%{http_code}\\nSF_REMOTE_IP:%{remote_ip}\\n",
            "--url", url,
        )
        return self._execute(
            check_id=f"service.{scheme}-head",
            phase_id="p6",
            title=f"قراءة ترويسات {scheme.upper()} دون جسم الاستجابة",
            argv=argv,
            target=f"{target}:{port}",
            timeout=10.0,
            purpose=(
                "إرسال طلب HEAD واحد إلى خدمة HTTP المرصودة لقراءة رمز الحالة والترويسات فقط. "
                "لا يرسل بيانات اعتماد، ولا يتبع التحويلات، ولا يحمّل جسم الصفحة."
            ),
            expected=(
                "HTTP response headers plus SF_HTTP_STATUS and SF_REMOTE_IP markers.",
                "A 401/403/404/5xx response is an HTTP observation, not proof of a vulnerability.",
                "For HTTPS, certificate validation remains enabled; certificate failures are not bypassed.",
            ),
            success_next=(
                "فسّر رمز HTTP والترويسات كدليل إعداد. تحقق من HSTS وX-Content-Type-Options "
                "وContent-Security-Policy وServer header ضمن سياق التطبيق، ولا تستنتج ثغرة من غياب ترويسة واحدة."
            ),
            failure_next=(
                "ميّز بين رفض الاتصال والمهلة وخطأ DNS/TLS. في HTTPS تحقق من اسم الشهادة "
                "وصلاحيتها وسلسلة الثقة ووقت النظام؛ لا تعطل التحقق من الشهادة لتجاوز الفشل."
            ),
            metadata={
                "execution_class": "authorized-nondestructive-protocol-check",
                "method": "HTTP HEAD",
                "scheme": scheme,
                "port": port,
                "response_body_downloaded": False,
                "redirects_followed": False,
                "egress_interface": interface,
                "source_ip": source_ip,
                "route_lookup_run_id": route_run_id,
            },
        )

    def run_service_metadata_check(
        self, target: str, port: int, *, service_kind: str
    ) -> ExecutionResult:
        """Run one bounded, read-only protocol check for an observed open service."""
        self._require_authorized_target(target)
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise ValueError("منفذ الخدمة غير صالح")

        supported = {
            "ssh": {
                "names": {"ssh"},
                "check_id": "service.ssh-banner",
                "title": "قراءة تعريف SSH الأولي",
                "purpose": (
                    "اتصال TCP واحد لقراءة سطر SSH identification فقط. "
                    "لا تُرسل بيانات اعتماد أو أوامر SSH."
                ),
                "expected": (
                    "A server identification line beginning with SSH-2.0- or SSH-1.99- when disclosed.",
                    "No banner is inconclusive; it is not evidence that SSH is secure or absent.",
                ),
                "success_next": (
                    "سجّل Banner كدليل أولي فقط، ثم قارنه مع مخزون المورّد أو خط أساس المالك. "
                    "لا تستخدمه وحده لإثبات إصدار حزمة أو CVE."
                ),
                "failure_next": (
                    "راجع حالة المنفذ والمسار والواجهة. إذا لم تدعم nc خيار -s فلا تحذف ربط المصدر؛ "
                    "اترك التحقق غير منفذ أو استخدم أداة تمت مراجعتها."
                ),
                "timeout": 8.0,
            },
            "ftp": {
                "names": {"ftp"},
                "check_id": "service.ftp-banner",
                "title": "قراءة رسالة ترحيب FTP",
                "purpose": (
                    "اتصال TCP واحد لقراءة رسالة ترحيب FTP الأولية فقط. "
                    "لا يرسل USER أو PASS أو أوامر تغيير."
                ),
                "expected": (
                    "An FTP greeting line commonly begins with 220.",
                    "A TCP connection without a greeting is an inconclusive protocol observation.",
                ),
                "success_next": (
                    "احفظ Banner كما ورد. راجع مع مالك الخدمة سياسة تعطيل FTP غير المشفر أو اعتماد "
                    "نقل مشفر مناسب؛ لا تحاول تسجيل الدخول."
                ),
                "failure_next": (
                    "ميّز بين رفض الاتصال والمهلة وعدم ظهور Banner. راجع الخدمة والمسار ثم أعد الفحص المحدود إن لزم."
                ),
                "timeout": 8.0,
            },
            "smtp": {
                "names": {"smtp"},
                "check_id": "service.smtp-banner",
                "title": "قراءة رسالة ترحيب SMTP",
                "purpose": (
                    "اتصال TCP واحد لقراءة رسالة الترحيب SMTP فقط. "
                    "لا يرسل EHLO أو رسالة بريد أو بيانات اعتماد."
                ),
                "expected": (
                    "An SMTP greeting line commonly begins with 220.",
                    "A 421 greeting may indicate temporary service unavailability.",
                ),
                "success_next": (
                    "سجّل Banner كما ورد. قارن متطلبات TLS وسياسة الإرسال مع مالك الخدمة؛ "
                    "لا ترسل رسائل اختبار ولا بيانات اعتماد."
                ),
                "failure_next": (
                    "راجع حالة المنفذ والواجهة والمسار. غياب Banner لا يثبت وجود مشكلة أمنية."
                ),
                "timeout": 8.0,
            },
            "dns": {
                "names": {"domain", "dns"},
                "check_id": "service.dns-query",
                "title": "استعلام DNS واحد عبر TCP",
                "purpose": (
                    "سؤال DNS قياسي واحد عن A لـ example.com عبر TCP. "
                    "لا ينفذ AXFR أو تعداد نطاق أو اختبار تضخيم."
                ),
                "expected": (
                    "A DNS response header with a status such as NOERROR, REFUSED, SERVFAIL or NXDOMAIN.",
                    "REFUSED can be correct for an authoritative-only resolver.",
                ),
                "success_next": (
                    "فسّر رمز الاستجابة وفق وظيفة الخادم. NOERROR وREFUSED وSERVFAIL وNXDOMAIN "
                    "حالات مختلفة ولا تُدمج في حكم أمني واحد."
                ),
                "failure_next": (
                    "راجع دعم TCP/53 وقواعد الوصول والمسار. لا تستبدل الفشل بطلب Zone Transfer أو استعلامات كثيفة."
                ),
                "timeout": 8.0,
            },
        }
        spec = supported.get(service_kind)
        if spec is None:
            raise ValueError("نوع التحقق البروتوكولي غير مدعوم")
        observed = [
            item for item in self.store.list_services(self.session_id)
            if item.get("ip") == target
            and item.get("protocol") == "tcp"
            and item.get("port") == port
            and item.get("state") == "open"
            and item.get("source_type") == "authorized-scan"
            and str(item.get("name") or "").strip().lower() in spec["names"]
        ]
        if not observed:
            raise PermissionError(
                "رُفض التحقق: لم تُرصد خدمة مفتوحة من فحص مصرح وباسم البروتوكول المطلوب في هذه الجلسة."
            )

        interface, source_ip, route_run_id = self._resolve_egress_interface(target)
        if not source_ip:
            raise RuntimeError(
                f"لم يحدد جدول التوجيه عنوان مصدر للواجهة {interface}؛ أُوقف الاتصال قبل الإرسال."
            )
        executable_name = "dig" if service_kind == "dns" else "nc"
        executable = shutil.which(executable_name)
        if service_kind == "dns":
            argv = (
                executable or "dig",
                "-b", source_ip,
                "+tcp", "+time=2", "+tries=1",
                f"@{target}", "-p", str(port), "example.com", "A",
            )
        else:
            argv = (
                executable or "nc",
                "-nv", "-w", "5", "-s", source_ip,
                target, str(port),
            )

        return self._execute(
            check_id=spec["check_id"],
            phase_id="p6",
            title=spec["title"],
            argv=argv,
            target=f"{target}:{port}",
            timeout=spec["timeout"],
            purpose=spec["purpose"],
            expected=spec["expected"],
            success_next=spec["success_next"],
            failure_next=spec["failure_next"],
            metadata={
                "execution_class": "authorized-nondestructive-protocol-check",
                "method": service_kind,
                "port": port,
                "egress_interface": interface,
                "source_ip": source_ip,
                "route_lookup_run_id": route_run_id,
                "single_check": True,
                "credentials_sent": False,
            },
        )

    def _require_authorized_target(self, target: str) -> None:
        if not self.authorization_confirmed:
            raise PermissionError("يلزم تأكيد ملكية الشبكة أو وجود تفويض صريح قبل أي فحص شبكي")
        if self.scope is None:
            raise PermissionError("لا توجد سياسة نطاق معتمدة في الجلسة")
        check = self.scope.authorize_target(target)
        if not check.allowed:
            raise PermissionError(f"رفض النطاق: {check.reason}")
        if not self._is_active_private_unicast(target):
            raise PermissionError(
                "يقتصر الفحص النشط حالياً على عناوين RFC1918 وIPv6 ULA؛ "
                "عناوين loopback وlink-local تحتاج مساراً مستقلاً محدد الواجهة."
            )

    def _require_authorized_network(self, network: str) -> None:
        if not self.authorization_confirmed:
            raise PermissionError("يلزم تأكيد ملكية الشبكة أو وجود تفويض صريح قبل أي فحص شبكي")
        if self.scope is None:
            raise PermissionError("لا توجد سياسة نطاق معتمدة في الجلسة")
        check = self.scope.authorize_network(network)
        if not check.allowed:
            raise PermissionError(f"رفض النطاق: {check.reason}")
        requested = ipaddress.ip_network(network, strict=True)
        if not self._is_active_private_unicast(str(requested.network_address)) or not self._is_active_private_unicast(str(requested.broadcast_address)):
            raise PermissionError(
                "يقتصر اكتشاف المضيفين حالياً على شبكات RFC1918 وIPv6 ULA؛ "
                "شبكات loopback وlink-local غير مدعومة في الاكتشاف النشط."
            )

    def _execute(
        self,
        *,
        check_id: str,
        phase_id: str,
        title: str,
        argv: Sequence[str],
        target: str | None,
        timeout: float,
        purpose: str,
        expected: tuple[str, ...],
        success_next: str,
        failure_next: str,
        metadata: dict[str, Any],
    ) -> ExecutionResult:
        if timeout <= 0 or timeout > MAX_NETWORK_TIMEOUT:
            raise ValueError("مهلة التنفيذ خارج الحدود المسموحة")
        session = self.store.get_session(self.session_id)
        if session is None or session.get("status") != "open":
            raise StoreError("لا يمكن تنفيذ فحص في جلسة غير موجودة أو مغلقة")

        started_at = _utc_now()
        start_clock = time.monotonic()
        safe_argv = tuple(str(part) for part in argv)
        command = shlex.join(safe_argv)
        run_id = self.store.start_command_run(
            self.session_id,
            phase_id=phase_id,
            check_id=check_id,
            title=title,
            target=target,
            argv=list(safe_argv),
            started_at=started_at,
            timeout_seconds=timeout,
            purpose=purpose,
            expected=list(expected),
            metadata=metadata,
        )

        raw_stdout = ""
        raw_stderr = ""
        return_code: int | None = None
        status = "failed"
        error: str | None = None
        try:
            completed = self.process_runner(safe_argv, timeout)
            raw_stdout = completed.stdout or ""
            raw_stderr = completed.stderr or ""
            return_code = int(completed.returncode)
            status = "success" if return_code == 0 else "failed"
        except subprocess.TimeoutExpired as exc:
            raw_stdout = exc.stdout.decode("utf-8", "replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
            raw_stderr = exc.stderr.decode("utf-8", "replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
            status = "timeout"
            error = f"انتهى وقت التنفيذ المحدد ({timeout:g} ثانية)."
        except FileNotFoundError as exc:
            raw_stderr = str(exc)
            status = "failed"
            error = "الأداة المطلوبة غير مثبتة أو غير موجودة في PATH."
        except OSError as exc:
            raw_stderr = str(exc)
            status = "failed"
            error = f"تعذر تشغيل الأمر: {exc}"

        elapsed_ms = int((time.monotonic() - start_clock) * 1000)
        finished_at = _utc_now()
        redacted_stdout = _bounded_text(_redact(raw_stdout))
        redacted_stderr = _bounded_text(_redact(raw_stderr))
        digest = hashlib.sha256(
            (raw_stdout + "\0" + raw_stderr).encode("utf-8", errors="replace")
        ).hexdigest()

        if status == "success":
            interpretation = (
                "اكتمل تنفيذ الأمر بنجاح على مستوى العملية (exit code 0). "
                + _interpret_success(check_id, redacted_stdout)
                + " نجاح الأمر لا يعني أن الهدف آمن أو أن الاختبار غطى كل الحالات."
            )
            next_step = success_next
        elif status == "timeout":
            interpretation = (
                (error or "انتهت مهلة التنفيذ.")
                + " النتيجة غير مكتملة ولا تُفسر كنجاح أو فشل أمني."
            )
            next_step = failure_next
        else:
            interpretation = error or (
                f"انتهت العملية برمز خروج {return_code}; راجع stderr وسياق التنفيذ."
            )
            next_step = failure_next

        if error and error not in redacted_stderr:
            redacted_stderr = (redacted_stderr + "\n" + error).strip()
            redacted_stderr = _bounded_text(redacted_stderr)

        self.store.finish_command_run(
            run_id,
            status=status,
            finished_at=finished_at,
            duration_ms=elapsed_ms,
            return_code=return_code,
            stdout=redacted_stdout,
            stderr=redacted_stderr,
            output_sha256=digest,
            interpretation=interpretation,
            next_step=next_step,
        )
        return ExecutionResult(
            run_id=run_id,
            check_id=check_id,
            phase_id=phase_id,
            status=status,
            executed=True,
            command=command,
            argv=safe_argv,
            started_at=started_at,
            finished_at=finished_at,
            duration_ms=elapsed_ms,
            return_code=return_code,
            stdout=redacted_stdout,
            stderr=redacted_stderr,
            purpose=purpose,
            expected=expected,
            interpretation=interpretation,
            next_step=next_step,
            output_sha256=digest,
        )


def local_check_ids() -> tuple[str, ...]:
    """Return check IDs exposed by this module; callers cannot supply shell text."""
    return tuple(LOCAL_CHECKS)
