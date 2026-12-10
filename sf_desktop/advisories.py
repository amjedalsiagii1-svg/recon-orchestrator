"""Conservative CPE-to-advisory correlation using official public references.

Only exact CPE 2.3 names observed in an authorized service inventory are queried.
The output is always a review candidate, never an assertion that a host is
vulnerable: NVD applicability expressions may include additional conditions.
No exploit or active target request is performed here.
"""
from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone
from typing import Any, Callable
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen


NVD_CVE_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CISA_KEV_FEED = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_SOURCE = "NVD CVE API 2.0"
CISA_SOURCE = "CISA Known Exploited Vulnerabilities Catalog"
MAX_NVD_RESPONSE_BYTES = 8 * 1024 * 1024
MAX_KEV_RESPONSE_BYTES = 12 * 1024 * 1024
MAX_CVE_RESULTS = 100
CVE_RE = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,19}$", re.IGNORECASE)


class AdvisoryLookupError(RuntimeError):
    """Raised when an official advisory source cannot be safely queried."""


def _split_cpe23(value: str) -> list[str]:
    """Split colon-separated CPE fields while respecting backslash escapes."""
    fields: list[str] = []
    current: list[str] = []
    slash_count = 0
    for char in value:
        if char == ":" and slash_count % 2 == 0:
            fields.append("".join(current))
            current = []
            slash_count = 0
            continue
        current.append(char)
        if char == "\\":
            slash_count += 1
        else:
            slash_count = 0
    fields.append("".join(current))
    return fields


def validate_exact_cpe23(value: str) -> str:
    """Accept only concrete CPE 2.3 application/hardware/OS identities.

    Wildcards, CPE 2.2 URIs, missing versions and malformed component counts
    are rejected rather than converted through approximate product-name logic.
    """
    if not isinstance(value, str):
        raise ValueError("قيمة CPE يجب أن تكون نصاً")
    clean = value.strip()
    if len(clean) > 500 or any(ord(char) < 32 for char in clean):
        raise ValueError("قيمة CPE تجاوزت الحد أو تحتوي محارف تحكم")
    fields = _split_cpe23(clean)
    if len(fields) != 13 or fields[0] != "cpe" or fields[1] != "2.3":
        raise ValueError("يلزم اسم CPE بصيغة 2.3 كاملة؛ لن تُحوّل الصيغ القديمة تقريبياً")
    if fields[2] not in {"a", "h", "o"}:
        raise ValueError("جزء CPE غير مدعوم")
    if any(not field for field in fields):
        raise ValueError("يحتوي CPE على مكوّن فارغ")
    if fields[3] in {"*", "-"} or fields[4] in {"*", "-"}:
        raise ValueError("يلزم تحديد vendor وproduct في CPE")
    if fields[5] in {"*", "-"}:
        raise ValueError("يلزم إصدار محدد في CPE؛ لا يمكن مطابقة إصدار مجهول")
    return clean


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _fetch_url(
    url: str,
    headers: dict[str, str],
    *,
    timeout: float = 20.0,
    maximum_bytes: int,
) -> bytes:
    request = Request(url, headers=headers, method="GET")
    try:
        with urlopen(request, timeout=timeout) as response:
            status = getattr(response, "status", 200)
            if status != 200:
                raise AdvisoryLookupError(f"مرجع المراجعة أعاد HTTP {status}")
            raw = response.read(maximum_bytes + 1)
    except HTTPError as exc:
        if exc.code in {403, 429}:
            raise AdvisoryLookupError(
                "رفض مرجع NVD الطلب أو فرض مهلة استخدام. انتظر قبل إعادة المحاولة "
                "أو اضبط NVD_API_KEY في بيئتك؛ لا تغيّر حدود المعدل."
            ) from exc
        raise AdvisoryLookupError(f"فشل الاتصال بمرجع المراجعة: HTTP {exc.code}") from exc
    except URLError as exc:
        raise AdvisoryLookupError(f"تعذر الاتصال بمرجع المراجعة: {exc.reason}") from exc
    except TimeoutError as exc:
        raise AdvisoryLookupError("انتهت مهلة الاتصال بمرجع المراجعة") from exc
    if len(raw) > maximum_bytes:
        raise AdvisoryLookupError("رد مرجع المراجعة تجاوز الحد الآمن للحجم")
    return raw


def _json_fetcher(url: str, headers: dict[str, str]) -> bytes:
    maximum = MAX_KEV_RESPONSE_BYTES if url.startswith(CISA_KEV_FEED) else MAX_NVD_RESPONSE_BYTES
    return _fetch_url(url, headers, maximum_bytes=maximum)


def _first_description(cve: dict[str, Any]) -> str:
    descriptions = cve.get("descriptions")
    if isinstance(descriptions, list):
        for entry in descriptions:
            if isinstance(entry, dict) and entry.get("lang") == "en":
                value = entry.get("value")
                if isinstance(value, str):
                    return value[:3000]
        for entry in descriptions:
            if isinstance(entry, dict) and isinstance(entry.get("value"), str):
                return str(entry["value"])[:3000]
    return "لا يوجد وصف نصي في استجابة NVD."


def _cvss(cve: dict[str, Any]) -> dict[str, Any]:
    metrics = cve.get("metrics")
    if not isinstance(metrics, dict):
        return {}
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key)
        if not isinstance(entries, list) or not entries:
            continue
        first = entries[0]
        if not isinstance(first, dict):
            continue
        data = first.get("cvssData")
        if not isinstance(data, dict):
            data = {}
        score = data.get("baseScore")
        severity = data.get("baseSeverity") or first.get("baseSeverity")
        vector = data.get("vectorString")
        return {
            "version": data.get("version"),
            "base_score": score if isinstance(score, (int, float)) else None,
            "severity": str(severity)[:40] if severity else None,
            "vector": str(vector)[:300] if vector else None,
            "source_metric": key,
        }
    return {}


def _weaknesses(cve: dict[str, Any]) -> list[str]:
    result: list[str] = []
    weaknesses = cve.get("weaknesses")
    if not isinstance(weaknesses, list):
        return result
    for weakness in weaknesses[:20]:
        if not isinstance(weakness, dict):
            continue
        for description in weakness.get("description", [])[:10]:
            if isinstance(description, dict):
                value = description.get("value")
                if isinstance(value, str) and re.fullmatch(r"CWE-[0-9]+", value):
                    if value not in result:
                        result.append(value)
    return result


def _configuration_matches(cve: dict[str, Any]) -> list[dict[str, Any]]:
    """Summarize NVD CPE conditions for manual review; do not flatten AND/OR."""
    matches: list[dict[str, Any]] = []

    def walk(node: Any, path: tuple[str, ...] = ()) -> None:
        if not isinstance(node, dict):
            return
        operator = str(node.get("operator") or "UNSPECIFIED").upper()
        current_path = path + (operator,)
        for entry in node.get("cpeMatch", [])[:100]:
            if not isinstance(entry, dict):
                continue
            item = {
                "criteria": str(entry.get("criteria") or "")[:500],
                "vulnerable": entry.get("vulnerable") is True,
                "match_criteria_id": str(entry.get("matchCriteriaId") or "")[:80],
                "version_start_including": entry.get("versionStartIncluding"),
                "version_start_excluding": entry.get("versionStartExcluding"),
                "version_end_including": entry.get("versionEndIncluding"),
                "version_end_excluding": entry.get("versionEndExcluding"),
                "logic_path": list(current_path),
            }
            matches.append(item)
        for child in node.get("nodes", [])[:100]:
            walk(child, current_path)

    configurations = cve.get("configurations")
    if isinstance(configurations, list):
        for configuration in configurations[:50]:
            if not isinstance(configuration, dict):
                continue
            for node in configuration.get("nodes", [])[:100]:
                walk(node)
    return matches[:200]


def parse_cisa_kev(payload: Any) -> dict[str, dict[str, Any]]:
    """Build a strict CVE-ID index from a successfully retrieved CISA catalog."""
    if not isinstance(payload, dict):
        raise AdvisoryLookupError("بنية CISA KEV ليست كائناً JSON")
    rows = payload.get("vulnerabilities")
    if not isinstance(rows, list):
        raise AdvisoryLookupError("استجابة CISA KEV لا تحتوي قائمة vulnerabilities")
    result: dict[str, dict[str, Any]] = {}
    for row in rows:
        if not isinstance(row, dict):
            continue
        cve_id = str(row.get("cveID") or "").upper()
        if not CVE_RE.fullmatch(cve_id):
            continue
        result[cve_id] = {
            "vendor": str(row.get("vendorProject") or "")[:200],
            "product": str(row.get("product") or "")[:200],
            "name": str(row.get("vulnerabilityName") or "")[:500],
            "date_added": str(row.get("dateAdded") or "")[:30],
            "short_description": str(row.get("shortDescription") or "")[:2000],
            "required_action": str(row.get("requiredAction") or "")[:2000],
            "due_date": str(row.get("dueDate") or "")[:30],
            "known_ransomware_use": str(row.get("knownRansomwareCampaignUse") or "Unknown")[:30],
            "notes": str(row.get("notes") or "")[:2000],
        }
    return result


def parse_nvd_cpe_response(
    cpe: str,
    payload: Any,
    *,
    kev_index: dict[str, dict[str, Any]] | None = None,
    nvd_timestamp: str | None = None,
    kev_catalog_version: str | None = None,
    kev_catalog_date: str | None = None,
) -> list[dict[str, Any]]:
    """Return review candidates returned by NVD for one exact CPE 2.3 name."""
    exact_cpe = validate_exact_cpe23(cpe)
    if not isinstance(payload, dict):
        raise AdvisoryLookupError("بنية NVD ليست كائن JSON")
    vulnerabilities = payload.get("vulnerabilities")
    if not isinstance(vulnerabilities, list):
        raise AdvisoryLookupError("استجابة NVD لا تحتوي قائمة vulnerabilities")
    kev = kev_index or {}
    results: list[dict[str, Any]] = []
    for entry in vulnerabilities[:MAX_CVE_RESULTS]:
        if not isinstance(entry, dict):
            continue
        cve = entry.get("cve")
        if not isinstance(cve, dict):
            continue
        cve_id = str(cve.get("id") or "").upper()
        if not CVE_RE.fullmatch(cve_id):
            continue
        vuln_status = str(cve.get("vulnStatus") or "غير محدد")[:80]
        if vuln_status.lower() in {"rejected", "reject"}:
            continue
        refs: list[str] = []
        for reference in cve.get("references", [])[:40]:
            if isinstance(reference, dict):
                url = reference.get("url")
                if isinstance(url, str) and url.startswith(("https://", "http://")):
                    if url not in refs:
                        refs.append(url[:1000])
        kev_entry = kev.get(cve_id)
        results.append({
            "cve_id": cve_id,
            "title": f"{cve_id} — مرشح انطباق CPE",
            "description": _first_description(cve),
            "published": str(cve.get("published") or "")[:40],
            "last_modified": str(cve.get("lastModified") or "")[:40],
            "vuln_status": vuln_status,
            "cvss": _cvss(cve),
            "cwes": _weaknesses(cve),
            "configuration_matches": _configuration_matches(cve),
            "references": refs,
            "nvd_url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
            "cpe": exact_cpe,
            "assessment_state": "candidate-needs-configuration-review",
            "assessment_note": (
                "أعادت NVD هذا السجل عند طلب CPE المطابق. هذا مرشح للمراجعة فقط؛ "
                "قد تتطلب صيغة applicability تحقق شروط AND/OR أو منصة/إعداداً إضافياً. "
                "كما أن CPE المرصود من تعريف الخدمة لا يثبت وحده إصدار الحزمة المثبتة."
            ),
            "kev_status": "yes" if kev_entry else ("no" if kev_index is not None else "unknown"),
            "kev": kev_entry,
            "kev_catalog_version": kev_catalog_version,
            "kev_catalog_date": kev_catalog_date,
            "nvd_timestamp": nvd_timestamp,
            "sources": [
                {"name": NVD_SOURCE, "url": "https://nvd.nist.gov/developers/vulnerabilities"},
                {"name": CISA_SOURCE, "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"},
            ],
        })
    return results


def fetch_kev_catalog(
    *,
    fetcher: Callable[[str, dict[str, str]], bytes] = _json_fetcher,
) -> dict[str, Any]:
    """Retrieve and validate the official CISA KEV catalog snapshot."""
    headers = {
        "Accept": "application/json",
        "User-Agent": "SF-Desktop/0.5 defensive vulnerability correlation",
    }
    try:
        raw = fetcher(CISA_KEV_FEED, headers)
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise AdvisoryLookupError(f"استجابة CISA KEV ليست JSON صالحاً: {exc}") from exc
    except (OSError, ValueError, AdvisoryLookupError) as exc:
        if isinstance(exc, AdvisoryLookupError):
            raise
        raise AdvisoryLookupError(f"تعذر جلب CISA KEV: {exc}") from exc
    index = parse_cisa_kev(payload)
    return {
        "catalog_version": str(payload.get("catalogVersion") or "")[:80],
        "catalog_date": str(payload.get("dateReleased") or "")[:40],
        "count": len(index),
        "index": index,
        "retrieved_at": utc_now(),
    }


def lookup_exact_cpe(
    cpe: str,
    *,
    fetcher: Callable[[str, dict[str, str]], bytes] = _json_fetcher,
    api_key: str | None = None,
    kev_payload: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Query NVD for one exact CPE and enrich returned CVEs with CISA KEV status.

    This sends only the CPE identifier to public reference services. It does not
    send target IPs, network ranges, hostnames, session identifiers or outputs.
    """
    exact_cpe = validate_exact_cpe23(cpe)
    headers = {
        "Accept": "application/json",
        "User-Agent": "SF-Desktop/0.5 defensive vulnerability correlation",
    }
    key = (api_key or os.environ.get("NVD_API_KEY") or "").strip()
    if key:
        headers["apiKey"] = key
    query = urlencode({"cpeName": exact_cpe, "resultsPerPage": MAX_CVE_RESULTS})
    nvd_url = f"{NVD_CVE_API}?{query}"
    try:
        nvd_raw = fetcher(nvd_url, headers)
        nvd_payload = json.loads(nvd_raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise AdvisoryLookupError(f"استجابة NVD ليست JSON صالحاً: {exc}") from exc
    except (OSError, ValueError, AdvisoryLookupError) as exc:
        if isinstance(exc, AdvisoryLookupError):
            raise
        raise AdvisoryLookupError(f"تعذر جلب بيانات NVD: {exc}") from exc

    kev_index: dict[str, dict[str, Any]] | None = None
    kev_version = None
    kev_date = None
    kev_warning = None
    if kev_payload is not None:
        try:
            kev_index = parse_cisa_kev(kev_payload)
            kev_version = str(kev_payload.get("catalogVersion") or "")[:80]
            kev_date = str(kev_payload.get("dateReleased") or "")[:40]
        except AdvisoryLookupError as exc:
            kev_warning = f"تعذر تفسير مؤشر CISA KEV؛ حالة الاستغلال تبقى غير معروفة: {exc}"
    else:
        try:
            kev_raw = fetcher(
                CISA_KEV_FEED,
                {"Accept": "application/json", "User-Agent": "SF-Desktop/0.5 defensive vulnerability correlation"},
            )
            kev_payload_loaded = json.loads(kev_raw.decode("utf-8"))
            kev_index = parse_cisa_kev(kev_payload_loaded)
            kev_version = str(kev_payload_loaded.get("catalogVersion") or "")[:80]
            kev_date = str(kev_payload_loaded.get("dateReleased") or "")[:40]
        except (OSError, ValueError, UnicodeDecodeError, json.JSONDecodeError, AdvisoryLookupError) as exc:
            kev_warning = f"تعذر تحديث مؤشر CISA KEV؛ حالة الاستغلال تبقى غير معروفة: {exc}"

    timestamp = str(nvd_payload.get("timestamp") or "")[:40] or utc_now()
    results = parse_nvd_cpe_response(
        exact_cpe, nvd_payload, kev_index=kev_index,
        nvd_timestamp=timestamp,
        kev_catalog_version=kev_version,
        kev_catalog_date=kev_date,
    )
    return {
        "cpe": exact_cpe,
        "nvd_url": nvd_url,
        "nvd_timestamp": timestamp,
        "nvd_total_results": int(nvd_payload.get("totalResults") or len(results)),
        "nvd_results_truncated": int(nvd_payload.get("totalResults") or 0) > MAX_CVE_RESULTS,
        "retrieved_at": utc_now(),
        "results": results,
        "kev_catalog_version": kev_version,
        "kev_catalog_date": kev_date,
        "kev_warning": kev_warning,
        "candidate_count": len(results),
        "assessment_note": (
            "نتائج NVD هي مرشحات انطباق CPE وليست تأكيداً أن الأصل متأثر. "
            "راجع شروط configurations والسياق وإصدار الحزمة مع المالك/المورّد قبل اعتماد finding."
        ),
    }
