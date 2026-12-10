"""Tests for exact CPE validation and conservative advisory correlation."""
from __future__ import annotations

import json
from urllib.parse import parse_qs, urlparse

import pytest

from sf_desktop.advisories import (
    AdvisoryLookupError,
    fetch_kev_catalog,
    lookup_exact_cpe,
    parse_cisa_kev,
    parse_nvd_cpe_response,
    validate_exact_cpe23,
)


CPE = "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"


def nvd_payload():
    return {
        "timestamp": "2026-12-10T00:00:00.000",
        "totalResults": 1,
        "vulnerabilities": [{
            "cve": {
                "id": "CVE-2021-41773",
                "vulnStatus": "Analyzed",
                "published": "2021-10-05T00:00:00.000",
                "lastModified": "2026-11-20T00:00:00.000",
                "descriptions": [{"lang": "en", "value": "Example test advisory."}],
                "metrics": {
                    "cvssMetricV31": [{
                        "cvssData": {
                            "version": "3.1",
                            "baseScore": 9.8,
                            "baseSeverity": "CRITICAL",
                            "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                        }
                    }]
                },
                "weaknesses": [{
                    "description": [{"lang": "en", "value": "CWE-22"}]
                }],
                "configurations": [{
                    "nodes": [{
                        "operator": "AND",
                        "cpeMatch": [{
                            "vulnerable": True,
                            "criteria": "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
                            "matchCriteriaId": "00000000-0000-0000-0000-000000000001",
                            "versionEndExcluding": "2.4.50",
                        }],
                        "nodes": [{
                            "operator": "OR",
                            "cpeMatch": [{
                                "vulnerable": False,
                                "criteria": "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*",
                            }],
                        }],
                    }]
                }],
                "references": [{
                    "url": "https://nvd.nist.gov/vuln/detail/CVE-2021-41773",
                    "tags": ["Vendor Advisory"],
                }],
            }
        }],
    }


def kev_payload():
    return {
        "catalogVersion": "2026.12.08",
        "dateReleased": "2026-12-08T00:00:00.000Z",
        "count": 1,
        "vulnerabilities": [{
            "cveID": "CVE-2021-41773",
            "vendorProject": "Apache",
            "product": "HTTP Server",
            "vulnerabilityName": "Path Traversal",
            "dateAdded": "2021-10-06",
            "shortDescription": "Example KEV record.",
            "requiredAction": "Apply vendor updates and mitigations.",
            "dueDate": "2021-10-26",
            "knownRansomwareCampaignUse": "Unknown",
            "notes": "https://nvd.nist.gov/vuln/detail/CVE-2021-41773",
            "cwes": ["CWE-22"],
        }],
    }


def test_exact_cpe_validation_requires_concrete_cpe23_identity():
    assert validate_exact_cpe23(CPE) == CPE
    with pytest.raises(ValueError, match="صيغة 2.3"):
        validate_exact_cpe23("cpe:/a:apache:http_server:2.4.49")
    with pytest.raises(ValueError, match="إصدار محدد"):
        validate_exact_cpe23("cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*")
    with pytest.raises(ValueError):
        validate_exact_cpe23("cpe:2.3:a:apache:http_server")


def test_nvd_candidate_preserves_cvss_and_boolean_configuration_context():
    kev = parse_cisa_kev(kev_payload())
    results = parse_nvd_cpe_response(
        CPE,
        nvd_payload(),
        kev_index=kev,
        nvd_timestamp="2026-12-10T00:00:00.000",
        kev_catalog_version="2026.12.08",
        kev_catalog_date="2026-12-08T00:00:00.000Z",
    )
    assert len(results) == 1
    candidate = results[0]
    assert candidate["cve_id"] == "CVE-2021-41773"
    assert candidate["assessment_state"] == "candidate-needs-configuration-review"
    assert candidate["cvss"]["base_score"] == 9.8
    assert candidate["cvss"]["severity"] == "CRITICAL"
    assert candidate["kev_status"] == "yes"
    assert candidate["kev"]["required_action"].startswith("Apply vendor")
    assert candidate["configuration_matches"][0]["logic_path"] == ["AND"]
    assert candidate["configuration_matches"][1]["logic_path"] == ["AND", "OR"]
    assert candidate["configuration_matches"][0]["version_end_excluding"] == "2.4.50"
    assert "not an assertion" not in candidate["assessment_note"]
    assert "مرشح" in candidate["assessment_note"]


def test_nvd_match_without_kev_catalog_marks_kev_unknown():
    results = parse_nvd_cpe_response(CPE, nvd_payload(), kev_index=None)
    assert results[0]["kev_status"] == "unknown"


def test_lookup_sends_only_exact_cpe_to_nvd_and_uses_cisa_feed():
    calls = []

    def fetcher(url, headers):
        calls.append((url, dict(headers)))
        if url.startswith("https://services.nvd.nist.gov/"):
            return json.dumps(nvd_payload()).encode("utf-8")
        if url.startswith("https://www.cisa.gov/"):
            return json.dumps(kev_payload()).encode("utf-8")
        raise AssertionError(f"Unexpected external URL: {url}")

    result = lookup_exact_cpe(
        CPE,
        fetcher=fetcher,
        api_key="test-key",
        kev_index=parse_cisa_kev(kev_payload()),
        kev_catalog_version="2026.12.08",
        kev_catalog_date="2026-12-08T00:00:00.000Z",
    )
    assert len(calls) == 1
    nvd_url, nvd_headers = calls[0]
    query = parse_qs(urlparse(nvd_url).query)
    assert query["cpeName"] == [CPE]
    assert nvd_headers["apiKey"] == "test-key"
    assert "192.168.8.10" not in nvd_url
    assert result["candidate_count"] == 1
    assert result["results"][0]["kev_status"] == "yes"


def test_empty_nvd_response_is_a_real_empty_result_not_a_false_finding():
    payload = {"timestamp": "2026-12-10T00:00:00Z", "totalResults": 0, "vulnerabilities": []}
    assert parse_nvd_cpe_response(CPE, payload) == []


def test_rejected_cve_records_are_not_reported_as_candidates():
    payload = nvd_payload()
    payload["vulnerabilities"][0]["cve"]["vulnStatus"] = "Rejected"
    assert parse_nvd_cpe_response(CPE, payload) == []


def test_bad_nvd_response_fails_closed():
    with pytest.raises(AdvisoryLookupError):
        parse_nvd_cpe_response(CPE, {"vulnerabilities": "bad"})


def test_fetch_kev_catalog_returns_normalized_cacheable_snapshot():
    calls = []

    def fetcher(url, headers):
        calls.append(url)
        return json.dumps(kev_payload()).encode("utf-8")

    result = fetch_kev_catalog(fetcher=fetcher)
    assert len(calls) == 1
    assert result["catalog_version"] == "2026.12.08"
    assert result["count"] == 1
    assert result["index"]["CVE-2021-41773"]["vendor"] == "Apache"
    assert result["retrieved_at"]
