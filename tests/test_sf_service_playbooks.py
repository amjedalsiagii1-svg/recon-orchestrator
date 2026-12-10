"""Tests for evidence-driven, protocol-specific service playbooks."""
from __future__ import annotations

from sf_desktop.service_playbooks import build_service_playbooks


TARGET = "192.168.8.10"
SOURCE = "192.168.8.20"


def _service(name: str, port: int, **overrides):
    base = {
        "ip": TARGET,
        "protocol": "tcp",
        "port": port,
        "state": "open",
        "name": name,
        "product": "Example Product",
        "version": "1.2",
        "source_name": "Nmap TCP services",
        "source_type": "authorized-scan",
        "last_seen": "2026-12-10T01:00:00+00:00",
    }
    base.update(overrides)
    return base


def _route_run(**metadata):
    defaults = {
        "egress_interface": "eth0",
        "source_ip": SOURCE,
        "profile": "quick",
        "route_lookup_run_id": 10,
    }
    defaults.update(metadata)
    return {
        "id": 11,
        "phase_id": "p5",
        "check_id": "services.nmap-quick",
        "target": TARGET,
        "status": "success",
        "metadata": defaults,
    }


def test_http_plan_uses_observed_service_and_recorded_source_address():
    plans = build_service_playbooks(
        [_service("http", 8080)],
        [_route_run()],
    )
    assert len(plans) == 1
    plan = plans[0]

    assert plan["status"] == "recommended"
    assert plan["executed"] is False
    assert plan["command"].startswith("curl ")
    assert "--interface 192.168.8.20" in plan["command"]
    assert "--head" in plan["command"]
    assert "--max-redirs 0" in plan["command"]
    assert "http://192.168.8.10:8080/" in plan["command"]
    assert any("2xx" in value for value in plan["expected_success"])
    assert any(item["signature"] == "curl: (28)" for item in plan["expected_failure"])
    assert any("--insecure" in item["recovery"] for item in plan["expected_failure"])
    assert plan["route"]["interface"] == "eth0"


def test_https_plan_does_not_disable_certificate_validation():
    plan = build_service_playbooks(
        [_service("https", 8443)],
        [_route_run()],
    )[0]
    assert "https://192.168.8.10:8443/" in plan["command"]
    assert "--insecure" not in plan["command"]
    assert "-k" not in plan["command"]
    assert "شهادة TLS" in plan["method"]


def test_ssh_plan_is_banner_only_and_source_bound():
    plan = build_service_playbooks(
        [_service("ssh", 22)],
        [_route_run()],
    )[0]
    assert "nc " in plan["command"]
    assert "-s 192.168.8.20" in plan["command"]
    assert "لا يرسل اسم مستخدم أو كلمة مرور" in plan["purpose"]
    assert any("SSH-2.0-" in item for item in plan["expected_success"])


def test_ftp_and_smtp_plans_do_not_send_protocol_commands_or_credentials():
    plans = build_service_playbooks(
        [_service("ftp", 21), _service("smtp", 25)],
        [_route_run()],
    )
    assert len(plans) == 2
    for plan in plans:
        assert "nc " in plan["command"]
        assert "-s 192.168.8.20" in plan["command"]
        assert "لا يرسل أوامر بروتوكولية ولا بيانات اعتماد" in plan["purpose"]
        assert "220" in plan["expected_success"][0]


def test_dns_plan_is_one_tcp_query_and_never_zone_transfer():
    plan = build_service_playbooks(
        [_service("domain", 53)],
        [_route_run()],
    )[0]
    assert plan["command"].startswith("dig ")
    assert "-b 192.168.8.20" in plan["command"]
    assert "+tcp" in plan["command"]
    assert "example.com A" in plan["command"]
    assert "AXFR" in plan["purpose"]


def test_plan_requires_authorized_open_tcp_service_and_recorded_route():
    unauthorized = _service("http", 80, source_type="file")
    closed = _service("http", 80, state="closed")
    udp = _service("domain", 53, protocol="udp")
    public = _service("http", 80, ip="8.8.8.8")
    assert build_service_playbooks(
        [unauthorized, closed, udp, public], [_route_run()]
    ) == []

    blocked = build_service_playbooks([_service("http", 80)], [])
    assert len(blocked) == 1
    assert blocked[0]["status"] == "blocked-context"
    assert blocked[0]["command"] is None


def test_unknown_service_is_not_guessed_from_its_port_number():
    plan = build_service_playbooks(
        [_service("unknown", 22)],
        [_route_run()],
    )[0]
    assert plan["status"] == "unsupported"
    assert plan["command"] is None
    assert "لن يولّد SF أمراً عاماً اعتماداً على رقم المنفذ فقط" in plan["purpose"]



def test_playbook_switches_from_recommendation_to_exact_executed_command():
    service = _service("http", 8080)
    route = _route_run()
    executed = {
        "id": 42,
        "check_id": "service.http-head",
        "target": f"{TARGET}:8080",
        "status": "success",
        "started_at": "2026-12-10T01:05:00+00:00",
        "finished_at": "2026-12-10T01:05:01+00:00",
        "duration_ms": 1000,
        "return_code": 0,
        "interpretation": "رمز HTTP: 200.",
        "next_step": "راجع الترويسات.",
        "argv": ["/usr/bin/curl", "--head", "--url", "http://192.168.8.10:8080/"],
    }
    plan = build_service_playbooks([service], [route, executed])[0]

    assert plan["executed"] is True
    assert plan["status"] == "executed-success"
    assert plan["execution"]["run_id"] == 42
    assert plan["display_command"].startswith("/usr/bin/curl ")
    assert plan["execution"]["return_code"] == 0


def test_unknown_service_stays_unsupported_even_without_route():
    plan = build_service_playbooks(
        [_service("unknown", 22)],
        [],
    )[0]
    assert plan["status"] == "unsupported"
    assert plan["command"] is None
