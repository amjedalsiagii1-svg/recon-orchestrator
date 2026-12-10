"""Tests for SF's auditable command execution boundary."""
from __future__ import annotations

import hashlib
import subprocess

import pytest

from sf_desktop.execution import CommandExecutor
from sf_desktop.scope_guard import ScopePolicy
from sf_desktop.storage import SFStore


def _store(tmp_path):
    store = SFStore(tmp_path / "sf.sqlite3")
    session = store.create_session("جلسة سجل تنفيذ")
    return store, session["id"]


def test_local_command_is_allowlisted_recorded_and_redacted(tmp_path, monkeypatch):
    store, session_id = _store(tmp_path)
    observed = []

    def fake_which(program):
        return f"/usr/bin/{program}"

    def fake_runner(argv, timeout):
        observed.append((tuple(argv), timeout))
        return subprocess.CompletedProcess(
            argv,
            0,
            stdout='tcp LISTEN 127.0.0.1:631\nAuthorization: Bearer private-value\ntoken=private-token',
            stderr="",
        )

    monkeypatch.setattr("sf_desktop.execution.shutil.which", fake_which)
    executor = CommandExecutor(store, session_id, process_runner=fake_runner)
    result = executor.run_local("network.listeners")

    assert result.status == "success"
    assert result.executed is True
    assert result.return_code == 0
    assert observed == [
        (("/usr/bin/ss", "-H", "-lntu"), 8.0)
    ]
    assert "[REDACTED]" in result.stdout
    assert "private-value" not in result.stdout
    assert "private-token" not in result.stdout

    records = store.list_command_runs(session_id)
    assert len(records) == 1
    record = records[0]
    assert record["check_id"] == "network.listeners"
    assert record["status"] == "success"
    assert record["argv"] == ["/usr/bin/ss", "-H", "-lntu"]
    assert record["expected"]
    assert record["output_sha256"] == result.output_sha256


def test_local_executor_rejects_unknown_check_ids(tmp_path):
    store, session_id = _store(tmp_path)
    executor = CommandExecutor(store, session_id)
    with pytest.raises(ValueError, match="القائمة المسموحة"):
        executor.run_local("network.anything-user-supplied")
    assert store.list_command_runs(session_id) == []


def test_nonzero_exit_is_saved_as_failure_with_next_step(tmp_path, monkeypatch):
    store, session_id = _store(tmp_path)
    monkeypatch.setattr("sf_desktop.execution.shutil.which", lambda program: f"/usr/bin/{program}")

    def fake_runner(argv, timeout):
        return subprocess.CompletedProcess(argv, 2, stdout="", stderr="permission denied")

    result = CommandExecutor(
        store, session_id, process_runner=fake_runner
    ).run_local("network.routes")

    assert result.status == "failed"
    assert result.return_code == 2
    assert "permission denied" in result.stderr
    assert result.next_step
    record = store.list_command_runs(session_id)[0]
    assert record["status"] == "failed"
    assert record["return_code"] == 2


def test_timeout_is_recorded_as_incomplete_not_as_security_failure(tmp_path, monkeypatch):
    store, session_id = _store(tmp_path)
    monkeypatch.setattr("sf_desktop.execution.shutil.which", lambda program: f"/usr/bin/{program}")

    def fake_runner(argv, timeout):
        raise subprocess.TimeoutExpired(argv, timeout, output=b"partial", stderr=b"still working")

    result = CommandExecutor(
        store, session_id, process_runner=fake_runner
    ).run_local("network.interfaces")

    assert result.status == "timeout"
    assert result.return_code is None
    assert "partial" in result.stdout
    assert "غير مكتملة" in result.interpretation
    assert store.list_command_runs(session_id)[0]["status"] == "timeout"


def test_network_scans_require_explicit_confirmation_and_scope(tmp_path, monkeypatch):
    store, session_id = _store(tmp_path)
    calls = []
    monkeypatch.setattr("sf_desktop.execution.shutil.which", lambda program: f"/usr/bin/{program}")

    def fake_runner(argv, timeout):
        calls.append(tuple(argv))
        if "route" in argv and "get" in argv:
            return subprocess.CompletedProcess(
                argv, 0, stdout="192.168.8.1 dev eth0 src 192.168.8.20", stderr=""
            )
        return subprocess.CompletedProcess(argv, 0, stdout="<nmaprun/>", stderr="")

    policy = ScopePolicy.from_values(["192.168.8.0/24"])
    no_consent = CommandExecutor(
        store, session_id, scope=policy,
        authorization_confirmed=False, process_runner=fake_runner,
    )
    with pytest.raises(PermissionError, match="تأكيد"):
        no_consent.run_tcp_service_scan("192.168.8.1")
    assert calls == []
    assert store.list_command_runs(session_id) == []

    executor = CommandExecutor(
        store, session_id, scope=policy,
        authorization_confirmed=True, process_runner=fake_runner,
    )
    with pytest.raises(PermissionError, match="رفض النطاق"):
        executor.run_tcp_service_scan("8.8.8.8")
    assert calls == []

    result = executor.run_tcp_service_scan("192.168.8.1", profile="standard")
    assert result.status == "success"
    scan_call = next(call for call in calls if "-sT" in call)
    route_call = next(call for call in calls if "route" in call)
    assert "get" in route_call
    assert "-e" in scan_call and scan_call[scan_call.index("-e") + 1] == "eth0"
    assert "-sV" in scan_call
    assert "--top-ports" in scan_call
    assert "-oX" in scan_call
    assert not any(token in scan_call for token in ("--script", "-sU", "-sS", "-p-"))
    record = next(
        item for item in store.list_command_runs(session_id)
        if item["check_id"] == "services.nmap-standard"
    )
    assert record["target"] == "192.168.8.1"
    assert record["metadata"]["profile"] == "standard"
    assert record["metadata"]["egress_interface"] == "eth0"


def test_host_discovery_cidr_must_be_fully_inside_scope(tmp_path, monkeypatch):
    store, session_id = _store(tmp_path)
    calls = []
    monkeypatch.setattr("sf_desktop.execution.shutil.which", lambda program: f"/usr/bin/{program}")

    def fake_runner(argv, timeout):
        calls.append(tuple(argv))
        if "route" in argv and "get" in argv:
            return subprocess.CompletedProcess(
                argv, 0, stdout="192.168.8.1 dev eth0 src 192.168.8.20", stderr=""
            )
        return subprocess.CompletedProcess(argv, 0, stdout="<nmaprun/>", stderr="")

    policy = ScopePolicy.from_values(["192.168.8.0/24"])
    executor = CommandExecutor(
        store, session_id, scope=policy,
        authorization_confirmed=True, process_runner=fake_runner,
    )
    with pytest.raises(PermissionError):
        executor.run_host_discovery("192.168.0.0/16")
    assert not calls

    result = executor.run_host_discovery("192.168.8.0/24")
    assert result.status == "success"
    discovery_call = next(call for call in calls if "-sn" in call)
    assert "-e" in discovery_call and discovery_call[discovery_call.index("-e") + 1] == "eth0"
    assert discovery_call[discovery_call.index("-sn")] == "-sn"
    assert "--max-rate" in discovery_call
    assert "-oX" in discovery_call
    discovery_record = next(
        item for item in store.list_command_runs(session_id)
        if item["check_id"] == "discovery.nmap-ping"
    )
    assert discovery_record["target"] == "192.168.8.0/24"
    assert discovery_record["metadata"]["egress_interface"] == "eth0"


def test_network_executor_does_not_run_in_closed_session(tmp_path, monkeypatch):
    store, session_id = _store(tmp_path)
    store.close_session(session_id)
    calls = []
    monkeypatch.setattr("sf_desktop.execution.shutil.which", lambda program: "/usr/bin/ss")
    executor = CommandExecutor(
        store, session_id,
        process_runner=lambda argv, timeout: calls.append(tuple(argv)),
    )
    with pytest.raises(Exception, match="مغلقة"):
        executor.run_local("network.listeners")
    assert calls == []


def test_active_scans_reject_loopback_and_link_local_even_when_in_local_scope(tmp_path, monkeypatch):
    store, session_id = _store(tmp_path)
    calls = []
    monkeypatch.setattr("sf_desktop.execution.shutil.which", lambda program: f"/usr/bin/{program}")
    policy = ScopePolicy.from_values(["127.0.0.1", "fe80::1/128", "192.168.8.0/24"])
    executor = CommandExecutor(
        store, session_id, scope=policy,
        authorization_confirmed=True,
        process_runner=lambda argv, timeout: calls.append(tuple(argv)),
    )
    with pytest.raises(PermissionError, match="RFC1918"):
        executor.run_tcp_service_scan("127.0.0.1")
    with pytest.raises(PermissionError, match="RFC1918"):
        executor.run_tcp_service_scan("fe80::1")
    assert calls == []
    assert store.list_command_runs(session_id) == []



def _add_observed_http_service(store, session_id, target="192.168.8.10", port=8080):
    store.import_inventory(
        session_id,
        source_name="Nmap scan result",
        source_type="authorized-scan",
        sha256=hashlib.sha256(f"{target}:{port}".encode()).hexdigest(),
        assets=[{"ip": target, "hostname": None, "mac": None, "vendor": None, "state": "up"}],
        services=[{
            "ip": target,
            "protocol": "tcp",
            "port": port,
            "state": "open",
            "name": "https" if port == 8443 else "http",
            "product": None,
            "version": None,
            "extra_info": None,
        }],
        authorization_confirmed=True,
    )


def test_http_head_check_requires_previously_observed_open_service(tmp_path, monkeypatch):
    store, session_id = _store(tmp_path)
    calls = []
    monkeypatch.setattr("sf_desktop.execution.shutil.which", lambda program: f"/usr/bin/{program}")
    policy = ScopePolicy.from_values(["192.168.8.0/24"])
    executor = CommandExecutor(
        store, session_id, scope=policy, authorization_confirmed=True,
        process_runner=lambda argv, timeout: calls.append(tuple(argv)),
    )

    with pytest.raises(PermissionError, match="لم يُرصد مفتوحاً"):
        executor.run_http_head_check("192.168.8.10", 8080)
    assert calls == []
    assert store.list_command_runs(session_id) == []


def test_http_head_check_is_header_only_no_auth_and_no_redirects(tmp_path, monkeypatch):
    store, session_id = _store(tmp_path)
    _add_observed_http_service(store, session_id)
    observed = []
    monkeypatch.setattr("sf_desktop.execution.shutil.which", lambda program: f"/usr/bin/{program}")

    def fake_runner(argv, timeout):
        observed.append((tuple(argv), timeout))
        if "route" in argv and "get" in argv:
            return subprocess.CompletedProcess(
                argv, 0, stdout="192.168.8.10 dev eth0 src 192.168.8.20", stderr=""
            )
        return subprocess.CompletedProcess(
            argv,
            0,
            stdout="HTTP/1.1 200 OK\\r\\nServer: example\\r\\n\\nSF_HTTP_STATUS:200\\nSF_REMOTE_IP:192.168.8.10\\n",
            stderr="",
        )

    executor = CommandExecutor(
        store, session_id,
        scope=ScopePolicy.from_values(["192.168.8.0/24"]),
        authorization_confirmed=True,
        process_runner=fake_runner,
    )
    result = executor.run_http_head_check("192.168.8.10", 8080, scheme="http")

    assert result.status == "success"
    argv, timeout = next(item for item in observed if item[0][0] == "/usr/bin/curl")
    assert argv[0] == "/usr/bin/curl"
    assert "--interface" in argv and argv[argv.index("--interface") + 1] == "192.168.8.20"
    assert "--head" in argv
    assert "--max-redirs" in argv and argv[argv.index("--max-redirs") + 1] == "0"
    assert "--noproxy" in argv and argv[argv.index("--noproxy") + 1] == "*"
    assert "--url" in argv and argv[-1] == "http://192.168.8.10:8080/"
    assert "--location" not in argv and "-L" not in argv
    assert "-k" not in argv and "--insecure" not in argv
    assert "--data" not in argv and "--user" not in argv and "--cookie" not in argv
    assert timeout == 10.0
    record = store.list_command_runs(session_id)[-1]
    assert record["check_id"] == "service.http-head"
    assert record["metadata"]["egress_interface"] == "eth0"
    assert record["metadata"]["source_ip"] == "192.168.8.20"
    assert record["metadata"]["response_body_downloaded"] is False
    assert "HEAD" in record["purpose"]


def test_https_head_keeps_certificate_validation_enabled(tmp_path, monkeypatch):
    store, session_id = _store(tmp_path)
    _add_observed_http_service(store, session_id, port=8443)
    observed = []
    monkeypatch.setattr("sf_desktop.execution.shutil.which", lambda program: f"/usr/bin/{program}")

    def fake_runner(argv, timeout):
        observed.append(tuple(argv))
        if "route" in argv and "get" in argv:
            return subprocess.CompletedProcess(
                argv, 0, stdout="192.168.8.10 dev eth0 src 192.168.8.20", stderr=""
            )
        return subprocess.CompletedProcess(argv, 60, stdout="", stderr="certificate verify failed")

    executor = CommandExecutor(
        store, session_id,
        scope=ScopePolicy.from_values(["192.168.8.0/24"]),
        authorization_confirmed=True,
        process_runner=fake_runner,
    )
    result = executor.run_http_head_check("192.168.8.10", 8443, scheme="https")

    assert result.status == "failed"
    assert "certificate verify failed" in result.stderr
    curl_call = next(call for call in observed if call[0] == "/usr/bin/curl")
    assert "--insecure" not in curl_call and "-k" not in curl_call
    assert "--interface" in curl_call and curl_call[-1] == "https://192.168.8.10:8443/"
    assert "لا تعطل التحقق من الشهادة" in result.next_step




def _add_observed_service(store, session_id, services, target="192.168.8.10"):
    store.import_inventory(
        session_id,
        source_name="Nmap authorized service scan",
        source_type="authorized-scan",
        sha256=hashlib.sha256(
            repr((target, services)).encode("utf-8")
        ).hexdigest(),
        assets=[{
            "ip": target,
            "hostname": None,
            "mac": None,
            "vendor": None,
            "state": "up",
        }],
        services=[
            {
                "ip": target,
                "protocol": "tcp",
                "state": "open",
                "product": None,
                "version": None,
                "extra_info": None,
                **item,
            }
            for item in services
        ],
        authorization_confirmed=True,
    )


def test_ssh_banner_check_is_single_source_bound_and_sends_no_credentials(tmp_path, monkeypatch):
    store, session_id = _store(tmp_path)
    _add_observed_service(store, session_id, [{"port": 22, "name": "ssh"}])
    calls = []
    monkeypatch.setattr(
        "sf_desktop.execution.shutil.which",
        lambda program: f"/usr/bin/{program}",
    )

    def fake_runner(argv, timeout):
        calls.append((tuple(argv), timeout))
        if "route" in argv and "get" in argv:
            return subprocess.CompletedProcess(
                argv, 0, stdout="192.168.8.10 dev eth0 src 192.168.8.20", stderr=""
            )
        return subprocess.CompletedProcess(
            argv, 0, stdout="SSH-2.0-OpenSSH_9.2", stderr=""
        )

    executor = CommandExecutor(
        store, session_id,
        scope=ScopePolicy.from_values(["192.168.8.0/24"]),
        authorization_confirmed=True,
        process_runner=fake_runner,
    )
    result = executor.run_service_metadata_check(
        "192.168.8.10", 22, service_kind="ssh"
    )

    assert result.status == "success"
    assert "Banner" in result.interpretation
    argv, timeout = next(item for item in calls if item[0][0] == "/usr/bin/nc")
    assert "-s" in argv and argv[argv.index("-s") + 1] == "192.168.8.20"
    assert "-w" in argv and argv[argv.index("-w") + 1] == "5"
    assert not any(value.lower() in {"password", "passwd", "username", "user"} for value in argv)
    assert timeout == 8.0
    record = store.list_command_runs(session_id)[-1]
    assert record["check_id"] == "service.ssh-banner"
    assert record["phase_id"] == "p6"
    assert record["metadata"]["credentials_sent"] is False
    assert record["status"] == "success"


def test_ftp_and_smtp_checks_only_read_initial_greetings(tmp_path, monkeypatch):
    store, session_id = _store(tmp_path)
    _add_observed_service(
        store, session_id,
        [{"port": 21, "name": "ftp"}, {"port": 25, "name": "smtp"}],
    )
    calls = []
    monkeypatch.setattr(
        "sf_desktop.execution.shutil.which",
        lambda program: f"/usr/bin/{program}",
    )

    def fake_runner(argv, timeout):
        calls.append(tuple(argv))
        if "route" in argv and "get" in argv:
            return subprocess.CompletedProcess(
                argv, 0, stdout="192.168.8.10 dev eth0 src 192.168.8.20", stderr=""
            )
        return subprocess.CompletedProcess(argv, 0, stdout="220 mail.example ESMTP", stderr="")

    executor = CommandExecutor(
        store, session_id,
        scope=ScopePolicy.from_values(["192.168.8.0/24"]),
        authorization_confirmed=True,
        process_runner=fake_runner,
    )
    ftp = executor.run_service_metadata_check("192.168.8.10", 21, service_kind="ftp")
    smtp = executor.run_service_metadata_check("192.168.8.10", 25, service_kind="smtp")

    assert ftp.status == smtp.status == "success"
    assert "FTP" in ftp.interpretation
    assert "SMTP" in smtp.interpretation
    nc_calls = [call for call in calls if call[0] == "/usr/bin/nc"]
    assert len(nc_calls) == 2
    assert all("-s" in call and call[call.index("-s") + 1] == "192.168.8.20" for call in nc_calls)
    assert all("-w" in call and call[call.index("-w") + 1] == "5" for call in nc_calls)
    assert not any("USER" in call or "PASS" in call or "EHLO" in call for call in nc_calls)
    records = store.list_command_runs(session_id)
    assert {item["check_id"] for item in records if item["phase_id"] == "p6"} == {
        "service.ftp-banner", "service.smtp-banner",
    }


def test_dns_check_is_one_tcp_question_bound_to_the_selected_source(tmp_path, monkeypatch):
    store, session_id = _store(tmp_path)
    _add_observed_service(store, session_id, [{"port": 53, "name": "domain"}])
    calls = []
    monkeypatch.setattr(
        "sf_desktop.execution.shutil.which",
        lambda program: f"/usr/bin/{program}",
    )

    def fake_runner(argv, timeout):
        calls.append(tuple(argv))
        if "route" in argv and "get" in argv:
            return subprocess.CompletedProcess(
                argv, 0, stdout="192.168.8.10 dev eth0 src 192.168.8.20", stderr=""
            )
        return subprocess.CompletedProcess(
            argv, 0,
            stdout=";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\\n"
                   ";; QUESTION SECTION:\\n;example.com. IN A\\n",
            stderr="",
        )

    executor = CommandExecutor(
        store, session_id,
        scope=ScopePolicy.from_values(["192.168.8.0/24"]),
        authorization_confirmed=True,
        process_runner=fake_runner,
    )
    result = executor.run_service_metadata_check(
        "192.168.8.10", 53, service_kind="dns"
    )

    assert result.status == "success"
    assert "NOERROR" in result.interpretation
    argv = next(call for call in calls if call[0] == "/usr/bin/dig")
    assert argv[argv.index("-b") + 1] == "192.168.8.20"
    assert "+tcp" in argv
    assert "@192.168.8.10" in argv
    assert "example.com" in argv
    assert "AXFR" not in " ".join(argv)
    record = store.list_command_runs(session_id)[-1]
    assert record["check_id"] == "service.dns-query"
    assert record["metadata"]["single_check"] is True


def test_protocol_check_rejects_service_name_mismatch_before_network_io(tmp_path, monkeypatch):
    store, session_id = _store(tmp_path)
    _add_observed_service(store, session_id, [{"port": 8080, "name": "http"}])
    calls = []
    monkeypatch.setattr(
        "sf_desktop.execution.shutil.which",
        lambda program: f"/usr/bin/{program}",
    )
    executor = CommandExecutor(
        store, session_id,
        scope=ScopePolicy.from_values(["192.168.8.0/24"]),
        authorization_confirmed=True,
        process_runner=lambda argv, timeout: calls.append(tuple(argv)),
    )

    with pytest.raises(PermissionError, match="اسم البروتوكول المطلوب"):
        executor.run_service_metadata_check(
            "192.168.8.10", 8080, service_kind="ssh"
        )
    assert calls == []
    assert store.list_command_runs(session_id) == []


def test_route_lookup_is_recorded_and_used_for_egress_interface(tmp_path, monkeypatch):
    store, session_id = _store(tmp_path)
    calls = []
    monkeypatch.setattr("sf_desktop.execution.shutil.which", lambda program: f"/usr/bin/{program}")

    def fake_runner(argv, timeout):
        calls.append(tuple(argv))
        return subprocess.CompletedProcess(
            argv, 0,
            stdout="192.168.8.10 via 192.168.8.1 dev wlan0 src 192.168.8.20",
            stderr="",
        )

    executor = CommandExecutor(
        store,
        session_id,
        scope=ScopePolicy.from_values(["192.168.8.0/24"]),
        authorization_confirmed=True,
        process_runner=fake_runner,
    )
    route = executor.run_route_lookup("192.168.8.10")
    assert route.status == "success"
    assert "wlan0" in route.interpretation
    assert "192.168.8.20" in route.interpretation
    assert calls[0][1:] == ("route", "get", "192.168.8.10")
    record = store.list_command_runs(session_id)[0]
    assert record["check_id"] == "network.route-target"
    assert record["target"] == "192.168.8.10"


def test_network_scan_fails_closed_when_kernel_route_has_no_egress_device(
    tmp_path, monkeypatch
):
    store, session_id = _store(tmp_path)
    calls = []
    monkeypatch.setattr(
        "sf_desktop.execution.shutil.which",
        lambda program: f"/usr/bin/{program}",
    )

    def fake_runner(argv, timeout):
        calls.append(tuple(argv))
        return subprocess.CompletedProcess(
            argv, 2, stdout="", stderr="RTNETLINK answers: Network is unreachable"
        )

    executor = CommandExecutor(
        store,
        session_id,
        scope=ScopePolicy.from_values(["192.168.8.0/24"]),
        authorization_confirmed=True,
        process_runner=fake_runner,
    )
    with pytest.raises(RuntimeError, match="تعذر تحديد واجهة الخروج"):
        executor.run_tcp_service_scan("192.168.8.10")
    assert len(calls) == 1
    assert calls[0][1:] == ("route", "get", "192.168.8.10")
    records = store.list_command_runs(session_id)
    assert len(records) == 1
    assert records[0]["check_id"] == "network.route-target"
    assert records[0]["status"] == "failed"



def test_nmap_interpretation_records_scanner_version():
    from sf_desktop.execution import _interpret_success

    result = _interpret_success(
        "discovery.nmap-ping",
        '<nmaprun scanner="nmap" version="7.95"><host><status state="up"/>'
        '<address addr="192.168.8.10" addrtype="ipv4"/></host></nmaprun>',
    )
    assert "Nmap 7.95" in result
    assert "192.168.8.10" in result
