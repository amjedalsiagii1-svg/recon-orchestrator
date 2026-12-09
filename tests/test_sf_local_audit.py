"""Tests for the one-click local read-only audit collector."""
import json
import subprocess

import pytest

from sf_desktop.local_audit import (
    LocalAuditSnapshot,
    collect_local_snapshot,
    parse_default_route_json,
    parse_ip_address_json,
    parse_local_listeners,
    parse_neighbor_json,
    collect_neighbor_snapshot,
    run_readonly_command,
)


def test_parser_keeps_only_private_and_link_local_addresses():
    raw = json.dumps([
        {
            "ifname": "wlan0",
            "operstate": "UP",
            "address": "aa:bb:cc:dd:ee:ff",
            "addr_info": [
                {"family": "inet", "local": "192.168.8.20", "prefixlen": 24},
                {"family": "inet", "local": "8.8.8.8", "prefixlen": 24},
                {"family": "inet", "local": "127.0.0.1", "prefixlen": 8},
                {"family": "inet6", "local": "fe80::1234", "prefixlen": 64},
            ],
        }
    ])
    interfaces, assets = parse_ip_address_json(raw)
    assert interfaces[0]["name"] == "wlan0"
    assert {item["ip"] for item in assets} == {"192.168.8.20", "fe80::1234"}
    assert assets[0]["mac"] == "aa:bb:cc:dd:ee:ff"
    details = interfaces[0]["address_details"]
    ipv4 = next(item for item in details if item["address"] == "192.168.8.20")
    ipv6 = next(item for item in details if item["address"] == "fe80::1234")
    assert ipv4["prefixlen"] == 24
    assert ipv4["network"] == "192.168.8.0/24"
    assert ipv4["family"] == "inet"
    assert ipv6["prefixlen"] == 64
    assert ipv6["network"] == "fe80::/64"


def test_default_route_parser_extracts_gateway_and_device():
    gateway, device = parse_default_route_json(
        '[{"dst":"default","gateway":"192.168.8.1","dev":"wlan0"}]'
    )
    assert gateway == "192.168.8.1"
    assert device == "wlan0"


def test_listener_parser_keeps_tcp_and_udp_ports_without_process_arguments():
    raw = (
        "tcp LISTEN 0 128 127.0.0.1:631 0.0.0.0:* users:(\"cupsd\",pid=12)\n"
        "udp UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:* users:(\"systemd-resolve\",pid=1)\n"
        "tcp ESTAB 0 0 192.168.8.20:44444 192.168.8.1:443\n"
    )
    rows = parse_local_listeners(raw, "192.168.8.20")
    assert [(row["protocol"], row["port"], row["state"]) for row in rows] == [
        ("tcp", 631, "listening"),
        ("udp", 53, "bound"),
    ]
    assert all("pid=" not in (row["extra_info"] or "") for row in rows)


def test_listener_parser_preserves_multiple_bind_addresses_for_same_port():
    raw = (
        "tcp LISTEN 0 128 127.0.0.1:8080 0.0.0.0:*\n"
        "tcp LISTEN 0 128 192.168.8.30:8080 0.0.0.0:*\n"
    )
    rows = parse_local_listeners(raw, "192.168.8.30")

    assert len(rows) == 1
    assert rows[0]["port"] == 8080
    assert "127.0.0.1" in rows[0]["extra_info"]
    assert "192.168.8.30" in rows[0]["extra_info"]


def test_collector_uses_only_fixed_local_commands_and_reads_dns(tmp_path):
    from pathlib import Path

    resolv = tmp_path / "resolv.conf"
    resolv.write_text("nameserver 192.168.8.1\nnameserver invalid\n", encoding="utf-8")
    called = []

    def fake_runner(program, arguments):
        called.append((program, tuple(arguments)))
        if program == "ip" and tuple(arguments) == ("-j", "address", "show"):
            return '[{"ifname":"eth0","operstate":"UP","addr_info":[{"local":"192.168.8.30"}]}]'
        if program == "ip":
            return '[{"dst":"default","gateway":"192.168.8.1","dev":"eth0"}]'
        if program == "ss":
            return "tcp LISTEN 0 128 0.0.0.0:8080 0.0.0.0:*"
        raise AssertionError("unexpected command")

    snapshot = collect_local_snapshot(fake_runner, resolv)
    assert snapshot.assets[0]["ip"] == "192.168.8.30"
    assert snapshot.services[0]["port"] == 8080
    assert snapshot.default_gateway == "192.168.8.1"
    assert snapshot.dns_servers == ("192.168.8.1",)
    assert called == [
        ("ip", ("-j", "address", "show")),
        ("ip", ("-j", "route", "show", "table", "main")),
        ("ss", ("-H", "-lntu")),
    ]


def test_neighbor_parser_keeps_only_private_local_cached_entries():
    raw = json.dumps([
        {"dst": "192.168.8.1", "dev": "wlan0", "lladdr": "aa:bb:cc:dd:ee:01",
         "state": ["REACHABLE"]},
        {"dst": "192.168.8.15", "dev": "wlan0", "lladdr": "aa:bb:cc:dd:ee:15",
         "state": ["STALE"]},
        {"dst": "8.8.8.8", "dev": "wlan0", "state": ["REACHABLE"]},
        {"dst": "192.168.8.22", "dev": "wlan0", "state": ["FAILED"]},
    ])
    devices = parse_neighbor_json(raw)

    assert [item["ip"] for item in devices] == ["192.168.8.1", "192.168.8.15"]
    assert devices[0]["state"] == "up"
    assert devices[1]["state"] == "unknown"
    assert devices[0]["mac"] == "aa:bb:cc:dd:ee:01"


def test_neighbor_collector_uses_only_neighbor_cache_command():
    calls = []

    def runner(program, arguments):
        calls.append((program, tuple(arguments)))
        return '[{"dst":"192.168.8.1","state":["REACHABLE"]}]'

    snapshot = collect_neighbor_snapshot(runner)
    assert snapshot.devices[0]["ip"] == "192.168.8.1"
    assert calls == [("ip", ("-j", "neigh", "show"))]


def test_command_runner_rejects_any_unlisted_command():
    with pytest.raises(ValueError):
        run_readonly_command("bash", ("-c", "echo unsafe"))


def test_snapshot_fingerprint_ignores_time_and_collection_order():
    first = LocalAuditSnapshot(
        collected_at="2026-12-09T10:00:00+00:00",
        hostname="kali",
        interfaces=(
            {"name": "wlan0", "state": "UP", "mac": None,
             "addresses": ["192.168.8.20", "fe80::20"]},
            {"name": "eth0", "state": "DOWN", "mac": None,
             "addresses": ["192.168.9.20"]},
        ),
        assets=(
            {"ip": "192.168.8.20", "hostname": "kali", "mac": None,
             "vendor": None, "state": "up"},
            {"ip": "192.168.9.20", "hostname": "kali", "mac": None,
             "vendor": None, "state": "unknown"},
        ),
        services=(
            {"ip": "192.168.8.20", "protocol": "tcp", "port": 8080,
             "state": "listening", "name": "مستمع TCP محلي",
             "product": None, "version": None, "extra_info": "0.0.0.0"},
        ),
        default_gateway="192.168.8.1",
        default_interface="wlan0",
        dns_servers=("192.168.8.1", "1.1.1.1"),
        warnings=(),
    )
    second = LocalAuditSnapshot(
        collected_at="2026-12-09T10:05:00+00:00",
        hostname="kali",
        interfaces=tuple(reversed(first.interfaces)),
        assets=tuple(reversed(first.assets)),
        services=tuple(reversed(first.services)),
        default_gateway=first.default_gateway,
        default_interface=first.default_interface,
        dns_servers=first.dns_servers,
        warnings=first.warnings,
    )

    assert first.canonical_json() != second.canonical_json()
    assert first.fingerprint_json() == second.fingerprint_json()

    changed = LocalAuditSnapshot(
        **{**first.__dict__, "default_gateway": "192.168.8.254"}
    )
    assert first.fingerprint_json() != changed.fingerprint_json()
