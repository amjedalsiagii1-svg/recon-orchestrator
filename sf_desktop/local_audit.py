"""One-click, read-only diagnostics of the current Kali device only.

This module never discovers neighboring hosts, sends packets, resolves DNS,
uses elevated privileges, or invokes a shell. It reads local interface/route
metadata and local listening sockets using a tiny fixed command allowlist.
"""
from __future__ import annotations

import ipaddress
import json
import re
import shutil
import socket
import subprocess
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Sequence

MAX_COMMAND_OUTPUT = 1024 * 1024
COMMAND_TIMEOUT_SECONDS = 5.0


@dataclass(frozen=True)
class LocalAuditSnapshot:
    collected_at: str
    hostname: str
    interfaces: tuple[dict[str, Any], ...]
    assets: tuple[dict[str, Any], ...]
    services: tuple[dict[str, Any], ...]
    default_gateway: str | None
    default_interface: str | None
    dns_servers: tuple[str, ...]
    warnings: tuple[str, ...]

    def canonical_json(self) -> str:
        return json.dumps(
            asdict(self), ensure_ascii=False, sort_keys=True, separators=(",", ":")
        )

    def fingerprint_json(self) -> str:
        """Return stable snapshot content for detecting unchanged local state.

        Collection time is intentionally excluded. Unordered OS result groups
        are sorted so their presentation order cannot create a false change.
        """
        payload = asdict(self)
        payload.pop("collected_at", None)
        payload["interfaces"] = sorted(
            (
                {
                    **item,
                    "addresses": sorted(item.get("addresses", [])),
                    "address_details": sorted(
                        item.get("address_details", []),
                        key=lambda entry: (
                            entry.get("address", ""),
                            entry.get("prefixlen", -1),
                            entry.get("scope", ""),
                        ),
                    ),
                }
                for item in payload["interfaces"]
            ),
            key=lambda item: item.get("name", ""),
        )
        payload["assets"] = sorted(
            payload["assets"], key=lambda item: item.get("ip", "")
        )
        payload["services"] = sorted(
            payload["services"],
            key=lambda item: (
                item.get("ip", ""),
                item.get("protocol", ""),
                item.get("port", 0),
                item.get("extra_info") or "",
            ),
        )
        return json.dumps(
            payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        )


def run_readonly_command(program: str, arguments: Sequence[str]) -> str:
    """Run only a fixed read-only local command, with no shell and a short timeout."""
    allowed = {
        ("ip", ("-j", "address", "show")),
        ("ip", ("-j", "route", "show", "table", "main")),
        ("ip", ("-j", "neigh", "show")),
        ("ss", ("-H", "-lntu")),
    }
    normalized = (program, tuple(arguments))
    if normalized not in allowed:
        raise ValueError("محاولة تشغيل أمر غير موجود في قائمة التشخيص المحلي")
    executable = shutil.which(program)
    if not executable:
        raise FileNotFoundError(f"الأداة المحلية غير موجودة: {program}")
    completed = subprocess.run(
        [executable, *arguments],
        shell=False,
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=COMMAND_TIMEOUT_SECONDS,
        env={"PATH": str(Path(executable).parent), "LC_ALL": "C", "LANG": "C"},
        close_fds=True,
    )
    output = completed.stdout or ""
    if len(output.encode("utf-8", errors="replace")) > MAX_COMMAND_OUTPUT:
        raise ValueError(f"خرج الأمر {program} تجاوز الحد المسموح")
    if completed.returncode != 0:
        message = (completed.stderr or "").strip()[:300]
        raise RuntimeError(message or f"انتهى الأمر {program} برمز {completed.returncode}")
    return output


def _is_local_address(value: str) -> bool:
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    return (
        not address.is_loopback
        and not address.is_unspecified
        and not address.is_multicast
        and (address.is_private or address.is_link_local)
    )


def _safe_text(value: Any, maximum: int = 253) -> str | None:
    if not isinstance(value, str):
        return None
    clean = value.strip()
    if not clean or len(clean) > maximum or any(ord(ch) < 32 for ch in clean):
        return None
    return clean


def parse_ip_address_json(raw: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    try:
        data = json.loads(raw)
    except (TypeError, json.JSONDecodeError) as exc:
        raise ValueError(f"خرج ip address ليس JSON صالحاً: {exc}") from exc
    if not isinstance(data, list):
        raise ValueError("خرج ip address يجب أن يكون قائمة")
    interfaces: list[dict[str, Any]] = []
    assets: list[dict[str, Any]] = []
    seen_ips: set[str] = set()

    for node in data[:128]:
        if not isinstance(node, dict):
            continue
        ifname = _safe_text(node.get("ifname"), 32)
        if not ifname:
            continue
        mac = _safe_text(node.get("address"), 17)
        if mac and not re.fullmatch(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", mac):
            mac = None
        operstate = _safe_text(node.get("operstate"), 20) or "UNKNOWN"
        addresses: list[str] = []
        address_details: list[dict[str, Any]] = []
        address_info = node.get("addr_info", [])
        if not isinstance(address_info, list):
            address_info = []
        for info in address_info[:64]:
            if not isinstance(info, dict):
                continue
            local = info.get("local")
            if not isinstance(local, str):
                continue
            try:
                normalized = str(ipaddress.ip_address(local))
            except ValueError:
                continue
            if _is_local_address(normalized):
                addresses.append(normalized)
                raw_prefix = info.get("prefixlen")
                prefixlen: int | None = None
                maximum_prefix = 32 if ipaddress.ip_address(normalized).version == 4 else 128
                if isinstance(raw_prefix, int) and not isinstance(raw_prefix, bool) and 0 <= raw_prefix <= maximum_prefix:
                    prefixlen = raw_prefix
                network = None
                if prefixlen is not None:
                    try:
                        network = str(ipaddress.ip_interface(f"{normalized}/{prefixlen}").network)
                    except ValueError:
                        prefixlen = None
                address_details.append({
                    "address": normalized,
                    "prefixlen": prefixlen,
                    "network": network,
                    "family": _safe_text(info.get("family"), 8),
                    "scope": _safe_text(info.get("scope"), 20),
                    "label": _safe_text(info.get("label"), 32),
                })
                if normalized not in seen_ips:
                    assets.append({
                        "ip": normalized,
                        "hostname": None,
                        "mac": mac.lower() if mac else None,
                        "vendor": None,
                        "state": "up" if operstate == "UP" else "unknown",
                    })
                    seen_ips.add(normalized)
        interfaces.append({
            "name": ifname,
            "state": operstate,
            "mac": mac.lower() if mac else None,
            "addresses": addresses,
            "address_details": address_details,
        })
    return interfaces, assets


def parse_default_route_json(raw: str) -> tuple[str | None, str | None]:
    try:
        data = json.loads(raw)
    except (TypeError, json.JSONDecodeError):
        return None, None
    if not isinstance(data, list):
        return None, None
    for route in data[:128]:
        if not isinstance(route, dict) or route.get("dst", "default") != "default":
            continue
        gateway = route.get("gateway")
        device = route.get("dev")
        try:
            if gateway:
                gateway = str(ipaddress.ip_address(gateway))
        except ValueError:
            gateway = None
        return gateway, _safe_text(device, 32)
    return None, None


def parse_local_listeners(raw: str, asset_ip: str) -> list[dict[str, Any]]:
    """Parse ss -H -lntu. Process arguments are intentionally never retained."""
    try:
        normalized_asset_ip = str(ipaddress.ip_address(asset_ip))
    except ValueError as exc:
        raise ValueError("عنوان الأصل المحلي غير صالح") from exc

    bindings: dict[tuple[str, int], set[str]] = {}
    states: dict[tuple[str, int], str] = {}
    for line in raw.splitlines()[:2000]:
        columns = line.split()
        if len(columns) < 5:
            continue
        protocol = columns[0].lower()
        if protocol not in {"tcp", "udp"}:
            continue
        state_token = columns[1].upper()
        state = "listening" if protocol == "tcp" and state_token == "LISTEN" else (
            "bound" if protocol == "udp" and state_token in {"UNCONN", "ESTAB"} else None
        )
        if state is None:
            continue
        local = columns[4]
        if local.startswith("[") and "]:" in local:
            host_part, port_part = local.rsplit(":", 1)
            host_part = host_part[1:-1]
        elif ":" in local:
            host_part, port_part = local.rsplit(":", 1)
        else:
            continue
        try:
            port = int(port_part)
        except ValueError:
            continue
        if not 1 <= port <= 65535:
            continue
        key = (protocol, port)
        bindings.setdefault(key, set()).add(host_part)
        states[key] = state

    output: list[dict[str, Any]] = []
    for (protocol, port), addresses in sorted(bindings.items()):
        output.append({
            "ip": normalized_asset_ip,
            "protocol": protocol,
            "port": port,
            "state": states[(protocol, port)],
            "name": "مستمع TCP محلي" if protocol == "tcp" else "منفذ UDP محلي مرتبط",
            "product": None,
            "version": None,
            "extra_info": "عناوين الربط المحلية: " + "، ".join(sorted(addresses)),
        })
    return output


def read_dns_servers(path: str | Path = "/etc/resolv.conf") -> tuple[str, ...]:
    servers: list[str] = []
    try:
        lines = Path(path).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return ()
    for line in lines[:256]:
        columns = line.split("#", 1)[0].split()
        if len(columns) < 2 or columns[0] != "nameserver":
            continue
        try:
            value = str(ipaddress.ip_address(columns[1]))
        except ValueError:
            continue
        if value not in servers:
            servers.append(value)
        if len(servers) >= 8:
            break
    return tuple(servers)


def collect_local_snapshot(
    command_runner: Callable[[str, Sequence[str]], str] = run_readonly_command,
    resolv_conf_path: str | Path = "/etc/resolv.conf",
) -> LocalAuditSnapshot:
    """Collect a concise read-only snapshot of this computer and its sockets."""
    warnings: list[str] = []
    try:
        address_output = command_runner("ip", ("-j", "address", "show"))
        interfaces, assets = parse_ip_address_json(address_output)
    except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as exc:
        interfaces, assets = [], []
        warnings.append(f"تعذر قراءة واجهات الشبكة: {exc}")

    if not assets:
        # Loopback is a truthful fallback for an offline or minimal environment.
        assets = [{
            "ip": "127.0.0.1",
            "hostname": socket.gethostname()[:253],
            "mac": None,
            "vendor": None,
            "state": "up",
        }]

    hostname = socket.gethostname()[:253] or "unknown"
    for asset in assets:
        asset["hostname"] = hostname

    try:
        route_output = command_runner("ip", ("-j", "route", "show", "table", "main"))
        gateway, default_interface = parse_default_route_json(route_output)
    except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as exc:
        gateway, default_interface = None, None
        warnings.append(f"تعذر قراءة المسار الافتراضي: {exc}")

    try:
        listener_output = command_runner("ss", ("-H", "-lntu"))
        services = parse_local_listeners(listener_output, assets[0]["ip"])
    except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as exc:
        services = []
        warnings.append(f"تعذر قراءة منافذ الاستماع المحلية: {exc}")

    dns = read_dns_servers(resolv_conf_path)
    if not dns:
        warnings.append("لم يتم العثور على خوادم DNS في ملف الإعداد المحلي.")

    return LocalAuditSnapshot(
        collected_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        hostname=hostname,
        interfaces=tuple(interfaces),
        assets=tuple(assets),
        services=tuple(services),
        default_gateway=gateway,
        default_interface=default_interface,
        dns_servers=dns,
        warnings=tuple(warnings),
    )

@dataclass(frozen=True)
class NeighborSnapshot:
    collected_at: str
    devices: tuple[dict[str, Any], ...]
    warnings: tuple[str, ...]


def parse_neighbor_json(raw: str) -> list[dict[str, Any]]:
    """Parse only already-cached private/local neighbors; never probe the LAN."""
    try:
        data = json.loads(raw)
    except (TypeError, json.JSONDecodeError) as exc:
        raise ValueError(f"خرج جدول الجوار ليس JSON صالحاً: {exc}") from exc
    if not isinstance(data, list):
        raise ValueError("خرج جدول الجوار يجب أن يكون قائمة")

    found: dict[str, dict[str, Any]] = {}
    active_states = {"REACHABLE", "DELAY", "PROBE", "PERMANENT"}
    excluded_states = {"FAILED", "INCOMPLETE"}
    for item in data[:2048]:
        if not isinstance(item, dict):
            continue
        destination = item.get("dst")
        try:
            address = str(ipaddress.ip_address(destination))
        except (TypeError, ValueError):
            continue
        if not _is_local_address(address):
            continue

        raw_state = item.get("state", [])
        if isinstance(raw_state, str):
            states = {raw_state.upper()}
        elif isinstance(raw_state, list):
            states = {str(value).upper() for value in raw_state if isinstance(value, str)}
        else:
            states = set()
        if states & excluded_states:
            continue

        mac = _safe_text(item.get("lladdr"), 17)
        if mac and not re.fullmatch(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", mac):
            mac = None
        state = "up" if states & active_states else "unknown"
        candidate = {
            "ip": address,
            "hostname": None,
            "mac": mac.lower() if mac else None,
            "vendor": None,
            "state": state,
        }
        previous = found.get(address)
        if previous is None or (previous.get("mac") is None and candidate["mac"]):
            found[address] = candidate
        elif previous["state"] == "unknown" and state == "up":
            found[address]["state"] = "up"

    return [found[key] for key in sorted(found, key=lambda value: (ipaddress.ip_address(value).version, int(ipaddress.ip_address(value)) ))]


def collect_neighbor_snapshot(
    command_runner: Callable[[str, Sequence[str]], str] = run_readonly_command,
) -> NeighborSnapshot:
    """Read the kernel's existing ARP/NDP neighbor cache without sending packets."""
    warnings: list[str] = []
    try:
        raw = command_runner("ip", ("-j", "neigh", "show"))
        devices = parse_neighbor_json(raw)
    except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as exc:
        devices = []
        warnings.append(f"تعذر قراءة جدول الجوار المحلي: {exc}")

    return NeighborSnapshot(
        collected_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        devices=tuple(devices),
        warnings=tuple(warnings),
    )

