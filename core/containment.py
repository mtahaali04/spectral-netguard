"""Active containment engine using Linux iptables with strict safety whitelist & dry-run fallback."""

from __future__ import annotations

import ipaddress
import os
import platform
import shutil
import subprocess
import threading
import time
from collections import deque
from typing import Deque, Dict, List, Set, Tuple

from config import PROTECTED_CIDRS, discover_local_ips


class ContainmentError(Exception):
    """Raised when containment rejects an invalid or protected IP address."""

    def __init__(self, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.status_code = status_code


class ContainmentEngine:
    """Safe IP block/unblock controller with audit logging and automatic dry-run fallback."""

    def __init__(self, protected_cidrs: Tuple[str, ...] = PROTECTED_CIDRS) -> None:
        self._lock = threading.RLock()
        self._protected_networks = [ipaddress.ip_network(c, strict=False) for c in protected_cidrs]
        self._local_ips: Set[str] = set(discover_local_ips())
        self._iptables_path = shutil.which("iptables")
        is_linux = platform.system().lower() == "linux"
        is_root = hasattr(os, "geteuid") and os.geteuid() == 0
        self.dry_run: bool = not (is_linux and is_root and self._iptables_path is not None)
        self.auto_contain: bool = False
        self._blocked: Dict[str, dict] = {}
        self._audit: Deque[dict] = deque(maxlen=100)

    def _validate_and_parse(self, raw_ip: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
        try:
            addr = ipaddress.ip_address((raw_ip or "").strip())
        except ValueError as exc:
            raise ContainmentError(f"Invalid IP address: {raw_ip!r}", status_code=400) from exc
        return addr

    def is_protected(self, raw_ip: str) -> Tuple[bool, str]:
        try:
            addr = ipaddress.ip_address((raw_ip or "").strip())
        except ValueError:
            return False, ""
        if str(addr) in self._local_ips:
            return True, "local host interface"
        if addr.is_loopback:
            return True, "loopback address"
        if addr.is_link_local:
            return True, "link-local address"
        if addr.is_multicast:
            return True, "multicast address"
        if addr.is_unspecified:
            return True, "unspecified address"
        for net in self._protected_networks:
            if addr.version == net.version and addr in net:
                return True, f"protected CIDR {net}"
        return False, ""

    def is_blocked(self, ip: str) -> bool:
        with self._lock:
            return ip in self._blocked

    def _build_iptables_cmd(self, action: str, ip_str: str) -> List[str]:
        flag = "-A" if action == "block" else "-D"
        binary = self._iptables_path or "iptables"
        return [binary, flag, "INPUT", "-s", ip_str, "-j", "DROP"]

    def block_ip(self, raw_ip: str, reason: str = "Manual operator containment", triggered_by: str = "operator") -> dict:
        addr = self._validate_and_parse(raw_ip)
        ip_str = str(addr)
        protected, why = self.is_protected(ip_str)
        if protected:
            entry = {
                "timestamp": round(time.time(), 2),
                "action": "REJECTED",
                "ip": ip_str,
                "triggered_by": triggered_by,
                "dry_run": self.dry_run,
                "detail": f"Block refused: {why} is whitelisted.",
            }
            with self._lock:
                self._audit.appendleft(entry)
            raise ContainmentError(f"Refused to block {ip_str}: {why} is protected by whitelist.", status_code=403)

        cmd = self._build_iptables_cmd("block", ip_str)
        with self._lock:
            if ip_str in self._blocked:
                return {"ip": ip_str, "already_blocked": True, "dry_run": self.dry_run, "command": " ".join(cmd)}

            if not self.dry_run:
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
                if proc.returncode != 0:
                    err = proc.stderr.strip() or f"iptables exited {proc.returncode}"
                    raise ContainmentError(f"iptables block failed: {err}", status_code=500)

            record = {
                "ip": ip_str,
                "reason": reason.strip() or "Anomaly containment",
                "triggered_by": triggered_by,
                "blocked_at": round(time.time(), 2),
                "dry_run": self.dry_run,
                "command": " ".join(cmd),
            }
            self._blocked[ip_str] = record
            self._audit.appendleft(
                {
                    "timestamp": record["blocked_at"],
                    "action": "BLOCK" if not self.dry_run else "DRY_RUN_BLOCK",
                    "ip": ip_str,
                    "triggered_by": triggered_by,
                    "dry_run": self.dry_run,
                    "detail": f"{record['reason']} — {record['command']}",
                }
            )
            return record

    def unblock_ip(self, raw_ip: str, triggered_by: str = "operator") -> dict:
        addr = self._validate_and_parse(raw_ip)
        ip_str = str(addr)
        cmd = self._build_iptables_cmd("unblock", ip_str)
        with self._lock:
            if ip_str not in self._blocked:
                raise ContainmentError(f"IP {ip_str} is not currently blocked.", status_code=404)
            if not self.dry_run:
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
                if proc.returncode != 0:
                    err = proc.stderr.strip() or f"iptables exited {proc.returncode}"
                    raise ContainmentError(f"iptables unblock failed: {err}", status_code=500)
            self._blocked.pop(ip_str, None)
            entry = {
                "timestamp": round(time.time(), 2),
                "action": "UNBLOCK" if not self.dry_run else "DRY_RUN_UNBLOCK",
                "ip": ip_str,
                "triggered_by": triggered_by,
                "dry_run": self.dry_run,
                "detail": f"Rule removed — {' '.join(cmd)}",
            }
            self._audit.appendleft(entry)
            return {"ip": ip_str, "unblocked": True, "dry_run": self.dry_run, "command": " ".join(cmd)}

    def set_auto_contain(self, enabled: bool) -> bool:
        with self._lock:
            self.auto_contain = bool(enabled)
            self._audit.appendleft(
                {
                    "timestamp": round(time.time(), 2),
                    "action": "POLICY",
                    "ip": "-",
                    "triggered_by": "operator",
                    "dry_run": self.dry_run,
                    "detail": f"Auto-containment {'enabled' if self.auto_contain else 'disabled'}.",
                }
            )
            return self.auto_contain

    def get_state(self) -> dict:
        with self._lock:
            return {
                "dry_run": self.dry_run,
                "mode_label": "Dry-Run Fallback (Non-Root/Windows)" if self.dry_run else "Live iptables",
                "auto_contain": self.auto_contain,
                "blocked": sorted(self._blocked.values(), key=lambda r: r["blocked_at"], reverse=True),
                "protected_cidrs": [str(n) for n in self._protected_networks],
                "local_ips": sorted(self._local_ips),
                "audit_log": list(self._audit)[:40],
            }
