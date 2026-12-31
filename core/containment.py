"""Active IPS containment engine with dual backends (nftables/iptables + virtual SIM/PCAP)."""

from __future__ import annotations

import ipaddress
import os
import platform
import re
import shutil
import subprocess
import threading
import time
from collections import deque
from typing import Deque, Dict, List, Optional, Set, Tuple

from config import (
    AUDIT_MAX_ENTRIES,
    CONTAINMENT_AUTO_TTL_SEC,
    CONTAINMENT_DEFAULT_MODE,
    CONTAINMENT_MODES,
    CONTAINMENT_TEST_TARGET,
    NFT_TABLE,
    P_SCORE_CRITICAL,
    PROTECTED_CIDRS,
    SHAPE_BURST,
    SHAPE_RATE_PPS,
    discover_default_gateways,
    discover_local_ips,
)

_MODE_LABELS = {
    "monitor": "Monitor",
    "semi_auto": "Semi-Auto",
    "armed_auto": "Armed Auto",
}


class ContainmentError(Exception):
    """Raised when containment rejects an invalid, protected, or failed operation."""

    def __init__(self, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.status_code = status_code


def _safe_chain_name(ip_str: str) -> str:
    return "sng_" + re.sub(r"[^a-zA-Z0-9]", "_", ip_str)[:20]


def _format_cmd(argv: List[str]) -> str:
    return " ".join(argv)


class ContainmentEngine:
    """Detect -> Decide -> Contain -> Rollback IPS controller.

    - LIVE mode on Linux root prefers ``nftables`` (O(1) ``@blocked_ips`` sets) and
      falls back automatically to ``iptables`` / ``ip6tables`` when ``nft`` is absent.
    - SIM / PCAP (or non-root / Windows) runs a real in-process Virtual IPS interceptor:
      ``DROP`` isolates both src and dst; ``SHAPE`` applies a per-IP token bucket.
    """

    def __init__(
        self,
        protected_cidrs: Tuple[str, ...] = PROTECTED_CIDRS,
        *,
        default_mode: str = CONTAINMENT_DEFAULT_MODE,
        auto_ttl_sec: float = CONTAINMENT_AUTO_TTL_SEC,
        shape_rate_pps: float = SHAPE_RATE_PPS,
        shape_burst: int = SHAPE_BURST,
        firewall_backend: Optional[str] = None,
    ) -> None:
        self._lock = threading.RLock()
        self._protected_networks = [ipaddress.ip_network(c, strict=False) for c in protected_cidrs]
        self._local_ips: Set[str] = set(discover_local_ips())
        self._gateways: Set[str] = set(discover_default_gateways())

        self._nft_path = shutil.which("nft")
        self._iptables_path = shutil.which("iptables")
        self._ip6tables_path = shutil.which("ip6tables")
        is_linux = platform.system().lower() == "linux"
        is_root = hasattr(os, "geteuid") and os.geteuid() == 0

        if firewall_backend is not None:
            if firewall_backend not in ("nftables", "iptables", "none"):
                raise ValueError(f"Unsupported firewall_backend: {firewall_backend!r}")
            self.firewall: Optional[str] = None if firewall_backend == "none" else firewall_backend
        elif is_linux and is_root and self._nft_path is not None:
            self.firewall = "nftables"
        elif is_linux and is_root and self._iptables_path is not None:
            self.firewall = "iptables"
        else:
            self.firewall = None

        self.dry_run: bool = self.firewall is None or not (is_linux and is_root)
        self.mode: str = default_mode if default_mode in CONTAINMENT_MODES else CONTAINMENT_DEFAULT_MODE
        self.ingest_mode: str = "sim"
        self.auto_ttl_sec: float = max(0.0, float(auto_ttl_sec))
        self.shape_rate_pps: float = max(0.5, float(shape_rate_pps))
        self.shape_burst: int = max(1, int(shape_burst))

        self._rules: Dict[str, dict] = {}
        self._audit: Deque[dict] = deque(maxlen=AUDIT_MAX_ENTRIES)
        self._seq: int = 0
        self._stats: Dict[str, int] = {
            "packets_inspected": 0,
            "packets_dropped": 0,
            "packets_shaped": 0,
        }
        self._alert_seen: Dict[str, float] = {}
        self._nft_ready: bool = False

    # ------------------------------------------------------------------
    # Properties & policy controls
    # ------------------------------------------------------------------

    @property
    def auto_contain(self) -> bool:
        return self.mode == "armed_auto"

    @property
    def active_backend(self) -> str:
        if self.ingest_mode == "live" and not self.dry_run and self.firewall is not None:
            return self.firewall
        return "virtual"

    def set_auto_contain(self, enabled: bool) -> bool:
        new_mode = "armed_auto" if enabled else "semi_auto"
        self.set_mode(new_mode, triggered_by="operator")
        return self.auto_contain

    def set_mode(self, mode: str, triggered_by: str = "operator") -> str:
        norm = (mode or "").strip().lower()
        if norm not in CONTAINMENT_MODES:
            raise ValueError(f"Mode must be one of {CONTAINMENT_MODES}.")
        with self._lock:
            self.mode = norm
            label = _MODE_LABELS.get(norm, norm)
            self._append_audit(
                action="SYSTEM",
                target_ip="-",
                reason=f"Containment mode \u2192 {label}",
                backend=self.active_backend,
                triggered_by=triggered_by,
                outcome="policy",
            )
            return self.mode

    def set_ingest_mode(self, mode: str) -> None:
        norm = (mode or "").strip().lower()
        if norm in ("sim", "pcap", "live"):
            with self._lock:
                self.ingest_mode = norm

    def update_settings(
        self,
        auto_ttl_sec: Optional[float] = None,
        shape_rate_pps: Optional[float] = None,
        shape_burst: Optional[int] = None,
    ) -> dict:
        with self._lock:
            changes: List[str] = []
            if auto_ttl_sec is not None:
                val = max(0.0, min(3600.0, float(auto_ttl_sec)))
                self.auto_ttl_sec = val
                changes.append(f"TTL={int(val)}s" if val > 0 else "TTL=never")
            if shape_rate_pps is not None:
                val = max(0.5, min(1000.0, float(shape_rate_pps)))
                self.shape_rate_pps = round(val, 2)
                changes.append(f"rate={self.shape_rate_pps} pps")
            if shape_burst is not None:
                val = max(1, min(1000, int(shape_burst)))
                self.shape_burst = val
                changes.append(f"burst={val}")
            if changes:
                self._append_audit(
                    action="SYSTEM",
                    target_ip="-",
                    reason=f"Policy updated: {', '.join(changes)}",
                    backend=self.active_backend,
                    triggered_by="operator",
                    outcome="policy",
                )
            return {
                "auto_ttl_sec": self.auto_ttl_sec,
                "shape_rate_pps": self.shape_rate_pps,
                "shape_burst": self.shape_burst,
            }

    # ------------------------------------------------------------------
    # Validation & non-bypassable protected allowlist
    # ------------------------------------------------------------------

    def _validate_and_parse(self, raw_ip: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
        try:
            return ipaddress.ip_address((raw_ip or "").strip())
        except ValueError as exc:
            raise ContainmentError(f"Invalid IP address: {raw_ip!r}", status_code=400) from exc

    def is_protected(self, raw_ip: str) -> Tuple[bool, str]:
        try:
            addr = ipaddress.ip_address((raw_ip or "").strip())
        except ValueError:
            return False, ""
        ip_str = str(addr)
        if ip_str in self._local_ips:
            return True, "local host interface"
        if ip_str in self._gateways:
            return True, "default gateway"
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

    def _guard(self, ip_str: str, triggered_by: str) -> None:
        protected, why = self.is_protected(ip_str)
        if protected:
            with self._lock:
                self._append_audit(
                    action="ALERT",
                    target_ip=ip_str,
                    reason=f"Containment refused: {why} is on the protected allowlist.",
                    backend=self.active_backend,
                    triggered_by=triggered_by,
                    outcome="rejected",
                )
            raise ContainmentError(
                f"Refused to contain {ip_str}: {why} is protected by allowlist.",
                status_code=403,
            )

    def is_blocked(self, ip: str) -> bool:
        with self._lock:
            return ip in self._rules

    def rule_for(self, ip: str) -> Optional[dict]:
        with self._lock:
            rule = self._rules.get(ip)
            if rule is None:
                return None
            return self._public_rule(rule, time.time())

    # ------------------------------------------------------------------
    # Audit helpers
    # ------------------------------------------------------------------

    def _append_audit(
        self,
        *,
        action: str,
        target_ip: str,
        reason: str,
        backend: str,
        packets_intercepted: int = 0,
        ttl_remaining: Optional[float] = None,
        triggered_by: str = "operator",
        outcome: str = "applied",
        rule_action: Optional[str] = None,
    ) -> dict:
        self._seq += 1
        entry = {
            "id": self._seq,
            "timestamp": round(time.time(), 2),
            "action": action,
            "target_ip": target_ip,
            "reason": reason,
            "backend": backend,
            "packets_intercepted": int(packets_intercepted),
            "ttl_remaining": None if ttl_remaining is None else round(max(0.0, float(ttl_remaining)), 1),
            "triggered_by": triggered_by,
            "outcome": outcome,
            "rule_action": rule_action,
            "dry_run": backend == "virtual" or self.dry_run,
            # Legacy field aliases for backward compatibility
            "ip": target_ip,
            "detail": reason,
        }
        self._audit.appendleft(entry)
        return entry

    def log_alert(
        self,
        ip: str,
        reason: str,
        key: str,
        outcome: str = "detected",
        dedupe_sec: float = 60.0,
    ) -> Optional[dict]:
        now = time.time()
        with self._lock:
            last = self._alert_seen.get(key, 0.0)
            if now - last < dedupe_sec:
                return None
            self._alert_seen[key] = now
            return self._append_audit(
                action="ALERT",
                target_ip=ip,
                reason=reason,
                backend=self.active_backend,
                triggered_by="detector",
                outcome=outcome,
            )

    def _public_rule(self, rule: dict, now: float) -> dict:
        pub = {k: v for k, v in rule.items() if not k.startswith("_")}
        expires_at = rule.get("expires_at")
        pub["ttl_remaining"] = None if expires_at is None else round(max(0.0, expires_at - now), 1)
        pub["blocked_at"] = rule["created_at"]
        pub["command"] = " ; ".join(rule.get("commands", []))
        return pub

    # ------------------------------------------------------------------
    # Firewall command builders & executor (never shell=True)
    # ------------------------------------------------------------------

    def _build_fw_commands(
        self,
        action: str,
        op: str,
        ip_str: str,
        backend: str,
        *,
        ttl_sec: Optional[float] = None,
        rate_pps: Optional[float] = None,
        burst: Optional[int] = None,
    ) -> List[List[str]]:
        if backend == "virtual":
            return [["virtual", action.lower(), ip_str]]

        addr = ipaddress.ip_address(ip_str)
        is_v6 = addr.version == 6
        rate = max(0.5, float(rate_pps if rate_pps is not None else self.shape_rate_pps))
        b = max(1, int(burst if burst is not None else self.shape_burst))

        if backend == "nftables":
            nft = self._nft_path or "nft"
            family = "ip6" if is_v6 else "ip"
            set_name = "blocked_ips6" if is_v6 else "blocked_ips"
            if action == "DROP":
                if op == "add":
                    elem = f"{{ {ip_str} timeout {int(ttl_sec)}s }}" if ttl_sec and ttl_sec > 0 else f"{{ {ip_str} }}"
                    return [[nft, "add", "element", "inet", NFT_TABLE, set_name, elem]]
                return [[nft, "delete", "element", "inet", NFT_TABLE, set_name, f"{{ {ip_str} }}"]]
            # SHAPE
            comment = f"sng-shape-{ip_str}"
            if op == "add":
                rate_int = max(1, int(round(rate)))
                return [[
                    nft, "add", "rule", "inet", NFT_TABLE, "input",
                    family, "saddr", ip_str,
                    "limit", "rate", "over", f"{rate_int}/second",
                    "burst", str(b), "packets",
                    "drop", "comment", f'"{comment}"',
                ]]
            return [[nft, "-a", "list", "chain", "inet", NFT_TABLE, "input", "#delete", comment]]

        # iptables / ip6tables
        ipt = (self._ip6tables_path or "ip6tables") if is_v6 else (self._iptables_path or "iptables")
        flag = "-I" if op == "add" else "-D"
        if action == "DROP":
            return [
                [ipt, flag, "INPUT", "-s", ip_str, "-j", "DROP"],
                [ipt, flag, "OUTPUT", "-d", ip_str, "-j", "DROP"],
            ]
        rate_int = max(1, int(round(rate)))
        return [[
            ipt, flag, "INPUT", "-s", ip_str,
            "-m", "hashlimit",
            "--hashlimit-above", f"{rate_int}/second",
            "--hashlimit-burst", str(b),
            "--hashlimit-mode", "srcip",
            "--hashlimit-name", _safe_chain_name(ip_str),
            "-j", "DROP",
        ]]

    def _exec(self, argv: List[str], *, context: str) -> subprocess.CompletedProcess:
        try:
            proc = subprocess.run(argv, capture_output=True, text=True, timeout=5)
        except (OSError, subprocess.SubprocessError) as exc:
            self._append_audit(
                action="ALERT",
                target_ip="-",
                reason=f"{context} error: {exc}",
                backend=self.active_backend,
                triggered_by="firewall",
                outcome="error",
            )
            raise ContainmentError(f"{context} failed: {exc}", status_code=500) from exc
        if proc.returncode != 0:
            err = (proc.stderr or "").strip() or f"{argv[0]} exited {proc.returncode}"
            self._append_audit(
                action="ALERT",
                target_ip="-",
                reason=f"{context} failed: {err}",
                backend=self.active_backend,
                triggered_by="firewall",
                outcome="error",
            )
            raise ContainmentError(f"{context} failed: {err}", status_code=500)
        return proc

    def _ensure_nft_base(self) -> None:
        if self._nft_ready:
            return
        nft = self._nft_path or "nft"
        setup_cmds = [
            [nft, "add", "table", "inet", NFT_TABLE],
            [nft, "add", "set", "inet", NFT_TABLE, "blocked_ips", "{ type ipv4_addr; flags timeout; }"],
            [nft, "add", "set", "inet", NFT_TABLE, "blocked_ips6", "{ type ipv6_addr; flags timeout; }"],
            [nft, "add", "chain", "inet", NFT_TABLE, "input", "{ type filter hook input priority -10; policy accept; }"],
            [nft, "add", "chain", "inet", NFT_TABLE, "output", "{ type filter hook output priority -10; policy accept; }"],
            [nft, "add", "rule", "inet", NFT_TABLE, "input", "ip", "saddr", "@blocked_ips", "drop"],
            [nft, "add", "rule", "inet", NFT_TABLE, "output", "ip", "daddr", "@blocked_ips", "drop"],
            [nft, "add", "rule", "inet", NFT_TABLE, "input", "ip6", "saddr", "@blocked_ips6", "drop"],
            [nft, "add", "rule", "inet", NFT_TABLE, "output", "ip6", "daddr", "@blocked_ips6", "drop"],
        ]
        for cmd in setup_cmds:
            self._exec(cmd, context="nftables init")
        self._nft_ready = True

    def _delete_nft_shape_rule(self, ip_str: str) -> List[str]:
        nft = self._nft_path or "nft"
        comment = f"sng-shape-{ip_str}"
        proc = self._exec([nft, "-a", "list", "chain", "inet", NFT_TABLE, "input"], context="nftables list")
        deleted: List[str] = []
        for line in proc.stdout.splitlines():
            if comment in line:
                match = re.search(r"#\s*handle\s+(\d+)", line)
                if match:
                    handle = match.group(1)
                    cmd = [nft, "delete", "rule", "inet", NFT_TABLE, "input", "handle", handle]
                    self._exec(cmd, context="nftables delete shape")
                    deleted.append(_format_cmd(cmd))
        return deleted

    def _remove_fw_rule(self, rule: dict) -> List[str]:
        backend = rule["backend"]
        if backend == "virtual":
            return [_format_cmd(["virtual", "remove", rule["action"].lower(), rule["ip"]])]
        if backend == "nftables" and rule["action"] == "SHAPE":
            return self._delete_nft_shape_rule(rule["ip"])
        cmds = self._build_fw_commands(
            rule["action"],
            "delete",
            rule["ip"],
            backend,
            rate_pps=rule.get("rate_pps"),
            burst=rule.get("burst"),
        )
        executed: List[str] = []
        for cmd in cmds:
            self._exec(cmd, context=f"{backend} delete")
            executed.append(_format_cmd(cmd))
        return executed

    # ------------------------------------------------------------------
    # Rule lifecycle: DROP / SHAPE / UNBLOCK / RELEASE ALL / TTL EXPIRY
    # ------------------------------------------------------------------

    def _apply(
        self,
        raw_ip: str,
        action: str,
        reason: str,
        triggered_by: str,
        ttl_sec: Optional[float],
        rate_pps: Optional[float] = None,
        burst: Optional[int] = None,
    ) -> dict:
        addr = self._validate_and_parse(raw_ip)
        ip_str = str(addr)
        self._guard(ip_str, triggered_by)

        now = time.time()
        use_ttl = self.auto_ttl_sec if ttl_sec is None and triggered_by == "auto" else ttl_sec
        eff_ttl: Optional[float] = float(use_ttl) if use_ttl is not None and float(use_ttl) > 0 else None
        eff_rate = round(max(0.5, float(rate_pps if rate_pps is not None else self.shape_rate_pps)), 2)
        eff_burst = max(1, int(burst if burst is not None else self.shape_burst))

        with self._lock:
            existing = self._rules.get(ip_str)
            if existing is not None and existing["action"] == action:
                pub = self._public_rule(existing, now)
                pub["already_contained"] = True
                pub["already_blocked"] = True
                return pub

            replaced_from: Optional[str] = None
            if existing is not None:
                replaced_from = existing["action"]
                self._remove_fw_rule(existing)
                self._rules.pop(ip_str, None)

            backend = self.active_backend
            cmds = self._build_fw_commands(
                action,
                "add",
                ip_str,
                backend,
                ttl_sec=eff_ttl,
                rate_pps=eff_rate if action == "SHAPE" else None,
                burst=eff_burst if action == "SHAPE" else None,
            )
            if backend != "virtual":
                if backend == "nftables":
                    self._ensure_nft_base()
                for cmd in cmds:
                    self._exec(cmd, context=f"{backend} {action.lower()}")

            clean_reason = (reason or "Anomaly containment").strip()
            if replaced_from:
                clean_reason = f"{clean_reason} (replaced {replaced_from})"

            rule = {
                "ip": ip_str,
                "action": action,
                "reason": clean_reason,
                "triggered_by": triggered_by,
                "created_at": round(now, 2),
                "ttl_sec": eff_ttl,
                "expires_at": round(now + eff_ttl, 2) if eff_ttl is not None else None,
                "rate_pps": eff_rate if action == "SHAPE" else None,
                "burst": eff_burst if action == "SHAPE" else None,
                "backend": backend,
                "dry_run": backend == "virtual" or self.dry_run,
                "commands": [_format_cmd(c) for c in cmds],
                "packets_intercepted": 0,
                "packets_passed": 0,
                "_tokens": float(eff_burst),
                "_last_ts": None,
                "_hw_ts": float("-inf"),
            }
            self._rules[ip_str] = rule

            audit_action = "AUTO" if triggered_by == "auto" else action
            self._append_audit(
                action=audit_action,
                target_ip=ip_str,
                reason=clean_reason,
                backend=backend,
                packets_intercepted=0,
                ttl_remaining=eff_ttl,
                triggered_by=triggered_by,
                outcome="applied",
                rule_action=action,
            )
            return self._public_rule(rule, now)

    def drop_ip(
        self,
        raw_ip: str,
        reason: str = "Manual operator containment",
        triggered_by: str = "operator",
        ttl_sec: Optional[float] = None,
    ) -> dict:
        return self._apply(raw_ip, "DROP", reason, triggered_by, ttl_sec)

    block_ip = drop_ip

    def shape_ip(
        self,
        raw_ip: str,
        rate_pps: Optional[float] = None,
        burst: Optional[int] = None,
        reason: str = "Manual SYN rate-limit",
        triggered_by: str = "operator",
        ttl_sec: Optional[float] = None,
    ) -> dict:
        return self._apply(raw_ip, "SHAPE", reason, triggered_by, ttl_sec, rate_pps=rate_pps, burst=burst)

    def unblock_ip(
        self,
        raw_ip: str,
        triggered_by: str = "operator",
        reason: str = "Operator rollback",
    ) -> dict:
        addr = self._validate_and_parse(raw_ip)
        ip_str = str(addr)
        with self._lock:
            rule = self._rules.get(ip_str)
            if rule is None:
                raise ContainmentError(f"IP {ip_str} is not currently contained.", status_code=404)
            cmds = self._remove_fw_rule(rule)
            self._rules.pop(ip_str, None)
            intercepted = int(rule.get("packets_intercepted", 0))
            self._append_audit(
                action="UNBLOCK",
                target_ip=ip_str,
                reason=f"{reason} (removed {rule['action']}, intercepted {intercepted} pkts)",
                backend=rule["backend"],
                packets_intercepted=intercepted,
                ttl_remaining=None,
                triggered_by=triggered_by,
                outcome="applied",
                rule_action=rule["action"],
            )
            return {
                "ip": ip_str,
                "unblocked": True,
                "dry_run": rule["dry_run"],
                "action_removed": rule["action"],
                "packets_intercepted": intercepted,
                "commands": cmds,
                "command": " ; ".join(cmds),
            }

    def release_all(self, triggered_by: str = "operator") -> dict:
        with self._lock:
            ips = list(self._rules.keys())
            released: List[str] = []
            for ip_str in ips:
                self.unblock_ip(ip_str, triggered_by=triggered_by, reason="Release-all panic reset")
                released.append(ip_str)
            return {"released": released, "count": len(released)}

    def expire_rules(self, now: Optional[float] = None) -> List[str]:
        ref = time.time() if now is None else float(now)
        with self._lock:
            expired = [
                ip_str
                for ip_str, rule in self._rules.items()
                if rule.get("expires_at") is not None and rule["expires_at"] <= ref
            ]
            for ip_str in expired:
                self.unblock_ip(ip_str, triggered_by="ttl", reason="TTL expired")
            return expired

    def auto_contain_flow(self, flow: dict) -> Optional[dict]:
        with self._lock:
            if self.mode != "armed_auto":
                return None
            if flow.get("severity") != "critical":
                return None
            src_ip = flow.get("src_ip", "")
            if not src_ip or src_ip in self._rules:
                return None
            classification = flow.get("classification", "")
            p_score = float(flow.get("p_score", 0.0))
            dom_freq = float(flow.get("dominant_freq", 0.0))
            flags = flow.get("flags") or {}
            syn_rate = float(flags.get("syn_rate_active", 0.0))
            syn_ratio = float(flags.get("syn_ack_ratio", 0.0))

        protected, why = self.is_protected(src_ip)
        if protected:
            self.log_alert(
                src_ip,
                f"Auto-contain skipped: {why} is on the protected allowlist.",
                key=f"allowlist:{src_ip}",
                outcome="rejected",
                dedupe_sec=60.0,
            )
            return None

        ttl = self.auto_ttl_sec if self.auto_ttl_sec > 0 else None
        try:
            if classification == "DDOS_SYN_FLOOD":
                return self.shape_ip(
                    src_ip,
                    rate_pps=self.shape_rate_pps,
                    burst=self.shape_burst,
                    reason=f"Auto-shape SYN flood ({syn_rate:.1f} SYN/s, ratio {syn_ratio:.1f}\u00d7)",
                    triggered_by="auto",
                    ttl_sec=ttl,
                )
            if classification == "C2_BEACON" and p_score >= P_SCORE_CRITICAL:
                return self.drop_ip(
                    src_ip,
                    reason=f"Auto-drop C2 beacon (P={p_score:.0f}, f0={dom_freq:.2f} Hz)",
                    triggered_by="auto",
                    ttl_sec=ttl,
                )
        except ContainmentError:
            return None
        return None

    # ------------------------------------------------------------------
    # Virtual IPS packet interceptor (real suppression / shaping)
    # ------------------------------------------------------------------

    @staticmethod
    def _eval_packet_against_rule(pkt, rule: dict, bucket_state: Optional[dict] = None) -> Optional[str]:
        """Return 'DROP' | 'SHAPE' if intercepted, else None if admitted."""
        action = rule["action"]
        target = rule["ip"]
        if action == "DROP":
            if pkt.src_ip == target or pkt.dst_ip == target:
                return "DROP"
            return None

        # SHAPE matches sender IP only and applies a packet-timestamp token bucket
        if pkt.src_ip != target:
            return None
        state = bucket_state if bucket_state is not None else rule
        rate = float(rule.get("rate_pps") or SHAPE_RATE_PPS)
        burst = float(rule.get("burst") or SHAPE_BURST)
        ts = float(pkt.timestamp)
        last_ts = state.get("_last_ts")
        if last_ts is None:
            tokens = burst
        else:
            tokens = min(burst, float(state.get("_tokens", burst)) + max(0.0, ts - last_ts) * rate)
        state["_last_ts"] = ts
        if tokens >= 1.0:
            state["_tokens"] = tokens - 1.0
            return None
        state["_tokens"] = tokens
        return "SHAPE"

    def admit(self, pkt) -> bool:
        with self._lock:
            self._stats["packets_inspected"] += 1
            if not self._rules:
                return True
            src_rule = self._rules.get(pkt.src_ip)
            dst_rule = self._rules.get(pkt.dst_ip) if pkt.dst_ip != pkt.src_ip else None
            for rule in (src_rule, dst_rule):
                if rule is None:
                    continue
                verdict = self._eval_packet_against_rule(pkt, rule)
                if verdict == "DROP":
                    rule["packets_intercepted"] += 1
                    self._stats["packets_dropped"] += 1
                    return False
                if verdict == "SHAPE":
                    rule["packets_intercepted"] += 1
                    self._stats["packets_shaped"] += 1
                    return False
                rule["packets_passed"] += 1
            return True

    def filter_packets(self, packets: list) -> list:
        if not packets:
            return packets
        with self._lock:
            if not self._rules:
                self._stats["packets_inspected"] += len(packets)
                return packets
            kept = []
            for pkt in packets:
                self._stats["packets_inspected"] += 1
                src_rule = self._rules.get(pkt.src_ip)
                dst_rule = self._rules.get(pkt.dst_ip) if pkt.dst_ip != pkt.src_ip else None
                intercepted = False
                for rule in (src_rule, dst_rule):
                    if rule is None:
                        continue
                    verdict = self._eval_packet_against_rule(pkt, rule)
                    if verdict == "DROP":
                        rule["packets_intercepted"] += 1
                        self._stats["packets_dropped"] += 1
                        intercepted = True
                        break
                    if verdict == "SHAPE":
                        rule["packets_intercepted"] += 1
                        self._stats["packets_shaped"] += 1
                        intercepted = True
                        break
                    rule["packets_passed"] += 1
                if not intercepted:
                    kept.append(pkt)
            return kept

    def filter_window(self, packets: list) -> list:
        """Deterministic window filter for PCAP replay rebuilds without double-counting."""
        if not packets:
            return packets
        with self._lock:
            if not self._rules:
                return packets
            local_buckets: Dict[str, dict] = {
                ip: {"_tokens": float(r.get("burst") or self.shape_burst), "_last_ts": None}
                for ip, r in self._rules.items()
            }
            new_max_ts: Dict[str, float] = {}
            kept = []
            for pkt in packets:
                src_rule = self._rules.get(pkt.src_ip)
                dst_rule = self._rules.get(pkt.dst_ip) if pkt.dst_ip != pkt.src_ip else None
                intercepted = False
                for rule in (src_rule, dst_rule):
                    if rule is None:
                        continue
                    ip_key = rule["ip"]
                    verdict = self._eval_packet_against_rule(pkt, rule, bucket_state=local_buckets[ip_key])
                    if pkt.timestamp > new_max_ts.get(ip_key, float("-inf")):
                        new_max_ts[ip_key] = pkt.timestamp
                    if verdict is not None:
                        if pkt.timestamp > rule["_hw_ts"]:
                            rule["packets_intercepted"] += 1
                            if verdict == "DROP":
                                self._stats["packets_dropped"] += 1
                            else:
                                self._stats["packets_shaped"] += 1
                        intercepted = True
                        break
                if not intercepted:
                    kept.append(pkt)
            for ip_key, ts in new_max_ts.items():
                if ts > self._rules[ip_key]["_hw_ts"]:
                    self._rules[ip_key]["_hw_ts"] = ts
            return kept

    # ------------------------------------------------------------------
    # Safe, reversible dry-run self-test
    # ------------------------------------------------------------------

    def run_self_test(self) -> dict:
        from core.capture import PacketEvent

        target = CONTAINMENT_TEST_TARGET
        checks: List[dict] = []

        # 1. Target is not protected
        tgt_prot, _ = self.is_protected(target)
        checks.append({
            "name": "target_not_protected",
            "passed": not tgt_prot,
            "detail": f"{target} is eligible for synthetic dry-run." if not tgt_prot else f"{target} unexpectedly protected.",
        })

        # 2. Loopback is protected
        lo_prot, lo_why = self.is_protected("127.0.0.1")
        checks.append({
            "name": "allowlist_protects_loopback",
            "passed": lo_prot,
            "detail": f"127.0.0.1 refused ({lo_why})." if lo_prot else "Loopback allowlist check failed.",
        })

        # 3. Synthetic DROP test (20 SYNs, 0.05s spacing)
        temp_drop = {"ip": target, "action": "DROP"}
        drop_pkts = [
            PacketEvent(1000.0 + i * 0.05, target, "10.20.0.10", 40000 + i, 443, "TCP", 60, 0x02, "test")
            for i in range(20)
        ]
        drop_intercepted = sum(1 for p in drop_pkts if self._eval_packet_against_rule(p, temp_drop) == "DROP")
        checks.append({
            "name": "virtual_drop_intercepts_all",
            "passed": drop_intercepted == 20,
            "detail": f"DROP intercepted {drop_intercepted}/20 synthetic packets.",
        })

        # 4. Synthetic SHAPE test (50 SYNs over 2.0s)
        rate = self.shape_rate_pps
        burst = self.shape_burst
        temp_shape = {"ip": target, "action": "SHAPE", "rate_pps": rate, "burst": burst, "_tokens": float(burst), "_last_ts": None}
        shape_pkts = [
            PacketEvent(2000.0 + i * (2.0 / 50.0), target, "10.20.0.10", 41000 + i, 80, "TCP", 60, 0x02, "test")
            for i in range(50)
        ]
        shape_passed = sum(1 for p in shape_pkts if self._eval_packet_against_rule(p, temp_shape) is None)
        shape_dropped = 50 - shape_passed
        shape_cap = burst + rate * 2.0 + 1.0
        checks.append({
            "name": "virtual_shape_throttles_flood",
            "passed": shape_passed <= shape_cap and shape_dropped > 0,
            "detail": f"SHAPE passed {shape_passed}/50, throttled {shape_dropped} @ {rate} pps (burst {burst}).",
        })

        # 5. Firewall command preview
        preview_backend = self.firewall or "nftables"
        preview_cmds = [
            _format_cmd(c)
            for c in self._build_fw_commands("DROP", "add", target, preview_backend, ttl_sec=60.0)
            + self._build_fw_commands("SHAPE", "add", target, preview_backend, rate_pps=rate, burst=burst)
        ]
        checks.append({
            "name": "firewall_command_preview",
            "passed": len(preview_cmds) >= 2,
            "detail": f"{preview_backend}: {len(preview_cmds)} command(s) rendered.",
        })

        # 6. Zero lingering rules
        with self._lock:
            lingering = target in self._rules
            ok = all(c["passed"] for c in checks) and not lingering
            checks.append({
                "name": "zero_lingering_rules",
                "passed": not lingering,
                "detail": "0 lingering rules left in containment table." if not lingering else f"{target} remained in rules.",
            })
            reason = (
                f"Self-test passed: DROP {drop_intercepted}/20 intercepted, "
                f"SHAPE passed {shape_passed}/50 @ {rate} pps, allowlist OK, 0 lingering rules"
                if ok
                else "Self-test reported a failure — inspect check details."
            )
            entry = self._append_audit(
                action="DRY_RUN",
                target_ip=target,
                reason=reason,
                backend=self.active_backend,
                packets_intercepted=drop_intercepted + shape_dropped,
                triggered_by="self-test",
                outcome="passed" if ok else "failed",
            )

        return {
            "ok": ok,
            "target_ip": target,
            "checks": checks,
            "lingering_rules": 1 if lingering else 0,
            "backend": self.active_backend,
            "commands_preview": preview_cmds,
            "entry": entry,
        }

    # ------------------------------------------------------------------
    # State snapshots & audit export
    # ------------------------------------------------------------------

    def get_audit(self, action: Optional[str] = None, limit: Optional[int] = None) -> List[dict]:
        with self._lock:
            entries = list(self._audit)
        if action and action.upper() != "ALL":
            want = action.upper()
            entries = [e for e in entries if e["action"] == want]
        if limit is not None and limit > 0:
            entries = entries[:limit]
        return entries

    def get_state(self, now: Optional[float] = None) -> dict:
        ref = time.time() if now is None else float(now)
        with self._lock:
            rules = sorted(
                (self._public_rule(r, ref) for r in self._rules.values()),
                key=lambda r: r["created_at"],
                reverse=True,
            )
            standard_allowlist = sorted(
                {str(n) for n in self._protected_networks} | {"127.0.0.1", "::1"}
            )
            host_interfaces = sorted(
                (self._local_ips | self._gateways) - {"127.0.0.1", "::1"}
            )
            allowlist = sorted(set(standard_allowlist) | set(host_interfaces))
            backend = self.active_backend
            if backend == "nftables":
                mode_label = "Live nftables"
            elif backend == "iptables":
                mode_label = "Live iptables"
            elif self.dry_run:
                mode_label = "Virtual IPS (Dry-Run)"
            else:
                mode_label = "Virtual IPS"

            return {
                "dry_run": self.dry_run,
                "mode": self.mode,
                "auto_contain": self.auto_contain,
                "ingest_mode": self.ingest_mode,
                "backend": backend,
                "firewall": self.firewall,
                "mode_label": mode_label,
                "auto_ttl_sec": self.auto_ttl_sec,
                "shape_rate_pps": self.shape_rate_pps,
                "shape_burst": self.shape_burst,
                "rules": rules,
                "blocked": rules,
                "stats": dict(self._stats),
                "protected_cidrs": [str(n) for n in self._protected_networks],
                "local_ips": sorted(self._local_ips),
                "gateways": sorted(self._gateways),
                "allowlist": allowlist,
                "standard_allowlist": standard_allowlist,
                "host_interfaces": host_interfaces,
                "allowlist_count": len(allowlist),
                "audit_log": list(self._audit)[:60],
            }
