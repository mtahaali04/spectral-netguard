"""Packet capture backends: native PCAP/PCAPNG parser, replay controller, and Scapy live sniffer."""

from __future__ import annotations

import ipaddress
import math
import random
import socket
import struct
import threading
import time
from dataclasses import dataclass
from typing import Callable, List, Optional, Tuple

# TCP Flag Bitmasks
TCP_FIN = 0x01
TCP_SYN = 0x02
TCP_RST = 0x04
TCP_PSH = 0x08
TCP_ACK = 0x10
TCP_URG = 0x20

# Libpcap Magic Numbers
_PCAP_LE_US = 0xA1B2C3D4
_PCAP_BE_US = 0xD4C3B2A1
_PCAP_LE_NS = 0xA1B23C4D
_PCAP_BE_NS = 0x4D3CB2A1
_PCAPNG_SHB = 0x0A0D0D0A
_PCAPNG_IDB = 0x00000001
_PCAPNG_EPB = 0x00000006

# Link Types
DLT_EN10MB = 1
DLT_RAW = 101
DLT_LINUX_SLL = 113

try:
    from scapy.all import AsyncSniffer, conf as scapy_conf, get_if_list  # type: ignore
    from scapy.layers.inet import ICMP, IP, TCP, UDP  # type: ignore
    from scapy.utils import rdpcap  # type: ignore

    HAS_SCAPY = True
except Exception:
    HAS_SCAPY = False
    AsyncSniffer = None
    scapy_conf = None
    get_if_list = None
    ICMP = IP = TCP = UDP = None
    rdpcap = None


@dataclass(slots=True)
class PacketEvent:
    """Normalized packet record shared across live capture, PCAP replay, and simulator."""

    timestamp: float
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    length: int
    tcp_flags: int = 0
    source: str = "sim"

    def to_dict(self) -> dict:
        return {
            "timestamp": round(self.timestamp, 4),
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "length": self.length,
            "tcp_flags": self.tcp_flags,
            "source": self.source,
        }


def _parse_ipv4_packet(buf: bytes, ts: float, orig_len: int, source: str = "pcap") -> Optional[PacketEvent]:
    """Decode an IPv4 packet payload into a PacketEvent."""
    if len(buf) < 20:
        return None
    ver_ihl = buf[0]
    version = ver_ihl >> 4
    if version != 4:
        return None
    ihl = (ver_ihl & 0x0F) * 4
    if ihl < 20 or len(buf) < ihl:
        return None

    total_len = struct.unpack_from("!H", buf, 2)[0]
    proto_num = buf[9]
    src_ip = socket.inet_ntop(socket.AF_INET, buf[12:16])
    dst_ip = socket.inet_ntop(socket.AF_INET, buf[16:20])
    payload = buf[ihl:]
    pkt_len = orig_len if orig_len > 0 else total_len

    src_port = 0
    dst_port = 0
    tcp_flags = 0

    if proto_num == 6:  # TCP
        if len(payload) < 14:
            return None
        src_port, dst_port = struct.unpack_from("!HH", payload, 0)
        tcp_flags = payload[13] & 0x3F
        protocol = "TCP"
    elif proto_num == 17:  # UDP
        if len(payload) < 4:
            return None
        src_port, dst_port = struct.unpack_from("!HH", payload, 0)
        protocol = "UDP"
    elif proto_num == 1:  # ICMP
        protocol = "ICMP"
    else:
        protocol = f"IP/{proto_num}"

    return PacketEvent(
        timestamp=ts,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        protocol=protocol,
        length=max(int(pkt_len), 0),
        tcp_flags=tcp_flags,
        source=source,
    )


def _unwrap_frame(frame: bytes, linktype: int) -> Optional[bytes]:
    """Strip L2 framing header to expose IPv4 bytes."""
    if linktype == DLT_RAW:
        return frame
    if linktype == DLT_EN10MB:
        if len(frame) < 14:
            return None
        offset = 14
        eth_type = struct.unpack_from("!H", frame, 12)[0]
        # Handle 802.1Q / QinQ VLAN tags
        while eth_type in (0x8100, 0x88A8) and len(frame) >= offset + 4:
            eth_type = struct.unpack_from("!H", frame, offset + 2)[0]
            offset += 4
        if eth_type != 0x0800:  # IPv4 only
            return None
        return frame[offset:]
    if linktype == DLT_LINUX_SLL:
        if len(frame) < 16:
            return None
        proto = struct.unpack_from("!H", frame, 14)[0]
        if proto != 0x0800:
            return None
        return frame[16:]
    return None


def _parse_classic_pcap(data: bytes) -> Tuple[List[PacketEvent], bool]:
    """Parse classic libpcap bytes. Returns (packets, had_supported_linktype)."""
    if len(data) < 24:
        raise ValueError("File is too small to be a valid PCAP capture.")
    magic = struct.unpack_from("<I", data, 0)[0]
    if magic == _PCAP_LE_US:
        endian, ts_scale = "<", 1e-6
    elif magic == _PCAP_LE_NS:
        endian, ts_scale = "<", 1e-9
    else:
        magic_be = struct.unpack_from(">I", data, 0)[0]
        if magic_be == _PCAP_BE_US:
            endian, ts_scale = ">", 1e-6
        elif magic_be == _PCAP_BE_NS:
            endian, ts_scale = ">", 1e-9
        else:
            raise ValueError("Unrecognized PCAP magic number.")

    _ver_maj, _ver_min, _thiszone, _sigfigs, _snaplen, linktype = struct.unpack_from(
        f"{endian}HHiiii", data, 4
    )
    linktype_u = linktype & 0xFFFFFFFF
    supported = linktype_u in (DLT_EN10MB, DLT_RAW, DLT_LINUX_SLL)
    packets: List[PacketEvent] = []
    pos = 24
    total_bytes = len(data)

    while pos + 16 <= total_bytes:
        ts_sec, ts_sub, incl_len, orig_len = struct.unpack_from(f"{endian}IIII", data, pos)
        pos += 16
        if pos + incl_len > total_bytes:
            break
        frame = data[pos : pos + incl_len]
        pos += incl_len
        if not supported:
            continue
        ip_buf = _unwrap_frame(frame, linktype_u)
        if ip_buf is None:
            continue
        ts = ts_sec + ts_sub * ts_scale
        ev = _parse_ipv4_packet(ip_buf, ts, orig_len, source="pcap")
        if ev is not None:
            packets.append(ev)

    return packets, supported


def _parse_pcapng(data: bytes) -> Tuple[List[PacketEvent], bool]:
    """Parse PCAPNG bytes (SHB, IDB with if_tsresol, EPB)."""
    pos = 0
    total = len(data)
    endian = "<"
    interfaces: List[Tuple[int, float]] = []
    packets: List[PacketEvent] = []
    any_supported = False

    while pos + 12 <= total:
        block_type = struct.unpack_from(f"{endian}I", data, pos)[0]
        if block_type == _PCAPNG_SHB:
            if pos + 28 > total:
                break
            bom_le = struct.unpack_from("<I", data, pos + 8)[0]
            if bom_le == 0x1A2B3C4D:
                endian = "<"
            elif bom_le == 0x4D3C2B1A:
                endian = ">"
            block_len = struct.unpack_from(f"{endian}I", data, pos + 4)[0]
            interfaces = []
            if block_len < 12 or pos + block_len > total:
                break
            pos += block_len
            continue

        block_len = struct.unpack_from(f"{endian}I", data, pos + 4)[0]
        if block_len < 12 or pos + block_len > total:
            break
        body = data[pos + 8 : pos + block_len - 4]
        pos += block_len

        if block_type == _PCAPNG_IDB and len(body) >= 8:
            linktype = struct.unpack_from(f"{endian}H", body, 0)[0]
            if linktype in (DLT_EN10MB, DLT_RAW, DLT_LINUX_SLL):
                any_supported = True
            ts_scale = 1e-6
            # Parse IDB options for if_tsresol (option code 9)
            opt_pos = 8
            while opt_pos + 4 <= len(body):
                opt_code, opt_len = struct.unpack_from(f"{endian}HH", body, opt_pos)
                opt_pos += 4
                if opt_code == 0:
                    break
                opt_val = body[opt_pos : opt_pos + opt_len]
                opt_pos += (opt_len + 3) & ~3
                if opt_code == 9 and len(opt_val) >= 1:
                    resol = opt_val[0]
                    if resol & 0x80:
                        ts_scale = 2.0 ** (-(resol & 0x7F))
                    else:
                        ts_scale = 10.0 ** (-resol)
            interfaces.append((linktype, ts_scale))
        elif block_type == _PCAPNG_EPB and len(body) >= 20:
            if_id, ts_hi, ts_lo, cap_len, orig_len = struct.unpack_from(f"{endian}IIIII", body, 0)
            if if_id >= len(interfaces):
                continue
            linktype, ts_scale = interfaces[if_id]
            frame = body[20 : 20 + cap_len]
            ip_buf = _unwrap_frame(frame, linktype)
            if ip_buf is None:
                continue
            ts = ((ts_hi << 32) | ts_lo) * ts_scale
            ev = _parse_ipv4_packet(ip_buf, ts, orig_len, source="pcap")
            if ev is not None:
                packets.append(ev)

    return packets, any_supported


def _parse_with_scapy(data: bytes) -> List[PacketEvent]:
    """Fallback parser using Scapy for exotic link types."""
    if not HAS_SCAPY or rdpcap is None:
        return []
    import io

    scapy_pkts = rdpcap(io.BytesIO(data))
    events: List[PacketEvent] = []
    for pkt in scapy_pkts:
        if not pkt.haslayer(IP):
            continue
        ip_layer = pkt[IP]
        ts = float(pkt.time)
        src_ip = str(ip_layer.src)
        dst_ip = str(ip_layer.dst)
        length = int(len(pkt))
        if pkt.haslayer(TCP):
            tcp = pkt[TCP]
            events.append(
                PacketEvent(ts, src_ip, dst_ip, int(tcp.sport), int(tcp.dport), "TCP", length, int(tcp.flags), "pcap")
            )
        elif pkt.haslayer(UDP):
            udp = pkt[UDP]
            events.append(
                PacketEvent(ts, src_ip, dst_ip, int(udp.sport), int(udp.dport), "UDP", length, 0, "pcap")
            )
        elif pkt.haslayer(ICMP):
            events.append(PacketEvent(ts, src_ip, dst_ip, 0, 0, "ICMP", length, 0, "pcap"))
    return events


def parse_pcap_bytes(data: bytes) -> List[PacketEvent]:
    """Parse classic .pcap or .pcapng capture bytes into sorted PacketEvents."""
    if len(data) < 24:
        raise ValueError("Invalid capture file: fewer than 24 bytes.")

    magic_le = struct.unpack_from("<I", data, 0)[0]
    if magic_le == _PCAPNG_SHB:
        packets, supported = _parse_pcapng(data)
    else:
        packets, supported = _parse_classic_pcap(data)

    if (not supported or not packets) and HAS_SCAPY:
        scapy_packets = _parse_with_scapy(data)
        if scapy_packets:
            packets = scapy_packets

    packets.sort(key=lambda p: p.timestamp)
    return packets


def _encode_eth_ipv4_packet(
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    protocol: str,
    payload_len: int,
    tcp_flags: int = 0,
) -> bytes:
    """Build a synthetic Ethernet + IPv4 + L4 frame for sample PCAP generation."""
    eth = b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00"
    if protocol == "TCP":
        proto_num = 6
        l4_hdr = struct.pack(
            "!HHIIBBHHH",
            src_port & 0xFFFF,
            dst_port & 0xFFFF,
            1000,
            0,
            0x50,
            tcp_flags & 0x3F,
            64240,
            0,
            0,
        )
    elif protocol == "UDP":
        proto_num = 17
        udp_len = 8 + max(payload_len, 0)
        l4_hdr = struct.pack("!HHHH", src_port & 0xFFFF, dst_port & 0xFFFF, udp_len, 0)
    else:
        proto_num = 1
        l4_hdr = b"\x08\x00\x00\x00\x00\x01\x00\x01"

    ip_total = 20 + len(l4_hdr) + max(payload_len, 0)
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        min(ip_total, 65535),
        1,
        0,
        64,
        proto_num,
        0,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )
    pad = b"\x00" * min(payload_len, 64)  # keep PCAP compact while preserving orig_len
    return eth + ip_hdr + l4_hdr + pad


def build_sample_pcap_bytes(duration_sec: float = 60.0, seed: int = 42) -> bytes:
    """Generate a valid classic .pcap containing mixed baseline, C2 beacon (2s->5s shift), and SYN flood."""
    rng = random.Random(seed)
    base_ts = time.time() - duration_sec
    records: List[Tuple[float, str, str, int, int, str, int, int]] = []

    # Normal human-like Poisson HTTPS & DNS traffic
    t = 0.0
    clients = ("10.20.4.12", "10.20.4.15", "10.20.4.31")
    destinations = (("93.184.216.34", 443, "TCP"), ("1.1.1.1", 53, "UDP"), ("151.101.1.140", 443, "TCP"))
    while t < duration_sec:
        t += rng.expovariate(2.8)
        if t >= duration_sec:
            break
        src = rng.choice(clients)
        dst, dport, proto = rng.choice(destinations)
        sport = rng.randint(49152, 65500)
        if proto == "TCP":
            flags = rng.choice((TCP_SYN, TCP_SYN | TCP_ACK, TCP_ACK, TCP_PSH | TCP_ACK))
            if flags == (TCP_SYN | TCP_ACK):
                records.append((base_ts + t, dst, src, dport, sport, proto, 74, flags))
            else:
                records.append((base_ts + t, src, dst, sport, dport, proto, rng.randint(96, 1380), flags))
        else:
            records.append((base_ts + t, src, dst, sport, dport, proto, rng.randint(68, 220), 0))

    # Jittered C2 beacon shifting from 2.0s (0.5 Hz) to 5.0s (0.2 Hz) at t = 30s
    t = 0.4
    while t < duration_sec:
        interval = 2.0 if t < 30.0 else 5.0
        jitter = rng.uniform(-0.22, 0.22) * interval
        records.append(
            (base_ts + t, "10.20.4.18", "185.220.101.42", rng.randint(50000, 62000), 443, "TCP", 148, TCP_PSH | TCP_ACK)
        )
        t += max(0.3, interval + jitter)

    # Correlated secondary C2 beacon host
    t = 0.65
    while t < duration_sec:
        interval = 2.0 if t < 30.0 else 5.0
        jitter = rng.uniform(-0.22, 0.22) * interval
        records.append(
            (base_ts + t, "10.20.4.22", "185.220.101.42", rng.randint(50000, 62000), 443, "TCP", 152, TCP_PSH | TCP_ACK)
        )
        t += max(0.3, interval + jitter)

    # Controlled SYN flood burst between t=36s and t=48s
    t = 36.0
    while t < 48.0:
        t += rng.uniform(0.025, 0.045)
        records.append(
            (base_ts + t, "198.51.100.77", "10.20.0.10", rng.randint(1024, 65500), 80, "TCP", 60, TCP_SYN)
        )

    records.sort(key=lambda r: r[0])

    chunks = [struct.pack("<IHHiIII", _PCAP_LE_US, 2, 4, 0, 0, 65535, DLT_EN10MB)]
    for ts, src, dst, sport, dport, proto, orig_len, flags in records:
        sec = int(math.floor(ts))
        usec = int((ts - sec) * 1_000_000)
        payload_len = max(0, orig_len - 54)
        frame = _encode_eth_ipv4_packet(src, dst, sport, dport, proto, payload_len, flags)
        chunks.append(struct.pack("<IIII", sec, usec, len(frame), orig_len))
        chunks.append(frame)

    return b"".join(chunks)


class PcapReplayController:
    """Manages loaded PCAP packets and timeline replay/scrubbing."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self.packets: List[PacketEvent] = []
        self.filename: str = ""
        self.start_ts: float = 0.0
        self.end_ts: float = 0.0
        self.duration_sec: float = 0.0
        self.position_sec: float = 0.0
        self.speed: float = 1.0
        self.playing: bool = False
        self._last_tick: float = time.monotonic()

    def load_bytes(self, data: bytes, filename: str) -> dict:
        packets = parse_pcap_bytes(data)
        if not packets:
            raise ValueError("No IPv4 TCP/UDP/ICMP packets found in capture file.")
        with self._lock:
            self.packets = packets
            self.filename = filename
            self.start_ts = packets[0].timestamp
            self.end_ts = packets[-1].timestamp
            self.duration_sec = max(self.end_ts - self.start_ts, 0.1)
            self.position_sec = self.duration_sec
            self.playing = False
            self._last_tick = time.monotonic()
            return self.get_state()

    def advance(self) -> Optional[Tuple[float, float]]:
        """Advance playback clock when playing. Returns (prev_ts, new_ts) window delta if advanced."""
        with self._lock:
            now = time.monotonic()
            dt = max(0.0, min(now - self._last_tick, 1.0))
            self._last_tick = now
            if not self.playing or not self.packets:
                return None
            prev_pos = self.position_sec
            self.position_sec += dt * self.speed
            if self.position_sec >= self.duration_sec:
                self.position_sec = self.duration_sec
                self.playing = False
            return (self.start_ts + prev_pos, self.start_ts + self.position_sec)

    def set_playing(self, playing: bool) -> dict:
        with self._lock:
            if playing and self.position_sec >= self.duration_sec - 0.05:
                self.position_sec = 0.0
            self.playing = bool(playing)
            self._last_tick = time.monotonic()
            return self.get_state()

    def seek(self, position_sec: float) -> float:
        with self._lock:
            clamped = max(0.0, min(float(position_sec), self.duration_sec))
            self.position_sec = clamped
            self._last_tick = time.monotonic()
            return self.start_ts + clamped

    def set_speed(self, speed: float) -> dict:
        with self._lock:
            if speed not in (0.5, 1.0, 2.0, 5.0):
                raise ValueError("Speed must be one of 0.5, 1, 2, or 5.")
            self.speed = float(speed)
            return self.get_state()

    def packets_up_to(self, target_ts: float, window_sec: float = 120.0) -> List[PacketEvent]:
        with self._lock:
            min_ts = target_ts - window_sec
            return [p for p in self.packets if min_ts <= p.timestamp <= target_ts]

    def get_current_ts(self) -> float:
        with self._lock:
            return self.start_ts + self.position_sec if self.packets else time.time()

    def get_state(self) -> dict:
        with self._lock:
            return {
                "loaded": bool(self.packets),
                "filename": self.filename,
                "packet_count": len(self.packets),
                "duration_sec": round(self.duration_sec, 2),
                "position_sec": round(self.position_sec, 2),
                "speed": self.speed,
                "playing": self.playing,
            }


class LiveCaptureManager:
    """Optional Scapy live NIC packet sniffer with clean fallback reporting."""

    def __init__(self) -> None:
        self._sniffer = None
        self._running = False
        self._interface: Optional[str] = None
        self._last_error: Optional[str] = None

    @staticmethod
    def is_available() -> bool:
        return HAS_SCAPY

    @staticmethod
    def list_interfaces() -> List[str]:
        if HAS_SCAPY and get_if_list is not None:
            try:
                return [str(iface) for iface in get_if_list()]
            except Exception:
                return []
        return []

    def start(self, callback: Callable[[PacketEvent], None], interface: Optional[str] = None) -> dict:
        if not HAS_SCAPY or AsyncSniffer is None:
            self._last_error = "Scapy is not installed. Install scapy (and Npcap on Windows / root on Linux) for live NIC capture."
            return self.get_state()
        self.stop()
        try:
            def _handle(pkt) -> None:
                if not pkt.haslayer(IP):
                    return
                ip_l = pkt[IP]
                ts = float(pkt.time)
                length = int(len(pkt))
                if pkt.haslayer(TCP):
                    tcp = pkt[TCP]
                    callback(PacketEvent(ts, str(ip_l.src), str(ip_l.dst), int(tcp.sport), int(tcp.dport), "TCP", length, int(tcp.flags), "live"))
                elif pkt.haslayer(UDP):
                    udp = pkt[UDP]
                    callback(PacketEvent(ts, str(ip_l.src), str(ip_l.dst), int(udp.sport), int(udp.dport), "UDP", length, 0, "live"))
                elif pkt.haslayer(ICMP):
                    callback(PacketEvent(ts, str(ip_l.src), str(ip_l.dst), 0, 0, "ICMP", length, 0, "live"))

            self._interface = interface
            self._sniffer = AsyncSniffer(iface=interface or None, prn=_handle, store=False, filter="ip")
            self._sniffer.start()
            self._running = True
            self._last_error = None
        except Exception as exc:
            self._running = False
            self._sniffer = None
            self._last_error = f"Live capture failed: {exc}"
        return self.get_state()

    def stop(self) -> None:
        if self._sniffer is not None:
            try:
                self._sniffer.stop()
            except Exception:
                pass
            self._sniffer = None
        self._running = False

    def get_state(self) -> dict:
        return {
            "available": HAS_SCAPY,
            "running": self._running,
            "interface": self._interface,
            "interfaces": self.list_interfaces(),
            "error": self._last_error,
        }


def is_valid_ipv4_or_ipv6(addr: str) -> bool:
    try:
        ipaddress.ip_address(addr.strip())
        return True
    except ValueError:
        return False
