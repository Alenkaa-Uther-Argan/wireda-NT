#!/usr/bin/env python3
"""
MODUL 3: Network Packet & TCP Flow Brute-Force NIDS & NIPS (100% Standalone / Mandiri - Hardened V2)
----------------------------------------------------------------------------------------------------
Mendukung:
1. Verifikasi Ketat Nomor Urut TCP 3-Way Handshake (`ISN + 1` pada `seq` & `ack`) untuk menutup
   celah 2-Packet Blind SYN+ACK Spoofing (Anti-Self-DoS pada NIPS).
2. Pemisahan tabel Half-Open SYN vs Verified Established Flows agar banjir SYN tidak menggusur
   pelacakan koneksi brute-force yang sedang berlangsung.
3. Deteksi Encrypted Brute Force (SSH 22, RDP 3389, SMB 445, DB) melalui frekuensi sesi pendek &
   keseragaman ukuran byte ($CV \\le 0.25$), serta Rolling 64-Byte Tail Buffer + Deduplikasi
   Retransmisi TCP untuk protokol Cleartext (FTP 21, Telnet 23).
4. Codec `.pcap` standar Wireshark (dengan RFC 1071 checksum valid & batas aman `incl_len`),
   dekoder IPv4 + IPv6, `deque` $O(1)$ pruning, dan mode Dry-Run otomatis saat replay `--pcap`.
"""

from __future__ import annotations

import argparse
from collections import OrderedDict, deque
from dataclasses import asdict, dataclass, field
from datetime import datetime
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import socket
import statistics
import struct
import subprocess
import sys
import threading
import time
from typing import Deque, Dict, Iterable, Iterator, List, Optional, Set, Tuple, Union


# =====================================================================
# Konstanta Protokol & Batas Keamanan
# =====================================================================

FLAG_FIN = 0x01
FLAG_SYN = 0x02
FLAG_RST = 0x04
FLAG_PSH = 0x08
FLAG_ACK = 0x10

# Hanya protokol autentikasi dedikasi secara default (HTTP/HTTPS ditangani jauh lebih akurat di Modul 1)
DEFAULT_AUTH_PORTS: Dict[int, str] = {
    21: "FTP",
    22: "SSH",
    23: "TELNET",
    389: "LDAP",
    445: "SMB",
    993: "IMAPS",
    1433: "MSSQL",
    3306: "MYSQL",
    3389: "RDP",
    5432: "POSTGRES",
    5900: "VNC",
}

CLEARTEXT_FAILURE_MARKERS: Tuple[bytes, ...] = (
    b"530 login incorrect",
    b"530 authentication failed",
    b"http/1.1 401",
    b"http/1.0 401",
    b"login incorrect",
    b"authentication failed",
    b"access denied for user",
)

MAX_PCAP_PACKET_BYTES = 262_144
MAX_CLEARTEXT_INSPECT_BYTES = 2048
TAIL_BUFFER_BYTES = 64
MAX_PROFILE_DEQUE_LEN = 512
MAX_BACKOFF_SHIFT = 16
CLEANUP_THROTTLE_SECONDS = 2.0

_CTRL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")

FlowKey = Tuple[str, int, str, int]
IPNetworkType = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]


# =====================================================================
# Model Data
# =====================================================================

@dataclass
class TCPPacket:
    timestamp: float
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    flags: int
    payload: bytes = b""
    seq: int = 0
    ack: int = 0


@dataclass
class NetAlert:
    timestamp: float
    severity: str               # LOW, MEDIUM, HIGH, CRITICAL
    rule_name: str
    source_ip: str
    target_ip: str
    target_port: int
    service: str
    risk_score: float
    action_taken: str
    message: str
    metadata: dict = field(default_factory=dict)


@dataclass
class NetBanRecord:
    ip: str
    banned_at: float
    expires_at: float
    offenses: int
    reason: str


@dataclass
class NetworkBruteForceConfig:
    mode: str = "ids"                       # "ids" atau "ips"
    window_seconds: float = 60.0
    max_short_flow_seconds: float = 8.0
    min_auth_flow_bytes: int = 64
    max_auth_flow_bytes: int = 20_000
    max_byte_cv: float = 0.25
    encrypted_flow_threshold: int = 6
    cleartext_fail_threshold: int = 4
    syn_unverified_threshold: int = 12
    multi_port_threshold: int = 4
    base_ban_seconds: int = 300
    max_ban_seconds: int = 86400
    max_tracked_ips: int = 40_000
    max_tracked_flows: int = 40_000
    monitored_ports: Set[int] = field(default_factory=lambda: set(DEFAULT_AUTH_PORTS.keys()))
    protected_server_ips: Set[str] = field(default_factory=set)
    whitelist: List[str] = field(default_factory=lambda: ["127.0.0.0/8", "::1"])
    alert_log_path: str = "alerts_net.jsonl"
    quiet: bool = False


# =====================================================================
# Utilitas Validasi IP & Sanitasi Output
# =====================================================================

def sanitize_display_text(val: str, max_len: int = 160) -> str:
    cleaned = _CTRL_CHAR_RE.sub(lambda m: f"\\x{ord(m.group(0)):02x}", str(val))
    return cleaned[:max_len]


def canonicalize_ip(ip_str: str) -> Optional[str]:
    if not ip_str or "%" in ip_str:
        return None
    try:
        addr = ipaddress.ip_address(ip_str.strip())
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
            addr = addr.ipv4_mapped
        return addr.compressed
    except ValueError:
        return None


def is_valid_ip(ip_str: str) -> bool:
    return canonicalize_ip(ip_str) is not None


def _compile_networks(entries: Iterable[str]) -> List[IPNetworkType]:
    nets: List[IPNetworkType] = []
    for raw in entries:
        item = raw.strip()
        if not item or "%" in item:
            continue
        nets.append(ipaddress.ip_network(item, strict=False))
    return nets


def _ip_in_networks(canonical_ip_str: str, nets: List[IPNetworkType]) -> bool:
    addr = ipaddress.ip_address(canonical_ip_str)
    return any(addr in net for net in nets)


def _detect_primary_local_ip() -> str:
    """Mendeteksi IP interface utama secara akurat pada host multi-NIC (WSL/Hyper-V/Docker)."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("10.255.255.255", 1))
        return sock.getsockname()[0]
    except OSError:
        try:
            return socket.gethostbyname(socket.gethostname())
        except OSError:
            return "127.0.0.1"
    finally:
        sock.close()


# =====================================================================
# Binary Packet, RFC 1071 Checksum, & Standard Libpcap (.pcap) Codec
# =====================================================================

def compute_internet_checksum(data: bytes) -> int:
    """Menghitung RFC 1071 ones'-complement checksum untuk header IPv4 & TCP."""
    if len(data) % 2 == 1:
        data = data + b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def _decode_tcp_segment(src_ip: str, dst_ip: str, tcp_seg: bytes, timestamp: float) -> Optional[TCPPacket]:
    if len(tcp_seg) < 20:
        return None
    src_port, dst_port, seq, ack, offset_res, flags = struct.unpack("!HHLLBB", tcp_seg[:14])
    tcp_hdr_len = ((offset_res >> 4) & 0x0F) * 4
    if tcp_hdr_len < 20 or len(tcp_seg) < tcp_hdr_len:
        return None
    return TCPPacket(
        timestamp=timestamp,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        flags=flags,
        payload=tcp_seg[tcp_hdr_len:],
        seq=seq,
        ack=ack,
    )


def decode_ipv4_tcp_packet(raw_ip: bytes, timestamp: float) -> Optional[TCPPacket]:
    """Mengurai paket IPv4 + TCP mentah menjadi struktur TCPPacket (termasuk seq & ack)."""
    if len(raw_ip) < 40:
        return None
    v_ihl = raw_ip[0]
    if (v_ihl >> 4) != 4:
        return None
    ihl = (v_ihl & 0x0F) * 4
    if ihl < 20 or len(raw_ip) < ihl + 20:
        return None
    if raw_ip[9] != 6:
        return None

    total_len = struct.unpack("!H", raw_ip[2:4])[0]
    ip_end = min(len(raw_ip), total_len) if total_len >= ihl + 20 else len(raw_ip)
    src_ip = socket.inet_ntoa(raw_ip[12:16])
    dst_ip = socket.inet_ntoa(raw_ip[16:20])
    return _decode_tcp_segment(src_ip, dst_ip, raw_ip[ihl:ip_end], timestamp)


def decode_ipv6_tcp_packet(raw_ip6: bytes, timestamp: float) -> Optional[TCPPacket]:
    """Mengurai paket IPv6 + TCP mentah (Next Header = 6) menjadi TCPPacket."""
    if len(raw_ip6) < 60:
        return None
    if (raw_ip6[0] >> 4) != 6:
        return None
    payload_len, next_hdr = struct.unpack("!HB", raw_ip6[4:7])
    if next_hdr != 6:
        return None
    src_ip = socket.inet_ntop(socket.AF_INET6, raw_ip6[8:24])
    dst_ip = socket.inet_ntop(socket.AF_INET6, raw_ip6[24:40])
    end_idx = min(len(raw_ip6), 40 + payload_len) if payload_len >= 20 else len(raw_ip6)
    return _decode_tcp_segment(src_ip, dst_ip, raw_ip6[40:end_idx], timestamp)


def decode_ethernet_frame(frame: bytes, timestamp: float) -> Optional[TCPPacket]:
    """Mengurai frame Ethernet II (IPv4 0x0800, IPv6 0x86DD, & VLAN 0x8100) ke TCPPacket."""
    if len(frame) < 34:
        return None
    eth_type = struct.unpack("!H", frame[12:14])[0]
    offset = 14
    if eth_type == 0x8100:  # 802.1Q VLAN
        if len(frame) < 38:
            return None
        eth_type = struct.unpack("!H", frame[16:18])[0]
        offset = 18
    if eth_type == 0x0800:
        return decode_ipv4_tcp_packet(frame[offset:], timestamp)
    if eth_type == 0x86DD:
        return decode_ipv6_tcp_packet(frame[offset:], timestamp)
    return None


def build_ethernet_ipv4_tcp_frame(
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    flags: int,
    payload: bytes = b"",
    seq: int = 1000,
    ack: int = 1000,
) -> bytes:
    """Membangun frame Ethernet + IPv4 + TCP lengkap dengan RFC 1071 Checksum valid."""
    eth_hdr = b"\x00\x11\x22\x33\x44\x55" + b"\x66\x77\x88\x99\xaa\xbb" + struct.pack("!H", 0x0800)
    src_bin = socket.inet_aton(src_ip)
    dst_bin = socket.inet_aton(dst_ip)
    tcp_len = 20 + len(payload)
    total_len = 20 + tcp_len

    ip_hdr_zero = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total_len, 1, 0, 64, 6, 0, src_bin, dst_bin)
    ip_csum = compute_internet_checksum(ip_hdr_zero)
    ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total_len, 1, 0, 64, 6, ip_csum, src_bin, dst_bin)

    tcp_hdr_zero = struct.pack(
        "!HHLLBBHHH", src_port, dst_port, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, (5 << 4), flags, 65535, 0, 0
    )
    pseudo_hdr = src_bin + dst_bin + struct.pack("!BBH", 0, 6, tcp_len)
    tcp_csum = compute_internet_checksum(pseudo_hdr + tcp_hdr_zero + payload)
    tcp_hdr = struct.pack(
        "!HHLLBBHHH", src_port, dst_port, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, (5 << 4), flags, 65535, tcp_csum, 0
    )
    return eth_hdr + ip_hdr + tcp_hdr + payload


def write_pcap_file(pcap_path: str, frames: List[Tuple[float, bytes]], linktype: int = 1) -> None:
    """Menulis file binary .pcap standar Libpcap/Wireshark dengan penanganan pembulatan mikrodetik aman."""
    path = Path(pcap_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    global_hdr = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, linktype)
    with path.open("wb") as fh:
        fh.write(global_hdr)
        for ts, raw in frames:
            ts_sec = int(ts)
            ts_usec = int(round((ts - ts_sec) * 1_000_000))
            if ts_usec >= 1_000_000:
                ts_sec += 1
                ts_usec -= 1_000_000
            pkt_hdr = struct.pack("<IIII", ts_sec, max(0, ts_usec), len(raw), len(raw))
            fh.write(pkt_hdr)
            fh.write(raw)


def read_pcap_file(pcap_path: str) -> Iterator[TCPPacket]:
    """Membaca file binary .pcap secara streaming dengan batas alokasi per-paket aman."""
    with Path(pcap_path).open("rb") as fh:
        ghdr = fh.read(24)
        if len(ghdr) < 24:
            return
        magic_le = struct.unpack("<I", ghdr[:4])[0]
        if magic_le == 0xA1B2C3D4:
            endian, nano = "<", False
        elif magic_le == 0xA1B23C4D:
            endian, nano = "<", True
        elif magic_le == 0xD4C3B2A1:
            endian, nano = ">", False
        elif magic_le == 0x4D3CB2A1:
            endian, nano = ">", True
        else:
            raise ValueError("Format file PCAP tidak dikenali (magic header tidak cocok).")

        _ver_maj, _ver_min, _tz, _sig, _snap, linktype = struct.unpack(f"{endian}HHiIII", ghdr[4:24])

        while True:
            phdr = fh.read(16)
            if len(phdr) < 16:
                break
            ts_sec, ts_sub, incl_len, _orig_len = struct.unpack(f"{endian}IIII", phdr)
            if incl_len > MAX_PCAP_PACKET_BYTES:
                raise ValueError(f"Ukuran paket PCAP melebihi batas aman ({incl_len} bytes).")
            raw = fh.read(incl_len)
            if len(raw) < incl_len:
                break
            ts = ts_sec + (ts_sub / (1_000_000_000.0 if nano else 1_000_000.0))

            if linktype == 1:
                pkt = decode_ethernet_frame(raw, ts)
            elif linktype in (101, 228):
                pkt = decode_ipv4_tcp_packet(raw, ts)
            elif linktype == 229:
                pkt = decode_ipv6_tcp_packet(raw, ts)
            else:
                pkt = None

            if pkt is not None:
                yield pkt


# =====================================================================
# Firewall Backend untuk NIPS (OS & Dry-Run untuk Replay PCAP)
# =====================================================================

class NetFirewallBackend:
    def block_ip(self, ip: str) -> bool:
        raise NotImplementedError

    def unblock_ip(self, ip: str) -> bool:
        raise NotImplementedError


class DryRunNetFirewallBackend(NetFirewallBackend):
    """Backend aman untuk analisis file .pcap agar tidak memodifikasi firewall mesin analis."""
    def block_ip(self, ip: str) -> bool:
        return True

    def unblock_ip(self, ip: str) -> bool:
        return True


class OSNetFirewallBackend(NetFirewallBackend):
    RULE_PREFIX = "NIPS_BF_BLOCK_"

    def block_ip(self, ip: str) -> bool:
        canon = canonicalize_ip(ip)
        if not canon:
            return False
        addr = ipaddress.ip_address(canon)
        if platform.system().lower() == "windows":
            cmd = [
                "netsh", "advfirewall", "firewall", "add", "rule",
                f"name={self.RULE_PREFIX}{canon}", "dir=in", "action=block", f"remoteip={canon}",
            ]
        else:
            bin_name = "ip6tables" if addr.version == 6 else "iptables"
            cmd = [bin_name, "-w", "2", "-I", "INPUT", "-s", canon, "-j", "DROP"]
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=6, shell=False)
            return res.returncode == 0
        except (OSError, subprocess.SubprocessError):
            return False

    def unblock_ip(self, ip: str) -> bool:
        canon = canonicalize_ip(ip)
        if not canon:
            return False
        addr = ipaddress.ip_address(canon)
        try:
            if platform.system().lower() == "windows":
                cmd = ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={self.RULE_PREFIX}{canon}"]
                res = subprocess.run(cmd, capture_output=True, text=True, timeout=6, shell=False)
                return res.returncode == 0
            bin_name = "ip6tables" if addr.version == 6 else "iptables"
            removed = False
            for _ in range(4):
                res = subprocess.run(
                    [bin_name, "-w", "2", "-D", "INPUT", "-s", canon, "-j", "DROP"],
                    capture_output=True, text=True, timeout=6, shell=False,
                )
                if res.returncode != 0:
                    break
                removed = True
            return removed
        except (OSError, subprocess.SubprocessError):
            return False


# =====================================================================
# State Pelacakan Flow 5-Tuple (ISN Verified) & Profil Klien O(1) Deque
# =====================================================================

@dataclass
class _TCPFlowState:
    client_ip: str
    client_port: int
    server_ip: str
    server_port: int
    start_ts: float
    last_ts: float
    client_isn: int = 0
    server_isn: int = 0
    syn_seen: bool = False
    syn_ack_seen: bool = False
    handshake_verified: bool = False
    c2s_max_seq: int = 0
    s2c_max_seq: int = 0
    s2c_tail_buf: bytes = b""
    total_payload_bytes: int = 0
    closed: bool = False
    accounted_short_flow: bool = False


class _ClientNetProfile:
    def __init__(self):
        self.unverified_syns: Deque[float] = deque(maxlen=MAX_PROFILE_DEQUE_LEN)
        self.short_flows: Deque[Tuple[float, int, int]] = deque(maxlen=MAX_PROFILE_DEQUE_LEN)
        self.cleartext_failures: Deque[float] = deque(maxlen=MAX_PROFILE_DEQUE_LEN)
        self.touched_ports: Dict[int, float] = {}
        self.verified_ports: Dict[int, float] = {}
        self.last_verified_ts: float = -1e12
        self.alert_cooldowns: Dict[str, float] = {}

    def prune(self, now: float, window: float) -> None:
        """Menghapus elemen kedaluwarsa secara amortized O(1) dari ujung kiri deque."""
        cutoff = now - window
        while self.unverified_syns and self.unverified_syns[0] < cutoff:
            self.unverified_syns.popleft()
        while self.short_flows and self.short_flows[0][0] < cutoff:
            self.short_flows.popleft()
        while self.cleartext_failures and self.cleartext_failures[0] < cutoff:
            self.cleartext_failures.popleft()
        if self.touched_ports:
            self.touched_ports = {p: t for p, t in self.touched_ports.items() if t >= cutoff}
        if self.verified_ports:
            self.verified_ports = {p: t for p, t in self.verified_ports.items() if t >= cutoff}

    def has_recent_verified_handshake(self, now: float, window: float) -> bool:
        return (now - self.last_verified_ts) <= window


# =====================================================================
# Mesin Utama Network NIDS & NIPS
# =====================================================================

class NetworkNIDSNIPS:
    """Mesin Deteksi Aliran Paket Jaringan (NIDS) & Pencegahan Aktif Anti-Spoofing (NIPS)."""

    def __init__(
        self,
        config: Optional[NetworkBruteForceConfig] = None,
        firewall_backend: Optional[NetFirewallBackend] = None,
    ):
        self.config = config or NetworkBruteForceConfig()
        if self.config.window_seconds <= 0:
            raise ValueError("window_seconds harus > 0.")

        self.firewall = firewall_backend or OSNetFirewallBackend()
        self._lock = threading.RLock()
        self._io_lock = threading.Lock()
        # Pemisahan tabel Half-Open SYN vs Established Verified Flows agar kebal terhadap SYN flood eviction
        self._half_open_flows: OrderedDict[FlowKey, _TCPFlowState] = OrderedDict()
        self._verified_flows: OrderedDict[FlowKey, _TCPFlowState] = OrderedDict()
        self._clients: OrderedDict[str, _ClientNetProfile] = OrderedDict()
        self._active_bans: Dict[str, NetBanRecord] = {}
        self._offense_history: OrderedDict[str, Tuple[int, float]] = OrderedDict()
        self._whitelist_nets = _compile_networks(self.config.whitelist)
        self._protected_ips: Set[str] = {
            c for raw in self.config.protected_server_ips for c in [canonicalize_ip(raw)] if c
        }

    def is_whitelisted(self, ip_str: str) -> bool:
        canon = canonicalize_ip(ip_str)
        if not canon:
            return False
        return _ip_in_networks(canon, self._whitelist_nets)

    def is_ip_blocked(self, ip_str: str, now: Optional[float] = None) -> bool:
        canon = canonicalize_ip(ip_str)
        if not canon:
            return False
        now_ts = time.time() if now is None else now
        should_unblock = False
        with self._lock:
            rec = self._active_bans.get(canon)
            if not rec:
                return False
            if now_ts >= rec.expires_at:
                self._active_bans.pop(canon, None)
                should_unblock = True
                blocked = False
            else:
                blocked = True
        if should_unblock:
            self.firewall.unblock_ip(canon)
        return blocked

    def _get_client_profile_locked(self, canon_ip: str) -> _ClientNetProfile:
        if canon_ip in self._clients:
            self._clients.move_to_end(canon_ip)
            return self._clients[canon_ip]
        if len(self._clients) >= self.config.max_tracked_ips:
            self._clients.popitem(last=False)
        prof = _ClientNetProfile()
        self._clients[canon_ip] = prof
        return prof

    def _resolve_flow_direction_locked(
        self, src_ip: str, dst_ip: str, pkt: TCPPacket
    ) -> Optional[Tuple[FlowKey, bool]]:
        """Menentukan arah paket `(flow_key, is_client_to_server)` dan melindungi koneksi outbound server."""
        fwd_key = (src_ip, pkt.src_port, dst_ip, pkt.dst_port)
        rev_key = (dst_ip, pkt.dst_port, src_ip, pkt.src_port)

        if fwd_key in self._verified_flows or fwd_key in self._half_open_flows:
            return fwd_key, True
        if rev_key in self._verified_flows or rev_key in self._half_open_flows:
            return rev_key, False

        if self._protected_ips:
            if dst_ip in self._protected_ips and pkt.dst_port in self.config.monitored_ports:
                return fwd_key, True
            if src_ip in self._protected_ips and pkt.src_port in self.config.monitored_ports:
                return rev_key, False
            return None

        if pkt.dst_port in self.config.monitored_ports:
            return fwd_key, True
        if pkt.src_port in self.config.monitored_ports:
            return rev_key, False
        return None

    def _get_or_create_flow_locked(
        self, flow_key: FlowKey, is_c2s: bool, is_pure_syn: bool, now: float
    ) -> _TCPFlowState:
        flow = self._verified_flows.get(flow_key)
        if flow is not None:
            if is_c2s and is_pure_syn and flow.closed:
                self._verified_flows.pop(flow_key, None)
                flow = None
            else:
                self._verified_flows.move_to_end(flow_key)
                flow.last_ts = now
                return flow

        flow = self._half_open_flows.get(flow_key)
        if flow is None or (is_c2s and is_pure_syn):
            if len(self._half_open_flows) >= self.config.max_tracked_flows:
                self._half_open_flows.popitem(last=False)
            client_ip, client_port, server_ip, server_port = flow_key
            flow = _TCPFlowState(
                client_ip=client_ip,
                client_port=client_port,
                server_ip=server_ip,
                server_port=server_port,
                start_ts=now,
                last_ts=now,
            )
            self._half_open_flows[flow_key] = flow
        else:
            self._half_open_flows.move_to_end(flow_key)
            flow.last_ts = now
        return flow

    def _update_handshake_and_payload_locked(
        self,
        flow_key: FlowKey,
        flow: _TCPFlowState,
        prof: _ClientNetProfile,
        pkt: TCPPacket,
        is_c2s: bool,
        now: float,
    ) -> None:
        is_pure_syn = bool(pkt.flags & FLAG_SYN) and not bool(pkt.flags & FLAG_ACK)
        is_syn_ack = bool(pkt.flags & FLAG_SYN) and bool(pkt.flags & FLAG_ACK)

        # 1. Verifikasi 3-Way Handshake dengan Nomor Urut TCP ISN + 1 (Anti-2-Packet-Blind-Spoofing)
        if is_c2s and is_pure_syn:
            flow.syn_seen = True
            flow.client_isn = pkt.seq
            prof.unverified_syns.append(now)
            prof.touched_ports[flow.server_port] = now
        elif (not is_c2s) and is_syn_ack and flow.syn_seen and not flow.handshake_verified:
            expected_c_ack = (flow.client_isn + 1) & 0xFFFFFFFF
            if pkt.ack == expected_c_ack:
                flow.syn_ack_seen = True
                flow.server_isn = pkt.seq
        elif is_c2s and bool(pkt.flags & FLAG_ACK) and not bool(pkt.flags & (FLAG_SYN | FLAG_RST)):
            if flow.syn_seen and flow.syn_ack_seen and not flow.handshake_verified:
                expected_seq = (flow.client_isn + 1) & 0xFFFFFFFF
                expected_ack = (flow.server_isn + 1) & 0xFFFFFFFF
                if pkt.seq == expected_seq and pkt.ack == expected_ack:
                    flow.handshake_verified = True
                    flow.c2s_max_seq = expected_seq
                    flow.s2c_max_seq = expected_ack
                    prof.last_verified_ts = now
                    prof.verified_ports[flow.server_port] = now
                    if prof.unverified_syns:
                        prof.unverified_syns.popleft()
                    # Promosikan ke tabel _verified_flows agar tidak bisa digusur oleh SYN flood
                    self._half_open_flows.pop(flow_key, None)
                    if len(self._verified_flows) >= self.config.max_tracked_flows:
                        self._verified_flows.popitem(last=False)
                    self._verified_flows[flow_key] = flow

        # 2. Akumulasi Payload (Deduplikasi Retransmisi TCP) & Rolling Buffer Cleartext
        if pkt.payload and flow.handshake_verified:
            seq_end = (pkt.seq + len(pkt.payload)) & 0xFFFFFFFF
            if is_c2s:
                delta = (seq_end - flow.c2s_max_seq) & 0xFFFFFFFF
                if 0 < delta < 0x80000000:
                    new_bytes = min(len(pkt.payload), delta)
                    flow.c2s_max_seq = seq_end
                    flow.total_payload_bytes += new_bytes
            else:
                delta = (seq_end - flow.s2c_max_seq) & 0xFFFFFFFF
                if 0 < delta < 0x80000000:
                    new_bytes = min(len(pkt.payload), delta)
                    flow.s2c_max_seq = seq_end
                    flow.total_payload_bytes += new_bytes

                    new_chunk = pkt.payload[-new_bytes:]
                    inspect_window = (flow.s2c_tail_buf + new_chunk[:MAX_CLEARTEXT_INSPECT_BYTES]).lower()
                    if any(marker in inspect_window for marker in CLEARTEXT_FAILURE_MARKERS):
                        prof.cleartext_failures.append(now)
                        flow.s2c_tail_buf = b""
                    else:
                        flow.s2c_tail_buf = new_chunk[-TAIL_BUFFER_BYTES:]

        # 3. Penutupan Sesi (FIN / RST)
        if bool(pkt.flags & (FLAG_FIN | FLAG_RST)):
            if not flow.handshake_verified:
                flow.closed = True
            else:
                # Validasi bahwa paket FIN/RST berada di sekitar jendela sequence yang sah
                ref_seq = flow.c2s_max_seq if is_c2s else flow.s2c_max_seq
                seq_diff = (pkt.seq - ref_seq) & 0xFFFFFFFF
                if seq_diff < 0x00100000 or ((ref_seq - pkt.seq) & 0xFFFFFFFF) < 0x00100000:
                    flow.closed = True
                    duration = max(0.0, flow.last_ts - flow.start_ts)
                    if (
                        not flow.accounted_short_flow
                        and duration <= self.config.max_short_flow_seconds
                        and self.config.min_auth_flow_bytes <= flow.total_payload_bytes <= self.config.max_auth_flow_bytes
                    ):
                        flow.accounted_short_flow = True
                        prof.short_flows.append((now, flow.server_port, flow.total_payload_bytes))

    def process_packet(self, pkt: Optional[TCPPacket]) -> List[NetAlert]:
        if pkt is None:
            return []
        src_ip = canonicalize_ip(pkt.src_ip)
        dst_ip = canonicalize_ip(pkt.dst_ip)
        if not src_ip or not dst_ip:
            return []

        alerts: List[NetAlert] = []
        pending_ban: Optional[Tuple[str, int, str]] = None

        with self._lock:
            resolved = self._resolve_flow_direction_locked(src_ip, dst_ip, pkt)
            if resolved is None:
                return []

            flow_key, is_c2s = resolved
            client_ip, _client_port, server_ip, server_port = flow_key
            # Jangan pernah memperlakukan protected server IP sebagai penyerang eksternal
            if client_ip in self._protected_ips:
                return []

            service_name = DEFAULT_AUTH_PORTS.get(server_port, f"TCP-{server_port}")
            now = pkt.timestamp
            is_pure_syn = bool(pkt.flags & FLAG_SYN) and not bool(pkt.flags & FLAG_ACK)

            prof = self._get_client_profile_locked(client_ip)
            prof.prune(now, self.config.window_seconds)

            flow = self._get_or_create_flow_locked(flow_key, is_c2s, is_pure_syn, now)
            self._update_handshake_and_payload_locked(flow_key, flow, prof, pkt, is_c2s, now)

            alerts, pending_ban = self._evaluate_rules_locked(
                prof, client_ip, server_ip, server_port, service_name, now
            )

        # Eksekusi pemblokiran Firewall OS & penulisan log di luar self._lock
        if pending_ban is not None:
            ban_ip, duration, reason = pending_ban
            ok = self.firewall.block_ip(ban_ip)
            with self._lock:
                if ok:
                    offenses = self._increment_offense_locked(ban_ip, pkt.timestamp)
                    self._active_bans[ban_ip] = NetBanRecord(
                        ip=ban_ip,
                        banned_at=pkt.timestamp,
                        expires_at=pkt.timestamp + duration,
                        offenses=offenses,
                        reason=reason,
                    )
                    final_action = f"FIREWALL_BLOCKED_{duration}S"
                else:
                    final_action = "FIREWALL_BLOCK_FAILED_CHECK_ADMIN_PRIVILEGES"
            for a in alerts:
                if a.action_taken == "PENDING_FIREWALL_BLOCK":
                    a.action_taken = final_action

        for alert in alerts:
            self._record_alert(alert)

        return alerts

    def _evaluate_rules_locked(
        self,
        prof: _ClientNetProfile,
        client_ip: str,
        server_ip: str,
        server_port: int,
        service_name: str,
        now: float,
    ) -> Tuple[List[NetAlert], Optional[Tuple[str, int, str]]]:
        alerts: List[NetAlert] = []
        pending_ban: Optional[Tuple[str, int, str]] = None

        # Rule 1: Encrypted Handshake Brute Force (wajib memenuhi keseragaman ukuran byte CV <= max_byte_cv)
        port_flows = [b for (_t, p, b) in prof.short_flows if p == server_port]
        if len(port_flows) >= self.config.encrypted_flow_threshold:
            mean_b = statistics.mean(port_flows)
            stdev_b = statistics.stdev(port_flows) if len(port_flows) > 1 else 0.0
            cv_b = (stdev_b / mean_b) if mean_b > 0 else 1.0

            if cv_b <= self.config.max_byte_cv:
                action, plan = self._plan_nips_ban_locked(
                    client_ip, "NET_ENCRYPTED_HANDSHAKE_BRUTE_FORCE", now, verified=True
                )
                if plan and pending_ban is None:
                    pending_ban = plan
                cd_ok = self._cooldown_ready(prof, f"ENC_{server_port}", now, 10.0)
                if plan is not None or cd_ok:
                    alerts.append(NetAlert(
                        timestamp=now,
                        severity="HIGH",
                        rule_name="NET_ENCRYPTED_HANDSHAKE_BRUTE_FORCE",
                        source_ip=client_ip,
                        target_ip=server_ip,
                        target_port=server_port,
                        service=service_name,
                        risk_score=90.0,
                        action_taken=action,
                        message=(
                            f"Terdeteksi Encrypted Brute Force pada {service_name} (port {server_port}) dari {client_ip}: "
                            f"{len(port_flows)} sesi pendek terverifikasi ISN dengan ukuran seragam "
                            f"(mean={mean_b:.0f}B, CV={cv_b:.3f})."
                        ),
                        metadata={
                            "short_verified_sessions": len(port_flows),
                            "mean_bytes": round(mean_b, 1),
                            "byte_cv": round(cv_b, 4),
                        },
                    ))

        # Rule 2: Cleartext Protocol Brute Force
        if len(prof.cleartext_failures) >= self.config.cleartext_fail_threshold:
            action, plan = self._plan_nips_ban_locked(
                client_ip, "NET_CLEARTEXT_AUTH_BRUTE_FORCE", now, verified=True
            )
            if plan and pending_ban is None:
                pending_ban = plan
            cd_ok = self._cooldown_ready(prof, f"CLR_{server_port}", now, 10.0)
            if plan is not None or cd_ok:
                alerts.append(NetAlert(
                    timestamp=now,
                    severity="HIGH",
                    rule_name="NET_CLEARTEXT_AUTH_BRUTE_FORCE",
                    source_ip=client_ip,
                    target_ip=server_ip,
                    target_port=server_port,
                    service=service_name,
                    risk_score=89.0,
                    action_taken=action,
                    message=(
                        f"Brute Force protokol {service_name} (port {server_port}) dari {client_ip}: "
                        f"{len(prof.cleartext_failures)} penolakan kredensial terdeteksi di aliran paket."
                    ),
                    metadata={"cleartext_failures": len(prof.cleartext_failures)},
                ))

        # Rule 3: Multi-Port Authentication Reconnaissance / Spray
        if len(prof.touched_ports) >= self.config.multi_port_threshold:
            multi_verified = len(prof.verified_ports) >= 2
            if self._cooldown_ready(prof, "MULTIPORT", now, 15.0):
                action, plan = self._plan_nips_ban_locked(
                    client_ip, "NET_MULTI_PORT_AUTH_SCAN", now, verified=multi_verified
                )
                if plan and pending_ban is None:
                    pending_ban = plan
                alerts.append(NetAlert(
                    timestamp=now,
                    severity="HIGH" if multi_verified else "MEDIUM",
                    rule_name="NET_MULTI_PORT_AUTH_SCAN",
                    source_ip=client_ip,
                    target_ip=server_ip,
                    target_port=server_port,
                    service="MULTI-AUTH",
                    risk_score=80.0 if multi_verified else 65.0,
                    action_taken=action,
                    message=(
                        f"IP {client_ip} memindai/menyerang {len(prof.touched_ports)} port autentikasi berbeda: "
                        f"{sorted(prof.touched_ports.keys())}."
                    ),
                    metadata={
                        "ports": sorted(prof.touched_ports.keys()),
                        "verified_ports": sorted(prof.verified_ports.keys()),
                    },
                ))

        # Rule 4: Unverified SYN Flood / Spoofed SYN Attack (Anti-SYN-Spoof Guard)
        recent_verified = prof.has_recent_verified_handshake(now, self.config.window_seconds)
        if len(prof.unverified_syns) >= self.config.syn_unverified_threshold and not recent_verified:
            if self._cooldown_ready(prof, "UNVERIFIED_SYN", now, 15.0):
                action, _ = self._plan_nips_ban_locked(
                    client_ip, "NET_UNVERIFIED_SYN_FLOOD_OR_SPOOF", now, verified=False
                )
                alerts.append(NetAlert(
                    timestamp=now,
                    severity="MEDIUM",
                    rule_name="NET_UNVERIFIED_SYN_FLOOD_OR_SPOOF",
                    source_ip=client_ip,
                    target_ip=server_ip,
                    target_port=server_port,
                    service=service_name,
                    risk_score=68.0,
                    action_taken=action,
                    message=(
                        f"Terdeteksi {len(prof.unverified_syns)} paket TCP SYN tanpa verifikasi ISN 3-Way Handshake "
                        f"dari {client_ip} ke port {server_port}. NIPS menahan blokir otomatis demi mencegah serangan IP Spoofing!"
                    ),
                    metadata={"unverified_syn_count": len(prof.unverified_syns)},
                ))

        return alerts, pending_ban

    @staticmethod
    def _cooldown_ready(prof: _ClientNetProfile, tag: str, now: float, cooldown_sec: float) -> bool:
        last = prof.alert_cooldowns.get(tag, -1e12)
        if now - last >= cooldown_sec:
            prof.alert_cooldowns[tag] = now
            return True
        return False

    def _peek_next_duration_locked(self, canon_ip: str, now: float) -> int:
        prev = self._offense_history.get(canon_ip)
        count = 0
        if prev is not None:
            prev_count, last_ts = prev
            if now - last_ts <= (2 * self.config.max_ban_seconds):
                count = prev_count
        shift = min(count, MAX_BACKOFF_SHIFT)
        return min(self.config.max_ban_seconds, self.config.base_ban_seconds * (1 << shift))

    def _increment_offense_locked(self, canon_ip: str, now: float) -> int:
        prev = self._offense_history.get(canon_ip)
        if prev is not None:
            count, last_ts = prev
            if now - last_ts > (2 * self.config.max_ban_seconds):
                count = 0
            new_count = count + 1
            self._offense_history.move_to_end(canon_ip)
        else:
            if len(self._offense_history) >= self.config.max_tracked_ips:
                self._offense_history.popitem(last=False)
            new_count = 1
        self._offense_history[canon_ip] = (new_count, now)
        return new_count

    def _plan_nips_ban_locked(
        self, canon_ip: str, reason: str, now: float, verified: bool
    ) -> Tuple[str, Optional[Tuple[str, int, str]]]:
        if self.config.mode != "ips":
            return "ALERT_ONLY_NIDS_MODE", None
        if not verified:
            return "NO_BAN_ANTI_SYN_SPOOF_GUARD", None
        if _ip_in_networks(canon_ip, self._whitelist_nets) or canon_ip in self._protected_ips:
            return "WHITELISTED_NO_BLOCK", None

        existing = self._active_bans.get(canon_ip)
        if existing and now < existing.expires_at:
            return f"ALREADY_BLOCKED_UNTIL_{int(existing.expires_at)}", None

        duration = self._peek_next_duration_locked(canon_ip, now)
        return "PENDING_FIREWALL_BLOCK", (canon_ip, duration, reason)

    def cleanup_expired_bans(self, now: Optional[float] = None) -> List[str]:
        now_ts = time.time() if now is None else now
        expired: List[str] = []
        with self._lock:
            expired = [ip for ip, rec in self._active_bans.items() if now_ts >= rec.expires_at]
            for ip in expired:
                self._active_bans.pop(ip, None)
        for ip in expired:
            self.firewall.unblock_ip(ip)
        return expired

    def clear_all_active_bans(self) -> List[str]:
        with self._lock:
            all_ips = list(self._active_bans.keys())
            self._active_bans.clear()
        for ip in all_ips:
            self.firewall.unblock_ip(ip)
        return all_ips

    def _record_alert(self, alert: NetAlert) -> None:
        if not self.config.quiet:
            ts_str = datetime.fromtimestamp(alert.timestamp).strftime("%Y-%m-%d %H:%M:%S")
            print(
                f"[{ts_str}] [{alert.severity}] {alert.rule_name} | {alert.source_ip} -> "
                f"{alert.target_ip}:{alert.target_port} ({sanitize_display_text(alert.service, 32)}) "
                f"| Action={alert.action_taken}\n"
                f"    -> {alert.message}",
                flush=True,
            )
        if not self.config.alert_log_path:
            return

        out_path = Path(self.config.alert_log_path)
        if out_path.is_symlink():
            return
        with self._io_lock:
            out_path.parent.mkdir(parents=True, exist_ok=True)
            flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
            try:
                fd = os.open(str(out_path), flags, 0o600)
                with os.fdopen(fd, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps(asdict(alert), ensure_ascii=False) + "\n")
            except OSError:
                pass


# =====================================================================
# Live Sniffer (Native Raw Socket & Optional Scapy dengan Throttled Cleanup)
# =====================================================================

def sniff_live_raw_socket(engine: NetworkNIDSNIPS, bind_ip: str = "0.0.0.0") -> None:
    """Sniffer paket TCP live menggunakan Raw Socket bawaan Python (IPv4 di Windows, Ethernet IPv4+IPv6 di Linux)."""
    sys_name = platform.system().lower()
    last_cleanup = time.time()

    if sys_name == "windows":
        if bind_ip == "0.0.0.0":
            bind_ip = _detect_primary_local_ip()
        sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
        sock.bind((bind_ip, 0))
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
        sock.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
        print(
            f"[*] Network NIDS/NIPS ({engine.config.mode.upper()}) live raw-socket (IPv4) aktif pada {bind_ip}",
            flush=True,
        )
        try:
            while True:
                raw_data, _ = sock.recvfrom(65535)
                now = time.time()
                if now - last_cleanup >= CLEANUP_THROTTLE_SECONDS:
                    engine.cleanup_expired_bans(now)
                    last_cleanup = now
                pkt = decode_ipv4_tcp_packet(raw_data, now)
                if pkt:
                    engine.process_packet(pkt)
        finally:
            sock.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
            sock.close()
    else:
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
        print(f"[*] Network NIDS/NIPS ({engine.config.mode.upper()}) live AF_PACKET (IPv4/IPv6) aktif", flush=True)
        try:
            while True:
                raw_frame, _ = sock.recvfrom(65535)
                now = time.time()
                if now - last_cleanup >= CLEANUP_THROTTLE_SECONDS:
                    engine.cleanup_expired_bans(now)
                    last_cleanup = now
                pkt = decode_ethernet_frame(raw_frame, now)
                if pkt:
                    engine.process_packet(pkt)
        finally:
            sock.close()


def sniff_live_scapy(engine: NetworkNIDSNIPS, iface: Optional[str] = None) -> None:
    """Sniffer paket TCP live (IPv4 & IPv6) menggunakan Scapy lengkap dengan ekstraksi seq/ack."""
    from scapy.all import IP, IPv6, TCP, Raw, sniff  # type: ignore

    print(
        f"[*] Network NIDS/NIPS ({engine.config.mode.upper()}) Scapy sniffer aktif (iface={iface or 'default'})",
        flush=True,
    )
    last_cleanup = [time.time()]

    def _on_pkt(scapy_pkt) -> None:
        if TCP not in scapy_pkt:
            return
        if IP in scapy_pkt:
            ip_layer = scapy_pkt[IP]
        elif IPv6 in scapy_pkt:
            ip_layer = scapy_pkt[IPv6]
        else:
            return

        tcp_layer = scapy_pkt[TCP]
        payload = bytes(scapy_pkt[Raw].load) if Raw in scapy_pkt else b""
        now = float(scapy_pkt.time)
        if now - last_cleanup[0] >= CLEANUP_THROTTLE_SECONDS:
            engine.cleanup_expired_bans(now)
            last_cleanup[0] = now

        pkt = TCPPacket(
            timestamp=now,
            src_ip=str(ip_layer.src),
            dst_ip=str(ip_layer.dst),
            src_port=int(tcp_layer.sport),
            dst_port=int(tcp_layer.dport),
            flags=int(tcp_layer.flags),
            payload=payload,
            seq=int(tcp_layer.seq),
            ack=int(tcp_layer.ack),
        )
        engine.process_packet(pkt)

    sniff(iface=iface, filter="tcp", prn=_on_pkt, store=False)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Modul 3: Network Packet/Flow Brute-Force NIDS & NIPS (Mandiri)")
    parser.add_argument("--mode", choices=["ids", "ips"], default="ids", help="ids (deteksi) atau ips (blokir firewall anti-spoof)")
    parser.add_argument("--pcap", help="Analisis file rekaman paket .pcap (otomatis dry-run firewall agar aman)")
    parser.add_argument("--apply-firewall-on-pcap", action="store_true", help="Terapkan blokir firewall nyata saat replay --pcap")
    parser.add_argument("--backend", choices=["raw", "scapy"], default="raw", help="Backend live capture (default: raw socket)")
    parser.add_argument("--bind-ip", default="0.0.0.0", help="IP interface lokal untuk Windows Raw Socket")
    parser.add_argument("--iface", default=None, help="Nama interface jaringan untuk backend Scapy")
    parser.add_argument("--protected-ips", default="", help="Daftar IP server lokal yang dilindungi (mencegah self-ban outbound)")
    parser.add_argument("--ports", default="21,22,23,389,445,993,1433,3306,3389,5432,5900", help="Daftar port autentikasi yang dipantau")
    parser.add_argument("--ban-seconds", type=int, default=300, help="Durasi blokir firewall awal dalam detik")
    parser.add_argument("--whitelist", default="127.0.0.0/8,::1", help="Daftar IP/CIDR whitelist")
    parser.add_argument("--alert-log", default="alerts_net.jsonl", help="File output alert JSONL")
    parser.add_argument("--keep-bans-on-exit", action="store_true", help="Jangan hapus aturan blokir sementara saat skrip dihentikan")
    args = parser.parse_args(argv)

    if args.ban_seconds <= 0:
        parser.error("--ban-seconds harus lebih besar dari 0.")

    ports = {int(p.strip()) for p in args.ports.split(",") if p.strip().isdigit()}
    whitelist = [x.strip() for x in args.whitelist.split(",") if x.strip()]
    protected_ips = {x.strip() for x in args.protected_ips.split(",") if x.strip()}
    if not args.pcap and not protected_ips:
        detected_ip = _detect_primary_local_ip()
        if detected_ip and detected_ip != "127.0.0.1":
            protected_ips.add(detected_ip)

    try:
        _compile_networks(whitelist)
    except ValueError as exc:
        parser.error(f"Format IP/CIDR pada --whitelist tidak valid: {exc}")

    cfg = NetworkBruteForceConfig(
        mode=args.mode,
        monitored_ports=ports,
        protected_server_ips=protected_ips,
        base_ban_seconds=args.ban_seconds,
        whitelist=whitelist,
        alert_log_path=args.alert_log,
    )

    # Keamanan operasional: replay --pcap menggunakan Dry-Run firewall secara default
    fw_backend: NetFirewallBackend
    if args.pcap and not args.apply_firewall_on_pcap:
        fw_backend = DryRunNetFirewallBackend()
    else:
        fw_backend = OSNetFirewallBackend()

    engine = NetworkNIDSNIPS(cfg, firewall_backend=fw_backend)

    if args.pcap:
        dry_note = " [DRY-RUN FIREWALL]" if isinstance(fw_backend, DryRunNetFirewallBackend) and cfg.mode == "ips" else ""
        print(f"[*] Menganalisis file PCAP: {args.pcap} (Mode: {cfg.mode.upper()}{dry_note})", flush=True)
        count = 0
        last_clean_ts = -1e12
        for pkt in read_pcap_file(args.pcap):
            count += 1
            if pkt.timestamp - last_clean_ts >= CLEANUP_THROTTLE_SECONDS:
                engine.cleanup_expired_bans(now=pkt.timestamp)
                last_clean_ts = pkt.timestamp
            engine.process_packet(pkt)
        print(f"[*] Selesai memproses {count} paket TCP dari {args.pcap}.", flush=True)
        return 0

    try:
        if args.backend == "scapy":
            sniff_live_scapy(engine, iface=args.iface)
        else:
            sniff_live_raw_socket(engine, bind_ip=args.bind_ip)
    except PermissionError:
        print("[!] Error: Live packet sniffing membutuhkan hak akses Administrator / root.", file=sys.stderr, flush=True)
        return 1
    except OSError as exc:
        print(f"[!] Socket error ({exc}). Pastikan terminal dijalankan sebagai Administrator/root.", file=sys.stderr, flush=True)
        return 1
    except KeyboardInterrupt:
        print("\n[*] Menghentikan Network NIDS/NIPS...", flush=True)
    finally:
        if cfg.mode == "ips" and not args.keep_bans_on_exit:
            cleaned = engine.clear_all_active_bans()
            if cleaned:
                print(f"[*] Membersihkan {len(cleaned)} aturan blokir sementara dari Firewall OS.", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
