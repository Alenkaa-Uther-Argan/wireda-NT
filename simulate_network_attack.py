#!/usr/bin/env python3
"""
Simulator Serangan Brute Force Level Jaringan / Aliran Paket (Modul 3 - Hardened V2)
------------------------------------------------------------------------------------
Menghasilkan file `.pcap` asli (kompatibel penuh dengan Wireshark beserta RFC 1071 checksum)
lalu memutarnya melalui mesin Network NIDS & NIPS untuk mendemonstrasikan:
1. Encrypted SSH Brute Force (Port 22): Handshake ISN valid + ukuran byte sesi gagal seragam -> Blokir Firewall.
2. Serangan 2-Packet Blind SYN + Fake ACK Spoofing (memalsukan DNS 8.8.8.8): NIPS mendeteksi bahwa nomor ACK
   palsu tidak cocok dengan `server_isn + 1` dan MENOLAK memblokir 8.8.8.8!
3. Cleartext FTP Brute Force (Port 21) dengan segmentasi TCP (`"530 Logi"` + `"n incorrect"`): Terdeteksi
   oleh Rolling Tail Buffer -> Blokir Firewall.
"""

from pathlib import Path
import time
from typing import List, Tuple

from network_nids_nips import (
    FLAG_ACK,
    FLAG_FIN,
    FLAG_PSH,
    FLAG_RST,
    FLAG_SYN,
    NetFirewallBackend,
    NetworkBruteForceConfig,
    NetworkNIDSNIPS,
    build_ethernet_ipv4_tcp_frame,
    read_pcap_file,
    write_pcap_file,
)


class SimulationNetFirewall(NetFirewallBackend):
    def __init__(self):
        self.blocked_ips: set[str] = set()

    def block_ip(self, ip: str) -> bool:
        self.blocked_ips.add(ip)
        print(f"    [NIPS FIREWALL BLOCK] Menambahkan aturan DROP untuk IP terverifikasi ISN: {ip}")
        return True

    def unblock_ip(self, ip: str) -> bool:
        self.blocked_ips.discard(ip)
        print(f"    [NIPS AUTO-UNBAN]     Menghapus aturan DROP untuk IP: {ip}")
        return True


def generate_attack_pcap(pcap_path: Path, base_ts: float) -> None:
    frames: List[Tuple[float, bytes]] = []
    srv_ip = "10.0.0.50"

    # 1. Encrypted SSH Brute Force dari 203.0.113.77 (6 koneksi terenkripsi gagal dengan ISN valid & ukuran seragam)
    ssh_attacker = "203.0.113.77"
    for i in range(6):
        t0 = base_ts + i * 1.5
        cport = 45000 + i
        c_isn = 10_000 + i * 500
        s_isn = 90_000 + i * 700
        c_payload = b"E" * (940 + (i % 3) * 10)
        s_payload = b"R" * (1310 + (i % 2) * 15)
        frames.extend([
            (t0 + 0.00, build_ethernet_ipv4_tcp_frame(ssh_attacker, srv_ip, cport, 22, FLAG_SYN, seq=c_isn, ack=0)),
            (t0 + 0.01, build_ethernet_ipv4_tcp_frame(srv_ip, ssh_attacker, 22, cport, FLAG_SYN | FLAG_ACK, seq=s_isn, ack=c_isn + 1)),
            (t0 + 0.02, build_ethernet_ipv4_tcp_frame(ssh_attacker, srv_ip, cport, 22, FLAG_ACK, seq=c_isn + 1, ack=s_isn + 1)),
            (t0 + 0.10, build_ethernet_ipv4_tcp_frame(ssh_attacker, srv_ip, cport, 22, FLAG_PSH | FLAG_ACK, c_payload, seq=c_isn + 1, ack=s_isn + 1)),
            (t0 + 0.25, build_ethernet_ipv4_tcp_frame(srv_ip, ssh_attacker, 22, cport, FLAG_PSH | FLAG_ACK, s_payload, seq=s_isn + 1, ack=c_isn + 1 + len(c_payload))),
            (t0 + 0.35, build_ethernet_ipv4_tcp_frame(srv_ip, ssh_attacker, 22, cport, FLAG_FIN | FLAG_ACK, seq=s_isn + 1 + len(s_payload), ack=c_isn + 1 + len(c_payload))),
            (t0 + 0.36, build_ethernet_ipv4_tcp_frame(ssh_attacker, srv_ip, cport, 22, FLAG_RST, seq=c_isn + 1 + len(c_payload), ack=s_isn + 2 + len(s_payload))),
        ])

    # 2. Serangan 2-Packet Blind SYN + Fake ACK Spoofing yang memalsukan IP DNS Publik 8.8.8.8
    for i in range(9):
        t0 = base_ts + 30.0 + i * 0.2
        cport = 31000 + i
        frames.extend([
            (t0 + 0.00, build_ethernet_ipv4_tcp_frame("8.8.8.8", srv_ip, cport, 3389, FLAG_SYN, seq=4000, ack=0)),
            (t0 + 0.01, build_ethernet_ipv4_tcp_frame(srv_ip, "8.8.8.8", 3389, cport, FLAG_SYN | FLAG_ACK, seq=777_000, ack=4001)),
            # Blind ACK palsu dengan ack=0 (gagal menebak server_isn 777_000 + 1!)
            (t0 + 0.02, build_ethernet_ipv4_tcp_frame("8.8.8.8", srv_ip, cport, 3389, FLAG_ACK, seq=4001, ack=0)),
        ])

    # 3. Serangan Cleartext FTP Brute Force dengan Segmentasi TCP pada Port 21
    ftp_attacker = "198.51.100.66"
    t_ftp = base_ts + 50.0
    c_isn, s_isn = 20_000, 60_000
    frames.extend([
        (t_ftp + 0.00, build_ethernet_ipv4_tcp_frame(ftp_attacker, srv_ip, 53100, 21, FLAG_SYN, seq=c_isn, ack=0)),
        (t_ftp + 0.01, build_ethernet_ipv4_tcp_frame(srv_ip, ftp_attacker, 21, 53100, FLAG_SYN | FLAG_ACK, seq=s_isn, ack=c_isn + 1)),
        (t_ftp + 0.02, build_ethernet_ipv4_tcp_frame(ftp_attacker, srv_ip, 53100, 21, FLAG_ACK, seq=c_isn + 1, ack=s_isn + 1)),
    ])
    c_seq, s_seq = c_isn + 1, s_isn + 1
    for i in range(4):
        cmd_bytes = b"PASS 123456\r\n"
        seg1 = b"530 Logi"
        seg2 = b"n incorrect\r\n"
        frames.append((t_ftp + 0.5 + i, build_ethernet_ipv4_tcp_frame(ftp_attacker, srv_ip, 53100, 21, FLAG_PSH | FLAG_ACK, cmd_bytes, seq=c_seq, ack=s_seq)))
        frames.append((t_ftp + 0.55 + i, build_ethernet_ipv4_tcp_frame(srv_ip, ftp_attacker, 21, 53100, FLAG_PSH | FLAG_ACK, seg1, seq=s_seq, ack=c_seq + len(cmd_bytes))))
        frames.append((t_ftp + 0.60 + i, build_ethernet_ipv4_tcp_frame(srv_ip, ftp_attacker, 21, 53100, FLAG_PSH | FLAG_ACK, seg2, seq=s_seq + len(seg1), ack=c_seq + len(cmd_bytes))))
        c_seq += len(cmd_bytes)
        s_seq += len(seg1) + len(seg2)

    write_pcap_file(str(pcap_path), frames)


def run_simulation() -> None:
    out_dir = Path(__file__).resolve().parent / "sim_output"
    out_dir.mkdir(exist_ok=True)
    pcap_file = out_dir / "synthetic_bruteforce_capture.pcap"
    alert_file = out_dir / "alerts_net_sim.jsonl"
    if alert_file.exists():
        alert_file.unlink()

    base_ts = time.time()
    generate_attack_pcap(pcap_file, base_ts)

    fw_sim = SimulationNetFirewall()
    cfg = NetworkBruteForceConfig(
        mode="ips",
        encrypted_flow_threshold=5,
        cleartext_fail_threshold=4,
        syn_unverified_threshold=8,
        protected_server_ips={"10.0.0.50"},
        base_ban_seconds=180,
        alert_log_path=str(alert_file),
    )
    engine = NetworkNIDSNIPS(cfg, firewall_backend=fw_sim)

    print("=" * 82)
    print("SIMULASI MODUL 3 (HARDENED V2): NETWORK PACKET & FLOW NIDS + NIPS (Replay .pcap)")
    print("=" * 82)
    print(f"[*] Memutar rekaman paket dari: {pcap_file}\n")

    pkt_count = 0
    for pkt in read_pcap_file(str(pcap_file)):
        pkt_count += 1
        engine.process_packet(pkt)

    print("\n" + "-" * 82)
    print(f"[+] Total paket TCP dianalisis                        : {pkt_count} paket")
    print(f"[+] File PCAP (checksum valid Wireshark)              : {pcap_file}")
    print(f"[+] File Alert Network JSONL tersimpan di             : {alert_file}")
    print(f"[+] IP Penyerang Terverifikasi ISN yang Diblokir NIPS : {sorted(fw_sim.blocked_ips)}")
    print(
        f"[+] Apakah Blind SYN+ACK Spoof 8.8.8.8 ikut diblokir? : "
        f"{'YA (BAHAYA!)' if '8.8.8.8' in fw_sim.blocked_ips else 'TIDAK (Tertahan Verifikasi TCP ISN seq/ack)'}"
    )


if __name__ == "__main__":
    run_simulation()
