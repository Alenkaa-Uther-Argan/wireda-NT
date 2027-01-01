from pathlib import Path
import struct
import tempfile
from typing import List, Tuple
import unittest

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
    canonicalize_ip,
    compute_internet_checksum,
    decode_ethernet_frame,
    read_pcap_file,
    write_pcap_file,
)


class FakeNetFirewall(NetFirewallBackend):
    def __init__(self):
        self.blocked: set[str] = set()
        self.events: List[Tuple[str, str]] = []

    def block_ip(self, ip: str) -> bool:
        self.blocked.add(ip)
        self.events.append(("BLOCK", ip))
        return True

    def unblock_ip(self, ip: str) -> bool:
        self.blocked.discard(ip)
        self.events.append(("UNBLOCK", ip))
        return True


def make_verified_ssh_failed_flow(
    base_ts: float,
    client_ip: str,
    client_port: int,
    server_ip: str = "10.0.0.50",
    server_port: int = 22,
    client_bytes: int = 920,
    server_bytes: int = 1280,
    client_isn: int = 10_000,
    server_isn: int = 80_000,
) -> List[Tuple[float, bytes]]:
    """Mensimulasikan 1 siklus penuh koneksi SSH terenkripsi dengan nomor urut TCP seq/ack yang valid."""
    c_seq = (client_isn + 1) & 0xFFFFFFFF
    s_seq = (server_isn + 1) & 0xFFFFFFFF
    c_payload = b"C" * client_bytes
    s_payload = b"S" * server_bytes
    return [
        # 1. Valid 3-Way Handshake dengan verifikasi ISN + 1
        (base_ts + 0.00, build_ethernet_ipv4_tcp_frame(client_ip, server_ip, client_port, server_port, FLAG_SYN, seq=client_isn, ack=0)),
        (base_ts + 0.01, build_ethernet_ipv4_tcp_frame(server_ip, client_ip, server_port, client_port, FLAG_SYN | FLAG_ACK, seq=server_isn, ack=c_seq)),
        (base_ts + 0.02, build_ethernet_ipv4_tcp_frame(client_ip, server_ip, client_port, server_port, FLAG_ACK, seq=c_seq, ack=s_seq)),
        # 2. Pertukaran payload terenkripsi
        (base_ts + 0.10, build_ethernet_ipv4_tcp_frame(client_ip, server_ip, client_port, server_port, FLAG_PSH | FLAG_ACK, c_payload, seq=c_seq, ack=s_seq)),
        (base_ts + 0.25, build_ethernet_ipv4_tcp_frame(server_ip, client_ip, server_port, client_port, FLAG_PSH | FLAG_ACK, s_payload, seq=s_seq, ack=(c_seq + client_bytes) & 0xFFFFFFFF)),
        # 3. Teardown
        (base_ts + 0.40, build_ethernet_ipv4_tcp_frame(server_ip, client_ip, server_port, client_port, FLAG_FIN | FLAG_ACK, seq=(s_seq + server_bytes) & 0xFFFFFFFF, ack=(c_seq + client_bytes) & 0xFFFFFFFF)),
        (base_ts + 0.41, build_ethernet_ipv4_tcp_frame(client_ip, server_ip, client_port, server_port, FLAG_RST, seq=(c_seq + client_bytes) & 0xFFFFFFFF, ack=(s_seq + server_bytes + 1) & 0xFFFFFFFF)),
    ]


class TestPacketAndPcapCodec(unittest.TestCase):
    def test_valid_rfc1071_ipv4_checksum_and_pcap_usec_rollover_roundtrip(self):
        tmp_dir = tempfile.TemporaryDirectory()
        try:
            pcap_path = Path(tmp_dir.name) / "test_roundtrip.pcap"
            frame = build_ethernet_ipv4_tcp_frame(
                src_ip="203.0.113.5",
                dst_ip="10.0.0.10",
                src_port=51111,
                dst_port=21,
                flags=FLAG_PSH | FLAG_ACK,
                payload=b"530 Login incorrect\r\n",
                seq=12345,
                ack=67890,
            )
            # Checksum header IPv4 yang valid bila dihitung ulang atas 20 byte header hasilnya wajib 0
            ip_header = frame[14:34]
            self.assertEqual(compute_internet_checksum(ip_header), 0)

            pkt_direct = decode_ethernet_frame(frame, timestamp=1000.9999999)
            self.assertIsNotNone(pkt_direct)
            self.assertEqual(pkt_direct.seq, 12345)
            self.assertEqual(pkt_direct.ack, 67890)

            # Uji timestamp 1000.9999999 agar ts_usec tidak overflow menjadi 1_000_000
            write_pcap_file(str(pcap_path), [(1000.9999999, frame)])
            raw_bytes = pcap_path.read_bytes()
            ts_sec, ts_usec = struct.unpack("<II", raw_bytes[24:32])
            self.assertEqual(ts_sec, 1001)
            self.assertEqual(ts_usec, 0)

            pkts = list(read_pcap_file(str(pcap_path)))
            self.assertEqual(len(pkts), 1)
            self.assertEqual(pkts[0].payload, b"530 Login incorrect\r\n")
        finally:
            tmp_dir.cleanup()

    def test_canonicalize_ip_rejects_scope_id(self):
        self.assertEqual(canonicalize_ip("2001:0DB8::1"), "2001:db8::1")
        self.assertIsNone(canonicalize_ip("fe80::1%eth0"))


class TestNetworkNIDSNIPSDetectionAndSecurity(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.alert_path = Path(self.tmp_dir.name) / "alerts_net.jsonl"
        self.fw = FakeNetFirewall()
        self.cfg = NetworkBruteForceConfig(
            mode="ips",
            encrypted_flow_threshold=5,
            cleartext_fail_threshold=4,
            syn_unverified_threshold=8,
            multi_port_threshold=4,
            base_ban_seconds=60,
            whitelist=["127.0.0.0/8", "::1", "10.0.0.1"],
            protected_server_ips={"10.0.0.50"},
            alert_log_path=str(self.alert_path),
            quiet=True,
        )
        self.engine = NetworkNIDSNIPS(self.cfg, firewall_backend=self.fw)

    def tearDown(self):
        self.tmp_dir.cleanup()

    def test_detects_encrypted_ssh_brute_force_via_flow_byte_uniformity_and_blocks(self):
        base_ts = 1_000_000.0
        alerts = []
        for i in range(6):
            frames = make_verified_ssh_failed_flow(
                base_ts=base_ts + i * 2.0,
                client_ip="203.0.113.77",
                client_port=40000 + i,
                client_bytes=900 + (i % 3) * 15,
                server_bytes=1250 + (i % 2) * 20,
            )
            for ts, raw_frame in frames:
                pkt = decode_ethernet_frame(raw_frame, ts)
                alerts.extend(self.engine.process_packet(pkt))

        rules = {a.rule_name for a in alerts}
        self.assertIn("NET_ENCRYPTED_HANDSHAKE_BRUTE_FORCE", rules)
        self.assertIn("203.0.113.77", self.fw.blocked)

        self.engine.cleanup_expired_bans(now=base_ts + 120.0)
        self.assertNotIn("203.0.113.77", self.fw.blocked)

    def test_defeats_2_packet_blind_syn_plus_fake_ack_spoofing_attack(self):
        """
        CRITICAL-01: Penyerang off-path memalsukan IP 8.8.8.8:
        1) Mengirim SYN palsu (seq=1000) -> server nyata membalas SYN-ACK (seq=999000, ack=1001).
        2) Penyerang mengirim ACK buta (seq=1001, ack=12345 SALAH karena tidak tahu server_isn 999000!)
           diikuti payload + FIN palsu sebanyak 8 sesi!
        NIPS WAJIB menolak verifikasi handshake dan DILARANG memblokir 8.8.8.8!
        """
        base_ts = 2_000_000.0
        for i in range(8):
            cport = 33000 + i
            spoofed_flow = [
                (base_ts + i, build_ethernet_ipv4_tcp_frame("8.8.8.8", "10.0.0.50", cport, 22, FLAG_SYN, seq=1000, ack=0)),
                (base_ts + i + 0.01, build_ethernet_ipv4_tcp_frame("10.0.0.50", "8.8.8.8", 22, cport, FLAG_SYN | FLAG_ACK, seq=999_000, ack=1001)),
                # Blind ACK dengan nomor ack=0 (bukan 999_001!)
                (base_ts + i + 0.02, build_ethernet_ipv4_tcp_frame("8.8.8.8", "10.0.0.50", cport, 22, FLAG_ACK, seq=1001, ack=0)),
                (base_ts + i + 0.05, build_ethernet_ipv4_tcp_frame("8.8.8.8", "10.0.0.50", cport, 22, FLAG_PSH | FLAG_ACK, b"X" * 1200, seq=1001, ack=0)),
                (base_ts + i + 0.10, build_ethernet_ipv4_tcp_frame("8.8.8.8", "10.0.0.50", cport, 22, FLAG_FIN | FLAG_ACK, seq=2201, ack=0)),
            ]
            for ts, fr in spoofed_flow:
                self.engine.process_packet(decode_ethernet_frame(fr, ts))

        self.assertNotIn("8.8.8.8", self.fw.blocked)

    def test_detects_segmented_cleartext_ftp_530_split_across_tcp_packets_without_counting_retransmissions(self):
        """HIGH-07: Pesan '530 Login incorrect' dibelah menjadi 2 paket TCP + ada retransmisi paket."""
        base_ts = 3_000_000.0
        attacker_ip = "198.51.100.55"
        server_ip = "10.0.0.50"
        alerts = []

        c_isn, s_isn = 5000, 9000
        handshake = [
            (base_ts + 0.00, build_ethernet_ipv4_tcp_frame(attacker_ip, server_ip, 52000, 21, FLAG_SYN, seq=c_isn, ack=0)),
            (base_ts + 0.01, build_ethernet_ipv4_tcp_frame(server_ip, attacker_ip, 21, 52000, FLAG_SYN | FLAG_ACK, seq=s_isn, ack=c_isn + 1)),
            (base_ts + 0.02, build_ethernet_ipv4_tcp_frame(attacker_ip, server_ip, 52000, 21, FLAG_ACK, seq=c_isn + 1, ack=s_isn + 1)),
        ]
        for ts, fr in handshake:
            alerts.extend(self.engine.process_packet(decode_ethernet_frame(fr, ts)))

        c_seq = c_isn + 1
        s_seq = s_isn + 1
        for i in range(4):
            req_bytes = b"PASS wrong123\r\n"
            part1 = b"530 Logi"
            part2 = b"n incorrect.\r\n"
            f_req = build_ethernet_ipv4_tcp_frame(attacker_ip, server_ip, 52000, 21, FLAG_PSH | FLAG_ACK, req_bytes, seq=c_seq, ack=s_seq)
            f_p1 = build_ethernet_ipv4_tcp_frame(server_ip, attacker_ip, 21, 52000, FLAG_PSH | FLAG_ACK, part1, seq=s_seq, ack=c_seq + len(req_bytes))
            f_p2 = build_ethernet_ipv4_tcp_frame(server_ip, attacker_ip, 21, 52000, FLAG_PSH | FLAG_ACK, part2, seq=s_seq + len(part1), ack=c_seq + len(req_bytes))
            # Kirim juga retransmisi duplikat f_p2 (seq sama) untuk memastikan tidak dihitung ganda
            alerts.extend(self.engine.process_packet(decode_ethernet_frame(f_req, base_ts + 1.0 + i)))
            alerts.extend(self.engine.process_packet(decode_ethernet_frame(f_p1, base_ts + 1.1 + i)))
            alerts.extend(self.engine.process_packet(decode_ethernet_frame(f_p2, base_ts + 1.2 + i)))
            alerts.extend(self.engine.process_packet(decode_ethernet_frame(f_p2, base_ts + 1.25 + i)))
            c_seq += len(req_bytes)
            s_seq += len(part1) + len(part2)

        self.assertTrue(any(a.rule_name == "NET_CLEARTEXT_AUTH_BRUTE_FORCE" for a in alerts))
        self.assertIn(attacker_ip, self.fw.blocked)

    def test_syn_flood_does_not_evict_established_verified_flows_and_protects_outbound_server_ip(self):
        # Set kapasitas kecil untuk menguji pemisahan tabel half-open SYN vs established flows
        small_cfg = NetworkBruteForceConfig(
            mode="ips",
            encrypted_flow_threshold=3,
            max_tracked_flows=10,
            protected_server_ips={"10.0.0.50"},
            alert_log_path=str(self.alert_path),
            quiet=True,
        )
        eng = NetworkNIDSNIPS(small_cfg, firewall_backend=self.fw)
        base_ts = 4_000_000.0

        # 1) Koneksi keluar (outbound) DARI protected server IP 10.0.0.50 menuju server SSH luar tidak boleh memblokir 10.0.0.50!
        for i in range(4):
            for ts, fr in make_verified_ssh_failed_flow(base_ts + i, client_ip="10.0.0.50", client_port=55000 + i, server_ip="198.51.100.10", server_port=22):
                eng.process_packet(decode_ethernet_frame(fr, ts))
        self.assertNotIn("10.0.0.50", self.fw.blocked)

        # 2) Banjir 30 paket SYN palsu di tengah-tengah serangan SSH asli tidak boleh menghapus flow established milik penyerang
        alerts = []
        for i in range(3):
            flow_pkts = make_verified_ssh_failed_flow(base_ts + 50 + i * 2, client_ip="203.0.113.88", client_port=42000 + i, server_ip="10.0.0.50")
            # Kirim handshake + payload dulu
            for ts, fr in flow_pkts[:5]:
                eng.process_packet(decode_ethernet_frame(fr, ts))
            # Banjiri dengan 25 SYN half-open palsu (melebihi max_tracked_flows=10!)
            for s in range(25):
                syn_f = build_ethernet_ipv4_tcp_frame(f"192.0.2.{s + 1}", "10.0.0.50", 30000 + s, 22, FLAG_SYN, seq=100)
                eng.process_packet(decode_ethernet_frame(syn_f, base_ts + 50 + i * 2 + 0.3))
            # Kirim paket penutup FIN/RST milik penyerang asli
            for ts, fr in flow_pkts[5:]:
                alerts.extend(eng.process_packet(decode_ethernet_frame(fr, ts)))

        self.assertIn("203.0.113.88", self.fw.blocked)


if __name__ == "__main__":
    unittest.main()
