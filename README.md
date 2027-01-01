# Network Packet & TCP Flow Brute-Force NIDS & NIPS (`network_nids_nips.py`)

[![CI](https://github.com/Alenkaa-Uther-Argan/network-bruteforce-nids-nips/actions/workflows/ci.yml/badge.svg)](https://github.com/Alenkaa-Uther-Argan/network-bruteforce-nids-nips/actions/workflows/ci.yml)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)
![Dependencies: Zero](https://img.shields.io/badge/dependencies-zero%20(stdlib)-brightgreen.svg)
![Platform: Windows | Linux](https://img.shields.io/badge/platform-Windows%20%7C%20Linux-informational.svg)

Sistem **Network Intrusion Detection System (NIDS)** dan **Network Intrusion Prevention System (NIPS)** mandiri berbasis Python untuk mendeteksi dan memblokir serangan *brute force* langsung dari paket jaringan dan perilaku aliran TCP (*5-tuple TCP Flow*)—baik pada **protokol terenkripsi** (SSH, RDP, SMB, IMAPS, Database) maupun **protokol cleartext** (FTP, Telnet, HTTP).

Berjalan dengan **100% Python Standard Library** menggunakan *Raw Socket* dan codec file `.pcap` standar Wireshark bawaan (serta mendukung opsi `--backend scapy` jika Scapy terpasang).

---

## Daftar Isi
- [Arsitektur & Heuristik Aliran Paket](#arsitektur--heuristik-aliran-paket)
- [Aturan Deteksi (NIDS)](#aturan-deteksi-nids)
- [Perlindungan Anti-SYN-Spoofing Berbasis TCP ISN](#perlindungan-anti-syn-spoofing-berbasis-tcp-isn)
- [Instalasi & Persyaratan](#instalasi--persyaratan)
- [Panduan Penggunaan CLI](#panduan-penggunaan-cli)
- [Format Output Alert (JSONL)](#format-output-alert-jsonl)
- [Pengujian & Simulasi PCAP](#pengujian--simulasi-pcap)

---

## Arsitektur & Heuristik Aliran Paket

Pada trafik jaringan terenkripsi seperti **SSH (`22`)** atau **RDP (`3389`)**, NIDS tidak dapat membaca teks *username* maupun pesan `"Access denied"` di dalam payload. Modul ini memecahkan masalah tersebut dengan memantau siklus hidup aliran 5-tuple TCP `(client_ip, client_port, server_ip, server_port)`:

1. **Verifikasi 3-Way Handshake Berbasis Nomor Urut (`ISN + 1`):** Mencatat `client_isn` pada paket `SYN` dan `server_isn` pada `SYN-ACK`, lalu memvalidasi bahwa paket `ACK` dari klien benar-benar berisi `seq == client_isn + 1` dan `ack == server_isn + 1`.
2. **Heuristik Keseragaman Ukuran Byte Sesi Pendek (*Encrypted Brute Force*):** Setiap siklus gagal login pada SSH/RDP mempertukarkan jumlah byte handshake & autentikasi yang hampir selalu seragam lalu diputus (`FIN`/`RST`) dalam hitungan detik. Jika sebuah IP menghasilkan $\ge 6$ sesi pendek terverifikasi dengan **Koefisien Variasi Ukuran Byte ($CV = \sigma / \mu$) $\le 0.25$**, NIDS mengidentifikasinya sebagai serangan *brute force* terenkripsi otomatis.
3. **Rolling 64-Byte Tail Buffer & Deduplikasi Retransmisi (*Cleartext Brute Force*):** Menyatukan potongan akhir segmen TCP sebelumnya dengan segmen baru sehingga penolakan seperti `"530 Login incorrect"` tetap tertangkap meskipun dibelah lintas paket TCP, tanpa menghitung ulang paket retransmisi.

```mermaid
flowchart LR
    P["Live Raw Socket / Scapy / File .pcap"] --> D["Dekoder Ethernet / VLAN / IPv4 / IPv6 / TCP"]
    D --> H["Half-Open SYN Table vs Verified ISN Flow Table"]
    H --> R["Evaluasi Heuristik Byte-CV & Rolling Cleartext Buffer"]
    R --> A["NIDS: Console + alerts_net.jsonl (0600)"]
    R --> F["NIPS: Firewall Block Hanya pada IP Terverifikasi ISN"]
```

Penjelasan rinci arsitektur biner dan ketahanan terhadap *SYN Flood* tersedia di [docs/ARCHITECTURE_AND_SECURITY.md](./docs/ARCHITECTURE_AND_SECURITY.md).

---

## Aturan Deteksi (NIDS)

| Nama Rule | Severity | Skenario Serangan yang Dideteksi | Aksi NIPS (`--mode ips`) |
| :--- | :---: | :--- | :--- |
| `NET_ENCRYPTED_HANDSHAKE_BRUTE_FORCE` | `HIGH` | $\ge 6$ sesi TCP pendek terverifikasi ISN menuju port autentikasi dengan keseragaman ukuran byte tinggi ($CV \le 0.25$). | Blokir IP di Firewall OS (`Exponential Backoff`) |
| `NET_CLEARTEXT_AUTH_BRUTE_FORCE` | `HIGH` | $\ge 4$ pesan penolakan kredensial pada aliran paket cleartext (`530 Login incorrect`, `Authentication failed`, `HTTP 401`). | Blokir IP di Firewall OS (`Exponential Backoff`) |
| `NET_MULTI_PORT_AUTH_SCAN` | `MEDIUM` / `HIGH` | Satu IP memindai atau menyerang $\ge 4$ port layanan autentikasi berbeda (misal `21, 22, 445, 3389`). | Blokir Firewall hanya jika minimal 2 port telah terverifikasi handshake ISN |
| `NET_UNVERIFIED_SYN_FLOOD_OR_SPOOF` | `MEDIUM` | Banjir paket `TCP SYN` (atau *blind fake ACK*) yang tidak pernah menyelesaikan verifikasi `ISN + 1`. | **Menahan Blokir (`NO_BAN_ANTI_SYN_SPOOF_GUARD`)** demi mencegah jebakan IP Spoofing |

---

## Perlindungan Anti-SYN-Spoofing Berbasis TCP ISN

Jika sebuah NIPS memblokir alamat IP hanya dari paket `SYN` (atau dari urutan flag `SYN` $\rightarrow$ `ACK` buta tanpa memeriksa nomor urut 32-bit `ack == server_isn + 1`), penyerang jarak jauh dapat memalsukan alamat IP sumber menggunakan IP DNS publik (`8.8.8.8`), Gateway, atau Domain Controller Anda untuk melumpuhkan server Anda sendiri (*Weaponized Self-DoS*).

Modul ini memverifikasi kecocokan `seq` dan `ack` terhadap *Initial Sequence Number* (`ISN`) acak milik server serta memisahkan tabel *Half-Open SYN* dari tabel *Verified Flows*, sehingga serangan pemalsuan IP tidak dapat memicu blokir maupun menggusur pelacakan sesi penyerang asli.

---

## Instalasi & Persyaratan

- **Python:** Versi `3.10` atau lebih baru (tanpa wajib memasang paket eksternal; opsional `pip install scapy` bila ingin menggunakan `--backend scapy`).
- **Hak Akses:**
  - Analisis file rekaman `--pcap` dapat dijalankan sebagai **user biasa** (dan otomatis menggunakan *Dry-Run Firewall* agar aman bagi komputer analis).
  - *Live sniffing* (`--backend raw` atau `scapy`) dan pemblokiran Firewall aktif membutuhkan hak akses **Administrator** (Windows) atau `root` / `CAP_NET_RAW` + `CAP_NET_ADMIN` (Linux).

---

## Panduan Penggunaan CLI

| Argumen CLI | Default | Deskripsi |
| :--- | :--- | :--- |
| `--mode {ids,ips}` | `ids` | `ids` hanya mendeteksi; `ips` memblokir IP terverifikasi ISN di Firewall OS. |
| `--pcap PATH` | — | Membaca dan menganalisis file `.pcap` (otomatis memakai *Dry-Run Firewall*). |
| `--apply-firewall-on-pcap` | `False` | Paksa eksekusi blokir firewall nyata ketika memutar file `--pcap`. |
| `--backend {raw,scapy}` | `raw` | Engine penangkap paket live (`raw` memakai socket bawaan OS, `scapy` memakai pustaka Scapy). |
| `--bind-ip IP` | `0.0.0.0` | IP interface lokal yang di-*bind* pada mode Windows Raw Socket (otomatis terdeteksi jika `0.0.0.0`). |
| `--iface NAME` | — | Nama interface jaringan bila memakai `--backend scapy`. |
| `--protected-ips LIST` | Otomatis IP lokal | Daftar IP server yang dilindungi agar koneksi *outbound* dari server tidak dianggap penyerang. |
| `--ports LIST` | `21,22,23,389,445,993,1433,3306,3389,5432,5900` | Daftar port TCP autentikasi yang dipantau. |
| `--ban-seconds SEC` | `300` | Durasi blokir awal di Firewall OS dalam detik (*Exponential Backoff*). |
| `--whitelist LIST` | `127.0.0.0/8,::1` | Daftar IP/CIDR yang tidak boleh diblokir. |
| `--alert-log PATH` | `alerts_net.jsonl` | File keluaran log alert JSON Lines (`0600`). |
| `--keep-bans-on-exit` | `False` | Jangan hapus aturan blokir sementara saat daemon dihentikan. |

### Contoh Perintah

```powershell
# 1. Menganalisis file rekaman paket .pcap dari Wireshark / tcpdump
python network_nids_nips.py --mode ids --pcap capture.pcap

# 2. Live Sniffing & Active NIPS di Windows (jalankan PowerShell sebagai Administrator)
python network_nids_nips.py --mode ips --backend raw --ports 21,22,445,3389 --ban-seconds 600
```

```bash
# 3. Live Sniffing & Active NIPS di Linux (IPv4 + IPv6 via AF_PACKET)
sudo python3 network_nids_nips.py --mode ips --backend raw --ports 21,22,445,3306,5432
```

---

## Format Output Alert (JSONL)

```json
{
  "timestamp": 1798775866.36,
  "severity": "HIGH",
  "rule_name": "NET_ENCRYPTED_HANDSHAKE_BRUTE_FORCE",
  "source_ip": "203.0.113.77",
  "target_ip": "10.0.0.50",
  "target_port": 22,
  "service": "SSH",
  "risk_score": 90.0,
  "action_taken": "FIREWALL_BLOCKED_180S",
  "message": "Terdeteksi Encrypted Brute Force pada SSH (port 22) dari 203.0.113.77: 5 sesi pendek terverifikasi ISN dengan ukuran seragam (mean=2264B, CV=0.004).",
  "metadata": {
    "short_verified_sessions": 5,
    "mean_bytes": 2264.0,
    "byte_cv": 0.004
  }
}
```

---

## Pengujian & Simulasi PCAP

Skrip simulator membuat file `.pcap` asli (lengkap dengan RFC 1071 IPv4/TCP checksum valid yang dapat dibuka langsung di **Wireshark**) lalu memutarnya melalui mesin NIDS/NIPS:

```bash
# Menjalankan 6 unit & adversarial packet-level tests
python -m unittest discover -s . -p "test_*.py" -v

# Membuat file synthetic_bruteforce_capture.pcap & menjalankan simulasi NIDS/NIPS
python simulate_network_attack.py
```
