# Arsitektur Internal & Keamanan: Modul Network NIDS & NIPS

Dokumen ini menjelaskan desain mesin pemrosesan paket biner dan perlindungan keamanan di dalam `network_nids_nips.py`.

## 1. Verifikasi Kriptografis Ringan TCP 3-Way Handshake (`ISN + 1`)

Penyerang *off-path* yang memalsukan alamat IP sumber (`src_ip = <victim_ip>`) tidak dapat menerima paket balasan `SYN-ACK` yang dikirim oleh server ke `<victim_ip>`, sehingga tidak mengetahui nilai acak 32-bit `server_isn`.
1. Saat klien mengirim `SYN`, mesin menyimpan `flow.client_isn = pkt.seq` di tabel `_half_open_flows`.
2. Saat server membalas `SYN-ACK`, mesin memastikan `pkt.ack == (flow.client_isn + 1) & 0xFFFFFFFF` lalu menyimpan `flow.server_isn = pkt.seq`.
3. Handshake baru dinyatakan sah (`handshake_verified = True`) apabila klien mengirim `ACK` dengan `pkt.seq == (flow.client_isn + 1) & 0xFFFFFFFF` **dan** `pkt.ack == (flow.server_isn + 1) & 0xFFFFFFFF`.
4. Begitu terverifikasi, aliran dipromosikan dari `_half_open_flows` ke `_verified_flows`. Banjir jutaan paket `SYN` palsu hanya akan memutar kapasitas LRU pada `_half_open_flows` tanpa pernah menghapus sesi serangan aktif di `_verified_flows`.

## 2. Penanganan Segmentasi & Retransmisi TCP

Penyerang dapat mengecilkan *TCP Window Size* untuk memaksa pesan respon seperti `"530 Login incorrect"` terpotong menjadi dua segmen (`"530 Logi"` dan `"n incorrect"`).
- Mesin mencatat posisi byte tertinggi per arah (`c2s_max_seq` dan `s2c_max_seq`) menggunakan aritmetika modular 32-bit untuk mengabaikan paket retransmisi TCP.
- Pada setiap payload baru dari server ke klien, 64 byte terakhir disimpan ke `s2c_tail_buf` dan disambungkan dengan awal segmen berikutnya sebelum pencocokan pola `CLEARTEXT_FAILURE_MARKERS`.

## 3. Performa Jalur Cepat (*Hot-Path*) & Keamanan Operasional

- **Amortized $O(1)$ Window Pruning:** Riwayat aliran per klien disimpan dalam `collections.deque(maxlen=512)` terurut waktu; pembersihan entri kedaluwarsa cukup melakukan `popleft()` tanpa menyalin ulang seluruh array pada setiap paket.
- **Throttled Cleanup & Lock Separation:** Pemeriksaan kedaluwarsa blokir firewall pada *live sniffer* dibatasi maksimal satu kali setiap `2.0` detik, dan pemanggilan `subprocess.run` dieksekusi di luar `self._lock`.
- **Dry-Run Default pada Mode `--pcap`:** Menganalisis file rekaman `.pcap` dengan `--mode ips` secara otomatis memakai `DryRunNetFirewallBackend` kecuali diberikan flag eksplisit `--apply-firewall-on-pcap`, mencegah pemblokiran tak sengaja pada mesin analis.
