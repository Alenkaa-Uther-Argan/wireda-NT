# Changelog — Network Packet & TCP Flow Brute-Force NIDS & NIPS

## [2.0.0] - 2027-01-01
### Security
- Menambahkan verifikasi nomor urut TCP 32-bit `ISN + 1` (`seq` & `ack`) pada *3-Way Handshake* untuk menutup celah *2-packet blind SYN+ACK spoofing*.
- Memisahkan tabel `_half_open_flows` dari `_verified_flows` agar banjir paket `SYN` tidak dapat menggusur pelacakan aliran *brute force* yang sudah terbentuk.
- Menambahkan *rolling 64-byte tail buffer* dan deduplikasi retransmisi TCP untuk menangkap penolakan login *cleartext* yang terbelah lintas segmen TCP.
- Menambahkan batas aman ukuran paket PCAP (`262.144` bytes), kanonikalisasi IPv4/IPv6, perlindungan koneksi *outbound* dari IP lokal server, serta *Dry-Run Firewall* otomatis saat memutar file `--pcap`.

### Fixed
- Menambahkan dekoder paket IPv6 (`0x86DD`) & dukungan `ip6tables` di Linux.
- Menghitung checksum RFC 1071 IPv4 dan TCP secara penuh pada generator frame/PCAP serta memperbaiki *carry* pembulatan mikrodetik agar 100% valid di Wireshark.
- Mengganti pemangkasan list $O(N^2)$ dengan `collections.deque` $O(1)$ dan membatasi frekuensi `cleanup_expired_bans` pada *live sniffer*.

## [1.0.0] - 2026-12-31
### Added
- Rilis awal Network NIDS & NIPS mandiri berbasis analisis aliran TCP 5-tuple, codec `.pcap`, dan *Raw Socket* / Scapy sniffer.
