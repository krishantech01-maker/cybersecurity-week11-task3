# Suspicious Network Anomalies & Wireshark Filters Reference

**Task:** Week 11 - Task 3 (Network Traffic Analysis with Wireshark)  

---

## 1. Summary of Suspicious Traffic & IoCs

| Anomaly ID | Category | Protocol | Source | Destination | Key Evidence / IoC | Severity |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **PKT-01** | ARP Spoofing (MitM) | ARP | `10.0.10.55` (`08:00:27:4a:91:c2`) | Broadcast (`ff:ff:ff:ff:ff:ff`) | Duplicate IP claims for gateway `10.0.10.1` | **High** |
| **PKT-02** | Cleartext Credentials | FTP / HTTP | `10.0.10.22` | `10.0.10.8` | Plaintext `USER`/`PASS` visible in TCP stream | **High** |
| **PKT-03** | Malware Download | HTTP | `10.0.10.22` | `203[.]0[.]113[.]90` (`update-flash-media[.]net`) | Downloaded `installer_x86.exe` (`MZ` header) | **Critical** |
| **PKT-04** | Outbound C2 Channel | TCP | `10.0.10.22` | `185[.]220[.]101[.]88:8443` | Periodic `SYSINFO` / `PING` C2 commands | **Critical** |

---

## 2. Wireshark Display Filters Used

| Investigation Purpose | Wireshark Display Filter |
| :--- | :--- |
| **Detect ARP Spoofing / Duplicate IPs** | `arp.duplicate-address-detected \|\| arp.opcode == 2` |
| **Find Cleartext FTP Logins** | `ftp.request.command == "USER" \|\| ftp.request.command == "PASS"` |
| **Isolate HTTP POST Submissions** | `http.request.method == "POST"` |
| **Detect Executable File Downloads** | `http.request.uri contains ".exe" \|\| frame contains "This program cannot be run in DOS mode"` |
| **Filter Specific Compromised Host** | `ip.addr == 10.0.10.22 && !(arp \|\| mdns \|\| nbns)` |
| **Inspect Outbound C2 Stream** | `ip.addr == 185.220.101.88 && tcp.port == 8443` |
