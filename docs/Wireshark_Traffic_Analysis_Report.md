# Network Traffic Analysis Report (Wireshark)

**Date:** 21-12-2026  
**Analyst:** Krishan Kumar  
**Task:** Week 11 - Task 3 (Network Traffic Analysis with Wireshark)  
**Analyzed Capture:** `corp_subnet_incident.pcap`  
**Primary Tool:** Wireshark v4.x  

---

## 1. Executive Summary
A forensic packet analysis was performed on `corp_subnet_incident.pcap` using **Wireshark** to investigate anomalous outbound network behavior reported on the internal LAN (`10.0.10.0/24`). Using Wireshark's *Protocol Hierarchy*, *Expert Information*, *Follow TCP Stream*, and *Export Objects* features, the investigation uncovered **four distinct malicious activities**: an **ARP Spoofing (Man-in-the-Middle) attack**, **cleartext FTP/HTTP credential exposure**, **malware binary download over HTTP**, and **unauthorized IRC/TCP C2 communications**.

---

## 2. Investigation Methodology
1. **Macro-Level Triage:** Inspected *Statistics > Protocol Hierarchy* and *Statistics > Endpoints / Conversations* to identify top bandwidth consumers and unexpected protocols (such as FTP and IRC).
2. **Expert Information Review:** Checked *Analyze > Expert Information* to immediately spot duplicate IP/ARP warnings, TCP retransmissions, and malformed packets.
3. **Targeted Filtering & Stream Reconstruction:** Applied Wireshark display filters to isolate suspicious sessions and reconstructed full application-layer payloads via *Follow > HTTP Stream* and *Follow > TCP Stream*.
4. **Artifact Extraction:** Extracted transferred binary files using *File > Export Objects > HTTP* to verify file hashes.

---

## 3. Detailed Findings & Reconstructed Conversations

### Finding 1: Internal ARP Spoofing / Man-in-the-Middle Attack
* **Attacker MAC / IP:** `08:00:27:4a:91:c2` (`10.0.10.55`)
* **Impersonated Gateway IP:** `10.0.10.1` (Default Router)
* **Wireshark Filter:** `arp.duplicate-address-detected || arp.opcode == 2`
* **Analysis:** Wireshark's Expert Info flagged *Duplicate IP address configured* alerts. Packet inspection revealed host `10.0.10.55` flooding unsolicited gratuitous ARP replies claiming `10.0.10.1 is at 08:00:27:4a:91:c2`, intercepting traffic from victim workstation `10.0.10.22`.

---

### Finding 2: Cleartext Credential Harvesting (FTP & HTTP POST)
* **Victim IP:** `10.0.10.22`
* **Destination Servers:** `10.0.10.8` (Internal FTP) & `198[.]51[.]100[.]34` (External HTTP Portal)
* **Wireshark Filter:** `ftp.request.command == "USER" || ftp.request.command == "PASS" || http.request.method == "POST"`
* **Analysis:** Using *Follow TCP Stream* on the intercepted FTP session exposed plaintext login credentials (`USER backup_admin` / `PASS Winter@2026!`). Similarly, inspecting an HTTP `POST /login.php` stream revealed unencrypted form credentials transmitted over port `80/tcp`.

---

### Finding 3: Malicious Executable Download via HTTP
* **Victim IP:** `10.0.10.22`
* **Malicious Server:** `203[.]0[.]113[.]90` (`update-flash-media[.]net`)
* **Wireshark Filter:** `http.request && (http.request.uri contains ".exe" || http.request.uri contains ".dll")`
* **Analysis:** Victim `10.0.10.22` issued a `GET /payload/installer_x86.exe HTTP/1.1` request. Using *File > Export Objects > HTTP*, the binary was extracted and verified to start with the Windows PE magic header (`MZ` / `0x4D5A`), confirming a drive-by malware download.

---

### Finding 4: Suspicious Outbound C2 Channel on Non-Standard Port
* **Compromised Host:** `10.0.10.22`
* **External C2 Server:** `185[.]220[.]101[.]88` on TCP Port `6667` / `8443`
* **Wireshark Filter:** `ip.addr == 10.0.10.22 && tcp.port == 8443`
* **Analysis:** Immediately following the HTTP executable download, `10.0.10.22` established a persistent TCP stream to `185[.]220[.]101[.]88:8443`. Reconstructing the TCP stream revealed structured heartbeat check-in commands (`PING :c2-node-01`, `SYSINFO|WIN10|10.0.10.22`).

---

## 4. Network Security & Remediation Recommendations
1. **Mitigate ARP Spoofing:** Enable **Dynamic ARP Inspection (DAI)** and **DHCP Snooping** on all managed Layer-2 switches to drop forged ARP replies.
2. **Eliminate Cleartext Protocols:** Decommission unencrypted FTP and HTTP services immediately; enforce **SFTP/FTPS** and **HTTPS (TLS 1.2/1.3)** across internal and external portals.
3. **Egress Firewall & Proxy Filtering:** Block outbound traffic to `185[.]220[.]101[.]88` and `203[.]0[.]113[.]90`, restrict direct executable (`.exe`/`.dll`) downloads at the web proxy, and block non-standard outbound TCP ports (`6667`, `8443`).
4. **Endpoint Remediation:** Isolate `10.0.10.22` and `10.0.10.55`, remove `installer_x86.exe`, and rotate the compromised `backup_admin` credentials immediately.
