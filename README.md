# Network Traffic Analysis with Wireshark (Week 11 - Task 3)

## Overview
This repository contains the deliverables for **Week 11 - Task 3** of the Cyber Security Internship. The project demonstrates deep packet inspection (DPI) and network forensics performed using **Wireshark** on captured `.pcap` traffic files—identifying ARP spoofing attacks, cleartext credential leaks, malicious executable downloads, and Command-and-Control (C2) channels through TCP/HTTP stream reconstruction and custom display filters.

## Repository Structure
* `docs/Wireshark_Traffic_Analysis_Report.md` - Comprehensive packet analysis report covering investigation workflow, reconstructed TCP/HTTP conversations, protocol anomalies, and mitigation recommendations.
* `docs/Anomalies_and_Filters_Log.md` - Structured table of suspicious network flows, extracted Indicators of Compromise (IoCs), and exact Wireshark display filters used during triage.

## Tools & Features Used
* **Primary Tool:** Wireshark (Display Filters, Protocol Hierarchy, Conversations, Follow TCP/HTTP Stream, Export HTTP Objects, Expert Information)
* **Protocols Inspected:** ARP, TCP, UDP, DNS, HTTP, FTP, SMB
