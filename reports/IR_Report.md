# INCIDENT RESPONSE REPORT: INC-2026-014
**Classification:** TLP:AMBER (Simulated Lab Environment)  
**Date of Incident:** December 13, 2026  
**Affected Environment:** Utility Water Booster Station (OpenPLC Simulator)  
**Lead Analyst:** Samson Oragbon  
**Status:** Contained / Resolved  

---

## 1. Executive Summary
On December 13, 2026, at approximately 21:53 UTC, an unauthorized host (`172.22.0.6`) on the OT network successfully executed a malicious command against the OpenPLC controller (`172.22.0.4`). The attacker utilized the Modbus/TCP protocol to issue a **Write Single Register (Function Code 06)** command, altering a critical process setpoint (Register 0) to a value of `0`.

Because the Modbus protocol lacks native authentication mechanisms, the PLC accepted and acknowledged the command without verifying the sender's identity. In a real-world water utility, this action would result in a loss of process pressure or a forced pump shutdown, leading to denial of control. The incident was identified via network packet capture (PCAP) analysis in an isolated Docker-based Purdue Model lab.

---

## 2. Timeline of Events (UTC)
- **21:52:58** - PCAP capture begins on OpenPLC interface (`eth0`).
- **21:53:00.000113** - Attacker (`172.22.0.6`) establishes TCP connection to PLC (`172.22.0.4:502`).
- **21:53:00.004025** - Attacker transmits Modbus/TCP Function Code 6 (Write Single Register) targeting Register `0` with value `0`.
- **21:53:00.008000** - PLC responds with positive Modbus acknowledgment (Packet #6).
- **21:53:01** - TCP connection closes.
- **21:53:10** - Capture stopped and `pcaps/attack_modbus.pcap` extracted.

---

## 3. Technical Analysis
Forensic analysis of `pcaps/attack_modbus.pcap` confirms direct manipulation of PLC memory:
- **Source IP:** `172.22.0.6` (Unauthorized Attacker)
- **Destination IP:** `172.22.0.4` (OpenPLC)
- **Protocol / Port:** Modbus/TCP (502)
- **Function Code:** `6` (Write Single Register)
- **Reference Number:** `0` (Target register)
- **Data Value:** `0` (Malicious value written)

Packet #4 shows the malicious query and Packet #6 confirms the PLC accepted and executed the write due to lack of authentication.

---

## 4. MITRE ATT&CK for ICS v20 Mapping

| Observed Behavior | Protocol / Field | ATT&CK for ICS v20 Technique | Tactic | Evidence |
| :--- | :--- | :--- | :--- | :--- |
| Unauthorized write to PLC memory | `modbus.func_code == 6` | **T1692.001** Unauthorized Message: Command Message | Impact | `pcaps/attack_modbus.pcap` (Pkt 4) |
| Alteration of critical process setpoint | `Reference Number: 0`, `Data: 0` | **T0836** Modify Parameter | Impact | Wireshark PCAP Analysis |
| Network connection to port 502 | `tcp.port == 502` | **T0846** Remote System Discovery | Discovery | TCP Handshake |

---

## 5. Recommendations and Mitigation (referencing IEC 62443 controls)
1. **Network Segmentation:** Restrict Modbus/TCP port 502 strictly to authorized HMI/EWS IP addresses via OT firewall rules.
2. **Deep Packet Inspection (DPI):** Deploy an ICS-aware firewall to allow read-only polling (FC01-04) while blocking unauthorized write function codes (FC05, FC06, FC15, FC16).
3. **Protocol Security Upgrades:** Migrate to Modbus/TCP Security (TLS) or DNP3 Secure Authentication (SAv5) where feasible.
4. **SIEM Detection:** Deploy `detections/modbus_unauthorized_write.yml` in Wazuh/Zeek to alert on unauthorized FC06 traffic in real time.

---
**Appendices:**
- `pcaps/attack_modbus.pcap` - Packet capture evidence
- `detections/modbus_unauthorized_write.yml` - Sigma detection rule
- `screenshots/wireshark_modbus_attack_v3.png` - Wireshark packet analysis screenshot
- `pcaps/dnp3_direct_operate.pcap` - DNP3 FC05 Direct Operate packet capture evidence
- `detections/dnp3_direct_operate.yml` - DNP3 Sigma detection rule
- `screenshots/wireshark_dnp3_direct_operate_v3.png` - Wireshark DNP3 packet analysis screenshot
- `screenshots/suricata_modbus_alert.png` - Suricata Modbus FC06 alert (SID 9000002)
- `screenshots/suricata_dnp3_alert.png` - Suricata DNP3 FC05 alert (SID 9000003)

---

## DNP3 Direct Operate (FC5) Evidence
| Observed Behavior | Protocol / Field | ATT&CK for ICS v20 Technique | Tactic | Evidence |
| :--- | :--- | :--- | :--- | :--- |
| Unauthorized Direct Operate (no prior Select) | `dnp3.al.func == 5` | **T1692.001** Unauthorized Message: Command Message | Impact | `pcaps/dnp3_direct_operate.pcap` (Pkt 4) |
| CROB actuation attempt | `Group 12 Var 1 (CROB)` | **T1692.001** Unauthorized Message: Command Message | Impact | Wireshark DNP3 analysis |



