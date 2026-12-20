# OT/ICS Detection Lab: Modbus & DNP3 Attack Simulation & Detection Engineering

## 3-line summary
Built a Docker-based OT/ICS lab modeled on a utility water booster station using OpenPLC, Zeek, Suricata, and Wazuh.  
Simulated unauthenticated Modbus/TCP FC06 and DNP3 FC05 attacks and produced forensic PCAPs, Sigma rules, Suricata alerts, and an incident response report.  
**Result:** 2 attacks simulated, 2 Sigma rules written, 2 Suricata alerts confirmed, MITRE ATT&CK for ICS v19 mappings, and an IEC 62443-aligned IR report.

## Key results
- **2 attacks simulated:** Modbus FC06 Write Single Register; DNP3 FC05 Direct Operate
- **2 Sigma rules written:** `detections/modbus_unauthorized_write.yml`, `detections/dnp3_direct_operate.yml`
- **2 Suricata alerts confirmed** via offline PCAP replay: SID `9000002` (Modbus), SID `9000003` (DNP3)
- **MITRE ATT&CK for ICS v19 mapping:**
  - **T1692.001** — Unauthorized Message: Command Message
  - **T0836** — Modify Parameter
- **Forensic evidence:** `pcaps/`, clean Wireshark screenshots, Suricata alert screenshots
- **Incident Response report:** `reports/IR_Report.md` aligned with NIST SP 800-61 / IEC 62443
- **SIEM lab stack:** Zeek and Wazuh deployed in the Docker lab for network/host telemetry and log management; confirmed network detections shown here are validated via Suricata PCAP replay

## Architecture

```mermaid
flowchart LR
    A["Attacker Container<br/>pymodbus / raw DNP3"] -->|"Modbus FC06 :502<br/>DNP3 FC05 :20000"| P["OpenPLC Simulator<br/>Water Booster Station"]
    P --> Z["Zeek NSM"]
    P --> S["Suricata IDS<br/>ics-local.rules"]
    Z --> W["Wazuh Manager / Dashboard"]
    S --> W
