# OT/ICS Detection Lab: Modbus Attack Simulation & Detection Engineering

## Overview
Docker-based OT lab modeled on a utility water booster station using OpenPLC, Zeek, Suricata, and Wazuh. Simulated an unauthenticated Modbus/TCP FC06 attack and produced protocol-level detection rules and incident response documentation.

## Artifacts
- `attack_modbus.pcap` — Forensic PCAP evidence (884 bytes, 10 packets)
- `modbus_unauthorized_write.yml` — Sigma detection rule
- `IR_Report.md` — NIST/IEC 62443 aligned Incident Response report
- `screenshots/wireshark_modbus_attack.png` — Wireshark evidence
- `[Wireshark Modbus FC06 Attack](screenshots/wireshark_modbus_attack.png)

## MITRE ATT&CK for ICS Mapping
| Behavior | Field | Technique |
|---|---|---|
| Unauthorized Modbus write | `modbus.func_code == 6` | **T1692.001** Unauthorized Command Message |
| Setpoint manipulation | Register 0 = 0 | **T0836** Modify Parameter |
