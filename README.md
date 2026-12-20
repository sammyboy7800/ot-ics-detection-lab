# OT/ICS Detection Lab: Modbus & DNP3 Attack Simulation & Detection Engineering

## Overview
Docker-based OT lab modeled on a utility water booster station using OpenPLC, Zeek, Suricata, and Wazuh. Simulated unauthenticated Modbus/TCP FC06 and DNP3 Direct Operate (FC05) attacks and produced protocol-level detection rules, PCAP evidence, and incident response documentation.

## Artifacts
- `pcaps/attack_modbus.pcap` — Forensic PCAP evidence (884 bytes, 10 packets)
- `detections/modbus_unauthorized_write.yml` — Sigma detection rule
- `reports/IR_Report.md` — NIST/IEC 62443 aligned Incident Response report
- `screenshots/wireshark_modbus_attack_v3.png` — Wireshark evidence
![Wireshark Modbus FC06 Attack](screenshots/wireshark_modbus_attack_v3.png)

## MITRE ATT&CK for ICS Mapping
| Behavior | Field | Technique |
|---|---|---|
| Unauthorized Modbus write | `modbus.func_code == 6` | **T1692.001** Unauthorized Command Message |
| Setpoint manipulation | Register 0 = 0 | **T0836** Modify Parameter |

## DNP3 Coverage
- `pcaps/dnp3_direct_operate.pcap` — DNP3 Direct Operate (FC5) PCAP evidence
- `detections/dnp3_direct_operate.yml` — Sigma rule mapped to **T1692.001** and **T0836**
- `screenshots/wireshark_dnp3_direct_operate_v3.png` — Wireshark evidence

![Wireshark DNP3 Direct Operate](screenshots/wireshark_dnp3_direct_operate_v3.png)


## Detection Validation (Suricata Alert)

Suricata detected the Modbus FC06 write during offline PCAP replay (`pcaps/attack_modbus.pcap`):

    [1:9000002:2] ICS Modbus Write Single Register
    {TCP} 172.22.0.6:40904 -> 172.22.0.4:502

![Suricata Alert](screenshots/suricata_modbus_alert.png)
