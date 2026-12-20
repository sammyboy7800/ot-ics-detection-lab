# OT/ICS Detection Lab: Modbus & DNP3 Attack Simulation & Detection Engineering

## 3-line summary
Built a Docker-based OT/ICS lab modeled on a utility water booster station using OpenPLC, Zeek, Suricata, and Wazuh.  
Simulated unauthenticated Modbus/TCP FC06 and DNP3 FC05 attacks and produced forensic PCAPs, Sigma rules, Suricata alerts, and an incident response report.  
**Result:** 2 attacks simulated, 2 Sigma rules written, 2 Suricata alerts confirmed, MITRE ATT&CK for ICS v20 mappings, and an IR report structured around NIST SP 800-61 phases.

## Key results
- **2 attacks simulated:** Modbus FC06 Write Single Register; DNP3 FC05 Direct Operate
- **2 Sigma rules written:** `detections/modbus_unauthorized_write.yml`, `detections/dnp3_direct_operate.yml`
- **2 Suricata alerts confirmed** via offline PCAP replay: SID `9000002` (Modbus), SID `9000003` (DNP3)
- **MITRE ATT&CK for ICS v20 mapping:**
  - **T1692.001** Ã¢â‚¬â€ Unauthorized Message: Command Message
  - **T0836** Ã¢â‚¬â€ Modify Parameter
- **Forensic evidence:** `pcaps/`, clean Wireshark screenshots, Suricata alert screenshots
- **IR report:** `reports/IR_Report.md` Ã¢â‚¬â€ structured around NIST SP 800-61 phases
- **SIEM lab stack:** Zeek and Wazuh deployed in the Docker lab for network/host telemetry and log management; confirmed network detections shown here come from offline Suricata PCAP replay

## Lab use only
All traffic is simulated against an isolated Docker network for educational and portfolio purposes only. Do not run these attacks against systems you do not own.

## Architecture

```mermaid
flowchart LR
    A["Attacker Container<br/>pymodbus / raw DNP3"] -->|"Modbus FC06 :502<br/>DNP3 FC05 :20000"| P["OpenPLC Simulator<br/>Water Booster Station"]
    P --> Z["Zeek NSM"]
    P --> S["Suricata IDS<br/>ics-local.rules"]
    Z -.-> W["Wazuh Manager / Dashboard"]
    S -.-> W
```

> **Note:** Network detections are validated via offline Suricata PCAP replay. Zeek and Wazuh are deployed in the lab stack for telemetry and log management; the confirmed alerts shown in this README come from Suricata PCAP replay, not live ingestion into Wazuh.

## How to reproduce

0. Copy `.env.example` to `.env` and set lab passwords:
   ```powershell
   Copy-Item .env.example .env

1. Start the lab stack:
   ```powershell
   docker compose -f compose/docker-compose.yml --env-file .env up -d
   ```
2. Open OpenPLC at `http://localhost:8080` (`openplc` / `openplc` â€” default lab login, never expose this lab to the internet) and click **Start PLC**.
3. Replay the Modbus PCAP through Suricata:
   ```powershell
   docker cp pcaps/attack_modbus.pcap ot-suricata:/tmp/attack_modbus.pcap
   docker exec ot-suricata sh -c 'rm -rf /tmp/suri-modbus; mkdir -p /tmp/suri-modbus'
   docker exec ot-suricata suricata -k none -r /tmp/attack_modbus.pcap -S /var/lib/suricata/rules/ics-local.rules -l /tmp/suri-modbus --set app-layer.protocols.dnp3.enabled=yes
   docker exec ot-suricata cat /tmp/suri-modbus/fast.log
   ```
   Expected: `[1:9000002:2] ICS Modbus Write Single Register`
4. Replay the DNP3 PCAP through Suricata (DNP3 parser must be enabled):
   ```powershell
   docker cp pcaps/dnp3_direct_operate.pcap ot-suricata:/tmp/dnp3_direct_operate.pcap
   docker exec ot-suricata sh -c 'rm -rf /tmp/suri-dnp3; mkdir -p /tmp/suri-dnp3'
   docker exec ot-suricata suricata -k none -r /tmp/dnp3_direct_operate.pcap -S /var/lib/suricata/rules/ics-local.rules -l /tmp/suri-dnp3 --set app-layer.protocols.dnp3.enabled=yes
   docker exec ot-suricata cat /tmp/suri-dnp3/fast.log
   ```
   Expected: `[1:9000003:1] ICS DNP3 Direct Operate (FC05)`

## What I learned
- Modbus/TCP and DNP3 often lack native authentication; detection must inspect function codes, register indices, and control blocks Ã¢â‚¬â€ not just IPs and ports.
- PCAP replay with checksum offloading requires `suricata -k none` so TCP streams reassemble and application-layer rules match.
- Suricata disables industrial protocol parsers such as DNP3 by default; they must be enabled before app-layer keywords like `dnp3_func` can fire.
- A detection is credible when the alert, PCAP, Sigma rule, and ATT&CK mapping are reproducible from the same lab run.

## Evidence

### MITRE ATT&CK for ICS v20 Mapping

| Observed Behavior | Field / Evidence | Technique |
|---|---|---|
| Unauthorized Modbus write | `modbus.func_code == 6`, Packet 4 | **T1692.001 Unauthorized Message: Command Message** |
| Setpoint manipulation | Register 0 = 0 | **T0836 Modify Parameter** |
| Unauthorized DNP3 Direct Operate | `dnp3.al.func == 5`, Packet 4 | **T1692.001 Unauthorized Message: Command Message** |
| CROB actuation attempt | Group 12 Var 1 (CROB) | **T1692.001 Unauthorized Message: Command Message** |

### Modbus Coverage
- `pcaps/attack_modbus.pcap` Ã¢â‚¬â€ Modbus FC06 forensic PCAP (10 packets)
- `detections/modbus_unauthorized_write.yml` Ã¢â‚¬â€ Sigma rule (Modbus FC06)
- `screenshots/wireshark_modbus_attack_v3.png` Ã¢â‚¬â€ clean Wireshark evidence
- `screenshots/suricata_modbus_alert.png` Ã¢â‚¬â€ cropped Suricata Modbus alert

![Wireshark Modbus FC06 Attack](screenshots/wireshark_modbus_attack_v3.png)

Suricata alert from offline replay of `pcaps/attack_modbus.pcap`:

```text
[1:9000002:2] ICS Modbus Write Single Register
{TCP} 172.22.0.6:40904 -> 172.22.0.4:502
```

![Suricata Modbus Alert](screenshots/suricata_modbus_alert.png)

### DNP3 Coverage
- `pcaps/dnp3_direct_operate.pcap` Ã¢â‚¬â€ DNP3 FC05 forensic PCAP (8 packets)
- `detections/dnp3_direct_operate.yml` Ã¢â‚¬â€ Sigma rule (DNP3 FC05)
- `screenshots/wireshark_dnp3_direct_operate_v3.png` Ã¢â‚¬â€ clean Wireshark evidence
- `screenshots/suricata_dnp3_alert.png` Ã¢â‚¬â€ Suricata DNP3 alert

![Wireshark DNP3 Direct Operate](screenshots/wireshark_dnp3_direct_operate_v3.png)

Suricata alert from offline replay of `pcaps/dnp3_direct_operate.pcap`:

```text
[1:9000003:1] ICS DNP3 Direct Operate (FC05)
{TCP} 172.22.0.6:54926 -> 172.22.0.4:20000
```

![Suricata DNP3 Alert](screenshots/suricata_dnp3_alert.png)


