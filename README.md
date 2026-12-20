# OT/ICS Security & Detection Engineering Lab (Purdue Model)

An isolated, five-VM Operational Technology (OT) and Industrial Control Systems (ICS) security lab built on VirtualBox. The environment implements a Purdue-aligned segmented network with stateful inter-zone firewalling, industrial protocol simulators (**Modbus TCP**, **DNP3**, and **EtherNet/IP CIP**), a live **FUXA** HMI, passive network monitoring (**Zeek + ICSNPP** and **Suricata**), a custom **Go alert-to-flow correlator**, and centralized SIEM alerting in **Wazuh**.

> **Safety Notice:** This project is a contained training and detection-engineering lab. Never connect its OT interfaces to a production network or bridge them to a host LAN. All protocol testing and write simulations are strictly scoped to local lab simulators.

---

## Architecture & Network Topology

The lab separates Field, Supervisory, Operations, and DMZ tiers across four isolated VirtualBox Internal Networks, with **OPNsense** enforcing stateful inter-zone routing and least-privilege firewall policy.

![OT/ICS Lab Topology](manual-assets/Flow%20Diagram.png)

```text
[Level 3.5: IDMZ — 192.168.35.0/24]
  └── OT-DMZ-SOC (192.168.35.10) : Wazuh Manager, Indexer, Dashboard
                                 : MITRE ATT&CK Navigator (192.168.35.15:8080, optional)
                 ▲
                 │  Wazuh Agent Telemetry (TCP/1514)
                 │
[Level 3: Site Ops — 192.168.30.0/24]
  └── OT-Sensor-Node (192.168.30.5) : Suricata + Zeek (JSON/ICSNPP) + Go Correlator + Wazuh Agent
                 ▲                        ▲
                 │ Passive Capture (L2)   │ Passive Capture (L1)
                 │ (enp0s9)               │ (enp0s10)
                 │                        │
┌────────────────┴────────────────────────┴──────────────────────────────────────┐
│                      OT-Gateway (OPNsense Firewall/Router)                     │
│        .35.1 (DMZ)  |  .30.1 (Ops)  |  .20.1 (Supervisory)  |  .10.1 (Field)   │
└────────────────┬──────────────────────────────────────────────┬────────────────┘
                 │                                              │
[Level 2: Supervisory — 192.168.20.0/24]       [Level 1: Field — 192.168.10.0/24]
  └── OT-Supervisory (192.168.20.20)             └── OT-Field-Sim (Debian 13)
       • FUXA HMI (:1881)                             • Modbus TCP  : 192.168.10.10:502   (Pymodbus)
       • Wazuh Agent                                  • DNP3        : 192.168.10.11:20000 (Step Function I/O)
       • Protocol Clients (mbpoll, DNP3, cpppo)       • ENIP / CIP  : 192.168.10.12:44818 (cpppo)
```
---

## Network Segmentation & VM Inventory

### Purdue-Aligned Virtual Switches
```
| Purdue Tier | VirtualBox Internal Network | Subnet & Gateway | Zone Role |
| :--- | :--- | :--- | :--- |
| **Level 3.5 DMZ** | `vSwitch_L35_DMZ` | `192.168.35.0/24` (`.35.1`) | SIEM / SOC visibility & ATT&CK mapping |
| **Level 3 Operations** | `vSwitch_L3_Ops` | `192.168.30.0/24` (`.30.1`) | Sensor management & telemetry forwarding |
| **Level 2 Supervisory** | `vSwitch_L2_Supervisory` | `192.168.20.0/24` (`.20.1`) | HMI, engineering workstation, protocol clients |
| **Level 1 Field** | `vSwitch_L1_Field` | `192.168.10.0/24` (`.10.1`) | Industrial protocol simulators (Modbus, DNP3, CIP) |
```
### Virtual Machine Specifications

*(Recommended host: 32 GB RAM; 24 GB practical minimum)*
```
| VM | Hostname | OS | Resources | Primary IP(s) | Key Services |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **VM 1** | `OT-DMZ-SOC` | Ubuntu Server 22.04 LTS | 4 vCPU, 8 GB RAM, 80 GB | `192.168.35.10/24` (`.15/32` optional) | Wazuh Manager/Indexer/Dashboard, MITRE ATT&CK Navigator |
| **VM 2** | `OT-Sensor-Node` | Ubuntu Server 22.04 LTS | 2 vCPU, 4 GB RAM, 40 GB | `192.168.30.5/24` (`.6`, `.8` aliases) | Suricata, Zeek (`ot-zeek@.service`), `ot-correlator`, Wazuh Agent |
| **VM 3** | `OT-Gateway` | OPNsense (FreeBSD) | 2 vCPU, 3 GB RAM, 20 GB | `.1` on all four subnets | Inter-zone routing, DHCP reservations, stateful firewall policy |
| **VM 4** | `OT-Supervisory` | Ubuntu Desktop 22.04 LTS | 2 vCPU, 4 GB RAM, 60 GB | `192.168.20.20/24` (`.50/32` alias) | FUXA HMI (Docker), Wazuh Agent, `mbpoll`, DNP3 master, `cpppo`, Scapy, `tshark` |
| **VM 5** | `OT-Field-Sim` | Debian 13 | 1 vCPU, 2 GB RAM, 30 GB | `192.168.10.10/24` (`.11`, `.12` aliases) | Pymodbus (`:502`), Step Function I/O DNP3 (`:20000`), `cpppo` CIP (`:44818`) |
```
---

## Detection & Correlation Pipeline

```text
FUXA / Protocol Clients (L2)
  ──▶ OPNsense Stateful Policy (L2 → L1)
        ──▶ Field Simulators (L1)
              │
              ▼  (Passive Capture on Unnumbered NICs)
        OT-Sensor-Node
          ├── Suricata  ──▶ /var/log/suricata/eve.json (Alerts & Flows)
          ├── Zeek      ──▶ /var/log/zeek/<iface>/conn.log (JSON Connection & ICS Metadata)
          └── Go Correlator (ot-correlator)
                • Joins Suricata EVE alerts with Zeek JSON conn.log
                • Matches bidirectional 5-tuple within a 10-second timestamp window
                • Writes enriched JSONL to /var/log/ot-correlator/correlated.jsonl
                │
                ▼  (Wazuh Agent → TCP/1514)
        OT-DMZ-SOC (Wazuh Manager → Custom Local Rules → Indexer & Dashboard)
```

---

## Verified Detection Scenarios
```
### 1. End-to-End Benign HMI Polling & SIEM Visibility
* **Traffic:** FUXA HMI (`192.168.20.20`) performs read-only holding-register polling (`1000 ms` interval, Unit ID 1) against the Pymodbus simulator (`192.168.10.10:502`, datastore values `100–199`).
* **Detection:** A rate-limited Suricata visibility signature (`sid:1000501`, `threshold:type limit, track by_src, count 1, seconds 60`) writes to `eve.json`, forwarded by the Sensor Wazuh Agent and matched by custom Wazuh rule `100501` (`level="7"`) on the Dashboard.

### 2. Unauthorized Control-Action Analogue (Modbus FC06 Single-Register Write)
* **Traffic:** Models an unexpected controller state change outside a read-only workflow using a single reversible write via `mbpoll` (`100` baseline → write `321` via Function Code `06` → verify → restore `100`).
* **Protocol-Aware Detection:** Narrow Suricata rule inspecting the Modbus application layer rather than just TCP/502:
  ```suricata
  alert modbus 192.168.20.20 any -> 192.168.10.10 502 (msg:"OT-LAB Modbus FC06 single-register write"; flow:established,to_server; modbus:function 6; sid:1000502; rev:1;)
  ```
* **Validation & Correlation:** Verified via offline PCAP replay (`suricata -r modbus-single-write.pcap`), `tshark` Modbus dissection, Zeek JSON `conn.log` correlation via `ot-correlator`, and clean post-test rule teardown.
```
---

## Key Engineering Highlights & Lessons Learned
```
* **Passive-First OT Monitoring:** Capture NICs (`enp0s9`, `enp0s10`) are unnumbered with no default routes or bridging, reflecting real-world OT constraints where active probing or inline drops risk plant uptime.
* **Custom Go Alert-to-Flow Correlator (`ot-correlator`):** Built with unit tests (`go test ./...`), handles numeric timezone offsets with or without colons (`+00:00` / `+0000`), and runs with `root:wazuh` (`0750`) log permissions so the Wazuh Agent can ingest `correlated.jsonl` without making logs world-readable.
* **Least-Privilege Simulator Services:** The Modbus simulator binds to privileged port `502` as a non-root user (`ot-sim`) using systemd `CAP_NET_BIND_SERVICE`; the CIP service enforces `NoNewPrivileges=true`.
* **Asymmetric Routing Fix on Multi-Homed Debian:** When keeping temporary NAT (`enp0s3`) for package updates alongside the Field NIC (`enp0s8`), inter-zone replies from `192.168.10.10` to `192.168.20.20` initially exited via NAT. Resolved persistently in `/etc/network/interfaces` with a scoped host return route (`192.168.20.20/32 via 192.168.10.1 dev enp0s8`).
* **Systemd Boot Initialization & Deadlock Prevention:** Automated sensor startup (`initialize.sh` + `ot-sensor-initialize.service`) avoids circular `Before=` dependencies against Suricata/Zeek/Wazuh, and `ot-zeek@.service` creates per-interface log directories before entering them.
```
---

## Safe Startup Order & Quick Verification

```Start VMs in sequence so routing, DHCP reservations, and telemetry pipelines initialize cleanly:

1. **`OT-Gateway` (VM 3):** Verify all four zone gateways (`.10.1`, `.20.1`, `.30.1`, `.35.1`) and LAN-inbound pass rules (`502`, `20000`, `44818`).
2. **`OT-DMZ-SOC` (VM 1):** Confirm Wazuh Manager, Indexer, and Dashboard (`https://192.168.35.10`) are running.
3. **`OT-Sensor-Node` (VM 2):** Run `sudo /usr/local/sbin/initialize.sh` and verify `suricata`, `ot-zeek@enp0s9`, `ot-zeek@enp0s10`, `ot-correlator`, and `wazuh-agent` are active.
4. **`OT-Field-Sim` (VM 5):** Verify listeners (`ss -lntp`) on `.10:502`, `.11:20000` (via `~/init`), and `.12:44818`, plus `ip route get 192.168.20.20`.
5. **`OT-Supervisory` (VM 4):** Run `sudo ~/initialize-supervisory.sh`, open FUXA (`http://192.168.20.20:1881`), and run read-only protocol verification (`mbpoll`, `~/init2` DNP3 master, `cpppo` client).
```
---

## Repository Structure

```text
.
├── README.md                              # Project overview & quickstart
├── OT_ICS_IDPS_Architecture_Guide.html    # Full build, operations & troubleshooting manual
├── manual-assets/
│   └── Flow Diagram.png                   # 5-VM Purdue network & telemetry diagram
├── ot-correlator/
│   ├── main.go                            # Go Suricata-to-Zeek 5-tuple correlator
│   ├── main_test.go                       # Unit tests for correlation & timestamp parsing
│   ├── go.mod
│   ├── ot-correlator.service              # Systemd unit for correlator daemon
│   ├── ot-zeek@.service                   # Template systemd unit for per-NIC Zeek capture
│   ├── initialize.sh                      # Sensor stack startup & health check script
│   └── ot-sensor-initialize.service       # Boot initializer unit
├── OT-Supervisory/
│   ├── initialize-supervisory.sh          # Docker/FUXA/Wazuh startup script
│   └── init2                              # Interactive DNP3 master launcher
└── OT-Field-Sim/
    └── init                               # Persistent tmux launcher for DNP3 outstation
```

---

## References & Licensing Notes

* [Wazuh Documentation](https://documentation.wazuh.com/current/quickstart.html)
* [OPNsense Virtual Machine Guide](https://docs.opnsense.org/manual/virtuals.html)
* [Pymodbus Documentation](https://pymodbus.readthedocs.io/en/latest/source/server.html)
* [Step Function I/O DNP3](https://github.com/stepfunc/dnp3) *(Note: upstream examples use a non-commercial/non-production license; review before use)*
* [cpppo (EtherNet/IP CIP)](https://github.com/pjkundert/cpppo)
* [FUXA Web-Based SCADA/HMI](https://github.com/frangoteam/FUXA)
* [MITRE ATT&CK for ICS](https://attack.mitre.org/matrices/ics/)
