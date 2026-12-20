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
