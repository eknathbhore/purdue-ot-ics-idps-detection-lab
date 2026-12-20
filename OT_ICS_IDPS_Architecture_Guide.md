# OT/ICS Security Lab
## VirtualBox Build, Operations, Troubleshooting, and Practice Manual

**Version:** 1.0  
**Updated:** 2026-11-04  
**Platform:** VirtualBox on Windows; guest systems are Ubuntu Server/Desktop, OPNsense, and Debian 13  
**Purpose:** Build and operate an isolated five-VM OT/ICS security lab using a Purdue-style segmented network, Wazuh, Zeek, Suricata, and protocol simulators.

> **Safety:** This is a contained training lab. Never connect its OT interfaces to a production network or bridge them to the host LAN. Use only test systems and data that you own or are authorized to assess. Take snapshots before major changes and before exercises.

## Quick navigation

- [1. Lab at a glance](#1-lab-at-a-glance)
- [2. Before you start](#2-before-you-start)
- [3. Configure the VirtualBox networks](#3-configure-the-virtualbox-networks)
- [4. VM 1 — OT-DMZ-SOC](#4-vm-1-ot-dmz-soc)
- [5. VM 2 — OT-Sensor-Node](#5-vm-2-ot-sensor-node)
- [6. VM 3 — OT-Gateway](#6-vm-3-ot-gateway)
- [7. VM 4 — OT-Supervisory](#7-vm-4-ot-supervisory)
- [8. VM 5 — OT-Field-Sim](#8-vm-5-ot-field-sim)
- [9. Start and practice the lab](#9-start-and-practice-the-lab)
- [9.7 Vulnerability inhouse reproduction](#97-vulnerability-inhouse-reproduction)
- [10. Troubleshooting](#10-troubleshooting)
- [11. Reset, snapshots, and completion](#11-reset-snapshots-and-completion)
- [12. References](#12-references)

## 1. Lab at a glance

### 1.1 Network map

![OT/ICS lab flow and VM topology](manual-assets/Flow%20Diagram.png)

The five-VM design separates the field, supervisory, operations, and DMZ networks. OPNsense routes between zones and enforces policy. The sensor VM has management and capture interfaces; VirtualBox Internal Networks are **not** guaranteed to provide switch-port mirroring. Verify packet visibility before relying on Zeek or Suricata.

### 1.2 VM inventory

| VM | Hostname / role | OS | Suggested resources | Primary address(es) |
|---|---|---|---:|---|
| VM 1 | `OT-DMZ-SOC` — Wazuh Manager, Indexer, Dashboard | Ubuntu Server 22.04 LTS | 4 vCPU, 8 GB RAM, 80 GB disk | `192.168.35.10/24` |
| VM 2 | `OT-Sensor-Node` — Zeek, Suricata, correlator, Wazuh Agent | Ubuntu Server 22.04 LTS | 2 vCPU, 4 GB RAM, 40 GB disk | `192.168.30.5/24`; aliases `.6`, `.8` |
| VM 3 | `OT-Gateway` — zone router and firewall | OPNsense | 2 vCPU, 3 GB RAM, 20 GB disk | `.1` on each zone |
| VM 4 | `OT-Supervisory` — FUXA HMI and engineering/test workstation | Ubuntu Desktop 22.04 LTS | 2 vCPU, 4 GB RAM, 60 GB disk | `192.168.20.20/24`; alias `.50/32` |
| VM 5 | `OT-Field-Sim` — Modbus, DNP3, EtherNet/IP/CIP targets | Debian 13 | 1 vCPU, 2 GB RAM, 30 GB disk | `192.168.10.10/24`; aliases `.11/32`, `.12/32` |

The recommended host has 32 GB RAM; 24 GB is a practical minimum. Reduce allocations or run fewer VMs at once on a smaller host. Address aliases are additional addresses on the same guest, not separate hosts or security boundaries.

### 1.3 Networks, gateways, and services

| Purdue tier | VirtualBox Internal Network | Subnet / gateway | Intended members |
|---|---|---|---|
| Level 3.5 DMZ | `vSwitch_L35_DMZ` | `192.168.35.0/24`, gateway `.35.1` | VM 1 |
| Level 3 Operations | `vSwitch_L3_Ops` | `192.168.30.0/24`, gateway `.30.1` | VM 2 management |
| Level 2 Supervisory | `vSwitch_L2_Supervisory` | `192.168.20.0/24`, gateway `.20.1` | VM 4 |
| Level 1 Field | `vSwitch_L1_Field` | `192.168.10.0/24`, gateway `.10.1` | VM 5 |

VM 3 connects to all four networks. NAT is optional and for controlled package downloads only. VM 1 may also use Host-only Adapter #1 (`192.168.56.0/24`) for Windows-host administration; it is not an OT segment.

| Target service | Address | Protocol |
|---|---|---|
| Wazuh Dashboard | `https://192.168.35.10` | HTTPS |
| Wazuh Agent communication | `192.168.35.10:1514` | TCP |
| Modbus TCP simulator | `192.168.10.10:502` | TCP |
| DNP3 outstation | `192.168.10.11:20000` | TCP |
| EtherNet/IP/CIP simulator | `192.168.10.12:44818` | TCP |
| FUXA | `http://192.168.20.20:1881` | HTTP |
| SSH to Field-Sim | `192.168.10.10:22` | TCP |

### 1.4 Current verified Field-Sim state

- Debian 13 hostname `ot-field-sim`; NAT `enp0s3` at `10.0.2.15/24`.
- OT `enp0s8` at `192.168.10.10/24`, with aliases `192.168.10.11/32` and `192.168.10.12/32`.
- The OT interface uses ifupdown (`/etc/network/interfaces`), not Netplan.
- OPNsense OPT3 is `192.168.10.1/24`; DHCP reservation `.10` is for VM 5 (OT-Field-Sim) MAC `<VM5-FIELD-SIM-MAC>`.
- SSH from VM 4 to Field-Sim succeeds after adding the return route `192.168.20.20/32 via 192.168.10.1 dev enp0s8`.
- Persist the route with ifupdown and verify after reboot. NAT remains the preferred default route for package downloads.
- Simulator deployment remains in progress; check listening sockets before treating any protocol as ready.

## 2. Before you start

### 2.1 Download operating systems

Use official sources and verify checksums/signatures before booting installer media.

- VM 1 and VM 2: [Ubuntu Server 22.04 LTS AMD64](https://releases.ubuntu.com/22.04/).
- VM 3: [OPNsense AMD64 DVD](https://opnsense.org/download/) and [VM guidance](https://docs.opnsense.org/manual/virtuals.html).
- VM 4: [Ubuntu Desktop 22.04 LTS AMD64](https://releases.ubuntu.com/22.04/).
- VM 5: [Debian stable AMD64 netinst](https://www.debian.org/distrib/).

### 2.2 Operational conventions

- Run commands in the VM named in the section heading; commands are not interchangeable across guests.
- On Linux, `$` denotes the ordinary user shell; `sudo` elevates only the specific command.
- Do not paste example commands with placeholder values unchanged. Confirm interface names, MAC addresses, IPs, and service versions first.
- Use each VM's VirtualBox console when changing its active network configuration. Keep an SSH session from being disconnected by network changes.
- The SSH account on Field-Sim is `ot-sim`. Accept a host-key prompt only after confirming you reached the intended lab VM.
- Keep screenshots/notes of VirtualBox adapter-to-MAC mappings. Device names such as `enp0s8`, `le2`, or `em0` can differ between builds.

## 3. Configure the VirtualBox networks

### 3.1 Create the four isolated Internal Networks

In VirtualBox, use these names exactly. Internal Networks are created by assigning the same name to each VM's adapter; do not enable VirtualBox DHCP on them.

1. `vSwitch_L35_DMZ`
2. `vSwitch_L3_Ops`
3. `vSwitch_L2_Supervisory`
4. `vSwitch_L1_Field`

Do not use Bridged networking for any OT interface. Enable **Cable Connected**. Only VM 2's dedicated capture NICs should use **Promiscuous Mode: Allow All**; this setting alone does not create a mirror/SPAN feed.

### 3.2 Attach VM adapters

| VM | Adapter connections |
|---|---|
| VM 1 | NAT temporarily; `vSwitch_L35_DMZ`; optional Host-only Adapter #1 |
| VM 2 | `vSwitch_L3_Ops` management; `vSwitch_L2_Supervisory` capture; `vSwitch_L1_Field` capture |
| VM 3 | NAT optionally; all four Internal Networks |
| VM 4 | `vSwitch_L2_Supervisory` |
| VM 5 | NAT temporarily; `vSwitch_L1_Field` |

VM 3's adapter-to-OPNsense mapping observed in this lab is: `le0` = NAT/WAN, `le2` = Level 2/LAN, `em0` = DMZ/OPT1, `le1` = Operations/OPT2, and `le3` = Field/OPT3. Confirm against MAC addresses in your VirtualBox configuration before assigning interfaces. To configure Adapter 5 while the VM is powered off:

**Purpose:** Attach the fifth OPNsense NIC to the Field internal switch if Adapter 5 is the Field interface in your layout.

```powershell
& "$env:ProgramFiles\Oracle\VirtualBox\VBoxManage.exe" modifyvm "OT-Gateway" --nic5 intnet --intnet5 "vSwitch_L1_Field" --nictype5 82540EM --cableconnected5 on
```

**Purpose:** Verify the adapter connection and cable state without relying on the four-tab GUI.

```powershell
& "$env:ProgramFiles\Oracle\VirtualBox\VBoxManage.exe" showvminfo "OT-Gateway" --machinereadable | Select-String '^(nic5|intnet5|cableconnected5|macaddress5)='
```

### 3.3 DHCP, static addresses, and reservations

Use OPNsense DHCP reservations for VM 2 `.30.5`, VM 4 `.20.20`, and VM 5 `.10.10`; bind each reservation to the MAC of that VM's OT-facing adapter. Keep pools away from gateways, reservations, and aliases. Example dynamic ranges are `.100`–`.199` within each client subnet. VM 1's DMZ IP is static. Configure the VM 5 aliases and supervisory return route persistently.

## 4. VM 1 — OT-DMZ-SOC

**Role:** Ubuntu Server; Wazuh Manager, Indexer, and Dashboard. ATT&CK Navigator is optional. Do not install a second search/index stack alongside Wazuh Indexer.

### 4.1 Create and install

1. Create VM `OT-DMZ-SOC`: Ubuntu 64-bit, 4 vCPU, 8 GB RAM, 80 GB disk.
2. Attach Adapter 1 to temporary NAT, Adapter 2 to `vSwitch_L35_DMZ`, and optionally Adapter 3 to Host-only Adapter #1 (`192.168.56.1/24` host).
3. Install Ubuntu Server without a desktop. Set hostname `ot-dmz-soc`; create a non-root administrator and optionally install OpenSSH.
4. Identify NICs by MAC, not by assumed Linux names.

**Purpose:** Show the guest NIC names and MAC addresses so the DMZ, NAT, and host-only links can be mapped safely.

```bash
ip -br link
ip link
```

### 4.2 Configure network

Assign `192.168.35.10/24` to the NIC attached to `vSwitch_L35_DMZ`. Keep NAT DHCP only during the controlled update stage; host-only DHCP is optional and must not install a default route. Configure routes to `.10.0/24`, `.20.0/24`, and `.30.0/24` via `192.168.35.1` only after OPNsense routing is enabled. Use Netplan and apply from the VM console.

Example Netplan layout (replace interface names after matching their MACs):

```yaml
network:
  version: 2
  renderer: networkd
  ethernets:
    enp0s3:
      dhcp4: true
    enp0s8:
      dhcp4: false
      addresses:
        - 192.168.35.10/24
        - 192.168.35.15/32
      routes:
        - to: 192.168.10.0/24
          via: 192.168.35.1
        - to: 192.168.20.0/24
          via: 192.168.35.1
        - to: 192.168.30.0/24
          via: 192.168.35.1
    enp0s9:
      dhcp4: true
      dhcp4-overrides:
        use-routes: false
```

Here `enp0s3` is temporary NAT, `enp0s8` is DMZ, and `enp0s9` is optional host-only. Do not copy these names unless your MAC mapping matches.

**Purpose:** Check active Netplan files and cloud-init status before troubleshooting a configuration that reverts after restart.

```bash
ls -l /etc/netplan/
sudo cloud-init status --long
```

**Purpose:** Validate and apply a Netplan change; confirm `netplan try` from the console before accepting it.

```bash
sudo netplan generate
sudo netplan try
```

Expected: `ip -br address` shows the DMZ `.35.10/24`; `ip route` shows DMZ gateway routes only after OPNsense is configured. Do not disable cloud-init networking or move its Netplan file unless the active config is verified and backed up.

### 4.3 Install Wazuh

Follow the current [Wazuh all-in-one quickstart](https://documentation.wazuh.com/current/quickstart.html) on this VM. Wazuh's installer and resource requirements change; use the official current instructions and retain the generated credentials securely. Configure OPNsense to permit intended agent traffic to `192.168.35.10:1514/TCP`; allow enrollment `1515/TCP` only while enrolling agents. Restrict administrative/API access.

**Purpose:** Confirm Wazuh components and the HTTPS dashboard are running after installation.

```bash
sudo systemctl --no-pager --type=service --state=running | grep -i wazuh
sudo ss -lntp
```

Open `https://192.168.35.10` from a permitted lab client. A self-signed certificate warning is expected; verify the address and lab gateway before proceeding.

### 4.4 Optional — install MITRE ATT&CK Navigator

Navigator is an optional web application for viewing and annotating ATT&CK matrices. This guide uses the stable `v5.3.2` release. Keep it on the separate DMZ address `192.168.35.15`; do not replace Wazuh's `192.168.35.10` address or install another search/index service.

The Netplan example in section 4.2 assigns `192.168.35.15/32` as a persistent secondary address on the DMZ interface. Confirm it is present before starting the container:

```bash
ip -4 -br address
```

Install Docker Engine from Docker's official Ubuntu apt repository. These commands assume the VM has controlled outbound access for package and image downloads:

```bash
sudo apt update
sudo apt install -y ca-certificates curl
sudo install -m 0755 -d /etc/apt/keyrings
sudo curl -fsSL https://download.docker.com/linux/ubuntu/gpg \
  -o /etc/apt/keyrings/docker.asc
sudo chmod a+r /etc/apt/keyrings/docker.asc

sudo tee /etc/apt/sources.list.d/docker.sources > /dev/null <<EOF
Types: deb
URIs: https://download.docker.com/linux/ubuntu
Suites: $(. /etc/os-release && echo "${UBUNTU_CODENAME:-$VERSION_CODENAME}")
Components: stable
Architectures: $(dpkg --print-architecture)
Signed-By: /etc/apt/keyrings/docker.asc
EOF

sudo apt update
sudo apt install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
sudo systemctl enable --now docker
sudo docker run hello-world
```

Clone the selected MITRE release and build from the repository root; its production `Dockerfile` is at that level (not inside `nav-app`):

```bash
git clone --depth 1 --branch v5.3.2 https://github.com/mitre-attack/attack-navigator.git
cd attack-navigator
sudo docker build -t attack-navigator:local .
```

Publish the container only on the Navigator address, using host port `8080`:

```bash
sudo docker run -d \
  --name attack-navigator \
  --restart unless-stopped \
  -p 192.168.35.15:8080:80 \
  attack-navigator:local
```

Verify the container and HTTP response, then open `http://192.168.35.15:8080` from an authorized lab client:

```bash
sudo docker ps
sudo ss -lntp | grep 8080
curl -I http://192.168.35.15:8080
```

For clients outside the DMZ subnet, add a narrowly scoped OPNsense rule for the authorized source to `192.168.35.15` TCP/8080. Docker-published ports may bypass host `ufw` rules; do not rely on `ufw` alone to restrict access. Navigator layers are handled in the browser, so export and back up any layers you need to retain.

### 4.5 Verify and snapshot

Confirm the dashboard loads, save credentials securely, and take the VM 1 baseline snapshot before enrolling agents or adding custom rules.

## 5. VM 2 — OT-Sensor-Node

**Role:** Ubuntu Server; Zeek with the selected ICSNPP analyzers, Suricata, Go correlator, and one Wazuh Agent.

### 5.1 Create and configure network

Create VM `OT-Sensor-Node`: 2 vCPU, 4 GB RAM, 40 GB disk. Attach the management NIC to `vSwitch_L3_Ops`; attach two capture NICs to `vSwitch_L2_Supervisory` and `vSwitch_L1_Field`. Set both capture NICs to promiscuous **Allow All**. Do not bridge, forward, or assign default routes on the capture NICs.

Reserve `192.168.30.5` for the management NIC. Add `192.168.30.6/32` and `192.168.30.8/32` as persistent aliases for the sensor service roles if using this addressing plan. The current observed reservation: VM 2 (OT-Sensor-Node) management MAC `<VM2-MGMT-MAC>`, host `ot-sensor-node`. Verify it matches the management NIC.

Example Netplan layout for the observed mapping (management on `enp0s8`; change names if the MAC mapping differs):

```yaml
network:
  version: 2
  renderer: networkd
  ethernets:
    enp0s8:
      dhcp4: true
      addresses: [192.168.30.6/32, 192.168.30.8/32]
    enp0s9:
      dhcp4: false
      optional: true
    enp0s10:
      dhcp4: false
      optional: true
```

Keep both capture NICs unnumbered, without a gateway or default route. Add an extra NIC stanza only if your actual VM has one.

**Purpose:** Confirm the running interface names and assigned addresses before changing Netplan.

```bash
ip -br link
ip -br -4 address
ip route
```

**Purpose:** Validate and safely apply the management-NIC DHCP and alias configuration from the VM console.

```bash
sudo netplan generate
sudo netplan try
```

### 5.2 Install sensor services

Install Zeek, the ICSNPP analyzers compatible with that Zeek version, Suricata, `tcpdump`, `jq`, Go or the correlator binary, and the Wazuh Agent. Use the current official installation instructions for each package; pin versions after validation. Configure Zeek and Suricata to capture only on intended interfaces and write logs to their documented paths. Configure the correlator to normalize Zeek/Suricata events and write JSON to a dedicated log file. Add that file and relevant sensor logs to the Wazuh Agent's monitored log configuration.

**Purpose:** Check the expected sensor services and confirm their status before testing packet visibility.

```bash
sudo systemctl --no-pager --type=service --state=running | grep -E 'zeek|suricata|wazuh|correl'
sudo ss -lntp
```

### 5.3 Configure the Go correlator

The companion source and systemd units are in the `ot-correlator` directory beside this guide. Copy `main.go`, `main_test.go`, `go.mod`, `ot-correlator.service`, and `ot-zeek@.service` to the sensor using an approved transfer method. This correlator joins Suricata EVE `alert` records to Zeek JSON `conn.log` records by the bidirectional protocol/IP/port 5-tuple when their timestamps are within 10 seconds. It accepts Suricata timestamps with numeric timezone offsets both with and without a colon (for example, `+00:00` and `+0000`). It writes matching records as JSONL; unmatched records are not emitted.

Verify the actual capture interface names before using the lab's `enp0s9`/`enp0s10` examples:

```bash
ip -br link
```

Zeek's default connection logs are tab-separated. Enable the JSON log writer in the Zeek site script, preserving existing entries:

```bash
grep -qxF '@load policy/tuning/json-logs.zeek' /opt/zeek/share/zeek/site/local.zeek \
  || echo '@load policy/tuning/json-logs.zeek' | sudo tee -a /opt/zeek/share/zeek/site/local.zeek
```

After confirming Zeek and Suricata are installed/configured on the mapped capture interfaces, build and test the correlator:

```bash
sudo apt update
sudo apt install -y golang-go jq
cd /path/to/ot-correlator
go test ./...
go build -o ot-correlator .
sudo install -o root -g root -m 0755 ot-correlator /usr/local/bin/ot-correlator
sudo install -d -o root -g wazuh -m 0750 /var/log/ot-correlator
```

For an existing installation, transfer the updated `main.go` and `main_test.go` to the sensor before rebuilding. After installing the rebuilt binary, restart the service to apply the parser update:

```bash
sudo systemctl restart ot-correlator.service
sudo journalctl -u ot-correlator -n 30 --no-pager
```

Install the Zeek template unit before starting its instances. It creates the per-interface log directory before entering it; using `WorkingDirectory=/var/log/zeek/%i` with an `ExecStartPre` directory-creation command fails because systemd changes directories before executing pre-start commands.

```bash
sudo install -o root -g root -m 0644 ot-zeek@.service /etc/systemd/system/ot-zeek@.service
sudo install -o root -g root -m 0644 ot-correlator.service /etc/systemd/system/ot-correlator.service
sudo systemctl daemon-reload
```

Review the correlator unit's Zeek paths against the actual interface names, then start the sensor inputs and correlator:

```bash
sudo systemctl restart suricata.service
sudo systemctl restart ot-zeek@enp0s9.service ot-zeek@enp0s10.service
sudo systemctl enable --now ot-correlator
sudo systemctl status ot-correlator --no-pager
sudo journalctl -u ot-correlator -n 50 --no-pager
```

Check that Zeek is writing JSON `conn.log` records and Suricata is writing EVE alerts:

```bash
sudo jq -c 'select(.ts != null and .id != null and .proto != null)' /var/log/zeek/enp0s9/conn.log | tail
sudo jq -c 'select(.event_type == "alert")' /var/log/suricata/eve.json | tail
```

No correlator output is expected until an alert and a matching Zeek connection are both observed within the 10-second window. A quiet alert stream is not by itself evidence of a failure.

Add this block inside the existing `<ossec_config>` element in `/var/ossec/etc/ossec.conf` so the Sensor's Wazuh Agent forwards the correlated JSONL:

```xml
<localfile>
  <location>/var/log/ot-correlator/correlated.jsonl</location>
  <log_format>json</log_format>
</localfile>
```

Restart the agent and verify its state/log:

```bash
sudo systemctl restart wazuh-agent
sudo systemctl is-active wazuh-agent
sudo tail -n 30 /var/ossec/logs/ossec.log
```

The correlator runs as root with primary group `wazuh`; its JSONL output is group-readable by the Wazuh Agent. Preserve this directory/file ownership so the agent can read the monitored log.

This forwards events to Wazuh; generating Wazuh alerts from them may require a separate custom rule. See `ot-correlator/README.md` for details. A passive correlator does not open a listening port, so `ss -lntp` is not a health check.

### 5.4 Automate sensor service startup

The companion `ot-correlator/initialize.sh` checks Suricata, Zeek on both capture interfaces, the Wazuh Agent, and the correlator. It enables each service for future boots, starts any service that is not active, and prints a concise per-service result. The systemd boot unit routes this output to the journal, not the interactive console.

With the VirtualBox share mounted at `/media/sf_shared_folder` and the files placed in its `ot-correlator` directory, copy them into the sensor user's home directory. VirtualBox shared-folder copies may be root-owned and use Windows CRLF line endings; convert both files before installing:

```bash
mkdir -p "$HOME/ot-correlator"
sudo cp -v /media/sf_shared_folder/ot-correlator/{initialize.sh,ot-sensor-initialize.service} "$HOME/ot-correlator/"
sudo sed -i 's/\r$//' "$HOME/ot-correlator/initialize.sh" "$HOME/ot-correlator/ot-sensor-initialize.service"
sudo bash -n "$HOME/ot-correlator/initialize.sh"

sudo install -o root -g root -m 0755 "$HOME/ot-correlator/initialize.sh" /usr/local/sbin/initialize.sh
sudo install -o root -g root -m 0644 "$HOME/ot-correlator/ot-sensor-initialize.service" /etc/systemd/system/ot-sensor-initialize.service
sudo systemctl daemon-reload
sudo systemctl reset-failed ot-sensor-initialize.service
sudo systemctl enable --now ot-sensor-initialize.service
```

If the share is mounted elsewhere, replace `/media/sf_shared_folder` with its actual mount path. The source files can remain root-owned; `sudo` is used for the copy, line-ending conversion, validation, and installation.

If `ot-sensor-initialize.service` stays `activating` and its process is waiting on `systemctl start suricata.service`, check for conflicting systemd ordering:

```bash
sudo systemctl list-jobs --no-pager
sudo systemctl cat ot-sensor-initialize.service
```

The initializer starts each sensor service synchronously. Its unit must not declare `Before=` for Suricata, Zeek, Wazuh Agent, or the correlator, because that can make a service wait for the initializer while the initializer waits for that service. Install the corrected unit and restart the initializer:

```bash
sudo install -o root -g root -m 0644 "$HOME/ot-correlator/ot-sensor-initialize.service" /etc/systemd/system/ot-sensor-initialize.service
sudo systemctl stop ot-sensor-initialize.service
sudo systemctl daemon-reload
sudo systemctl reset-failed ot-sensor-initialize.service
sudo systemctl start ot-sensor-initialize.service
```

If the initializer still waits, inspect the pending jobs and the service it is starting, for example `sudo journalctl -u suricata.service -n 50 --no-pager`; do not assume the ordering issue is the only possible cause.

**Purpose:** Review the boot initializer result and verify all five sensor services are active.

```bash
sudo systemctl status ot-sensor-initialize.service --no-pager
sudo journalctl -u ot-sensor-initialize.service -n 20 --no-pager
sudo systemctl is-active suricata.service ot-zeek@enp0s9.service ot-zeek@enp0s10.service wazuh-agent.service ot-correlator.service
```

To run the check manually, use `sudo /usr/local/sbin/initialize.sh`. If any service fails, inspect its journal with `sudo journalctl -u <service-name> -n 50 --no-pager`. The initializer exits unsuccessfully if a required unit is missing, cannot be started, or cannot be enabled for boot.

### 5.5 Prove packet visibility

Generate benign traffic from VM 4 to one simulator while capturing on VM 2. Internal Networks are not SPAN ports; if the sensor does not see routed traffic, use a mirror-capable virtual switch or redesign the capture topology rather than assuming an alert pipeline works.

**Purpose:** Capture traffic on the intended sensor interface while a lab connection is tested.

```bash
sudo tcpdump -ni <capture-interface> 'host 192.168.20.20 and tcp'
```

Replace `<capture-interface>` with the interface confirmed from VirtualBox/MAC mapping. Stop capture with Ctrl+C. Enroll the sensor's single Wazuh Agent at `192.168.35.10` only after routing and TCP/1514 access are verified.

## 6. VM 3 — OT-Gateway

**Role:** OPNsense inter-zone routing, DHCP, and firewall enforcement. Do not configure Linux IP forwarding; this VM uses OPNsense.

### 6.1 Create and install OPNsense

Create `OT-Gateway`: FreeBSD 64-bit, 2 vCPU, at least 3 GB RAM, 20 GB disk. Attach the internal networks from section 3 and optional NAT as WAN. Install the AMD64 DVD image to the VM's virtual disk, remove the ISO, reboot, then map each interface by its MAC. Preserve verified adapter order; do not blindly copy interface names from another VM.

If VirtualBox reports `CPU doesn't support long mode`, check host virtualization in Task Manager/BIOS and VM acceleration settings. Do not change firewall or guest IPs to fix a CPU virtualization problem.

### 6.2 Assign zone interfaces

In the lab's observed order:

| OPNsense role | Device | Address |
|---|---|---|
| WAN | `le0`, NAT | DHCP |
| LAN / Level 2 | `le2` | `192.168.20.1/24` |
| OPT1 / DMZ | `em0` | `192.168.35.1/24` |
| OPT2 / Operations | `le1` | `192.168.30.1/24` |
| OPT3 / Field | `le3` | `192.168.10.1/24` |

At the console, assign interfaces by the observed MAC mapping, then set IPv4 addresses. Internal interfaces use static addresses and no upstream gateway; WAN remains DHCP. Confirm the console summary before saving. Configure Dnsmasq/ DHCP pools on LAN, OPT2, and OPT3 as needed; keep DMZ static. Create reservations for VMs 2, 4, and 5 by their actual MACs.

### 6.3 Define firewall policy

Rules are evaluated on the interface where the traffic enters OPNsense. To explicitly allow VM 4 (`192.168.20.20/32`) to the field simulators, add these **LAN inbound** stateful TCP pass rules above any broad default allow rule:

| Source | Destination | TCP destination port |
|---|---|---:|
| `192.168.20.20/32` | `192.168.10.10/32` | 502 |
| `192.168.20.20/32` | `192.168.10.11/32` | 20000 |
| `192.168.20.20/32` | `192.168.10.12/32` | 44818 |

Log temporarily during validation; Save and Apply. Do not add broad any-to-any policies to solve a single flow. Add separate minimum rules for VM 2's Wazuh traffic, VM 4-to-VM 1 Dashboard access, and package DNS/HTTP(S) only as needed. Deny unsolicited Level 1 initiation to supervisory/DMZ by default. A passing firewall log does not prove a target service is listening or that the return route is correct.

### 6.4 Verify

From a client on each zone, verify its gateway, route, DHCP lease, and only approved inter-zone flows. Use OPNsense Live View filters to correlate source, destination, port, action, and interface during a live test. Do not interpret an outbound `pass` log line as proof that the TCP handshake completed.

## 7. VM 4 — OT-Supervisory

**Role:** Ubuntu Desktop; FUXA, Wazuh Agent, and authorized protocol testing. `.20` and `.50` are two addresses on the same VM, not separate security principals.

### 7.1 Create and network

Create `OT-Supervisory`: Ubuntu Desktop 22.04, 2 vCPU, 4 GB RAM, 60 GB disk. Attach its OT NIC to `vSwitch_L2_Supervisory`. Reserve `192.168.20.20` for that NIC's MAC and add alias `192.168.20.50/32` to the **same interface**. Set hostname `ot-supervisory`. Confirm `ip -br -4 address` and default route through `192.168.20.1`.

Example Netplan layout (replace `enp0s8` with the Level 2 NIC confirmed by its MAC):

```yaml
network:
  version: 2
  renderer: NetworkManager
  ethernets:
    enp0s8:
      dhcp4: true
      addresses: [192.168.20.50/32]
```

DHCP supplies primary `.20/24`, gateway, and DNS; the YAML adds `.50/32` as a second address on this same NIC. Do not attach `.50` to temporary NAT.

### 7.2 Install and configure FUXA

Install Docker using the official Docker Engine instructions for Ubuntu. Run FUXA bound only to the Supervisory address, with persistent volumes:

**Purpose:** Start FUXA on the Supervisory VM with persistent application data and no host-wide binding.

```bash
sudo docker run -d --name fuxa --restart unless-stopped \
  -p 192.168.20.20:1881:1881 \
  -v fuxa_appdata:/usr/src/app/FUXA/server/_appdata \
  -v fuxa_db:/usr/src/app/FUXA/server/_db \
  -v fuxa_logs:/usr/src/app/FUXA/server/_logs \
  -v fuxa_images:/usr/src/app/FUXA/server/_images \
  frangoteam/fuxa:latest
```

Open `http://192.168.20.20:1881/editor`. Install/enable the Modbus driver if necessary; add a Modbus TCP connection to `192.168.10.10:502`, unit ID 1, and start with a 1000 ms polling interval. Configure read-only tags after confirming the simulator's register mapping. Pin the tested image digest rather than relying on `latest`.

**Configure a read-only Modbus connection and display in the FUXA editor**

In FUXA, open **Connections settings** (the devices/network icon). If a connection named `OpenPLC-FieldSim` already appears with type `Modbus TCP`, address `192.168.10.10:502`, **Enabled** `true`, and **Status** `OK`, keep and use that connection; do not create a duplicate. Select its pencil/edit control to confirm the target IP, port `502`, unit/slave ID `1`, and polling interval (use `1000 ms` for this lab). Save if changed. A green `OK` confirms connection health, but does not by itself prove a tag is being read or displayed.

If no connection exists, select **+** on the Connections settings page and create one with a clear name such as `OpenPLC-FieldSim`, driver/type **Modbus TCP**, host `192.168.10.10`, port `502`, unit/slave ID `1`, and polling interval `1000 ms`; enable and save it. Field labels differ slightly between FUXA releases. The connection must show enabled and healthy before adding tags.

Next open FUXA's **Tags** or **Variables** view, select **+**, and configure a tag for the existing `OpenPLC-FieldSim` device. In the **Tag Property** dialog, use these settings for a basic unsigned 16-bit holding-register read:

| Tag Property field | Example setting |
|---|---|
| **Device** | `OpenPLC-FieldSim` |
| **Tagname** | `HR_0_Value` |
| **Register** | `Holding Registers (Read/Write 400001-465535)` |
| **Type** | `UINT16` / unsigned 16-bit integer (select the equivalent option shown by your FUXA version) |
| **Address offset (1-65536)** | `1` for the first register in this simulator |
| **Divisor** | `1` for an unscaled integer |
| **Description** | Optional, for example `Test holding register` |

The connection's unit/slave ID (`1`) is configured in the device connection, not in this tag dialog. The register dropdown already selects the holding-register area; do not enter a `4xxxxx` reference as the address offset.

**Verified address mapping for this lab:** VM 5's `modbus_server.py` creates `SimData(0, datatype=DataType.REGISTERS, values=[100 + i for i in range(100)])`. Thus zero-based datastore address `0` contains `100`, address `1` contains `101`, and address `99` contains `199`. A read from VM 4 with `mbpoll -m tcp -a 1 -r 1 -c 2 192.168.10.10` returned `[1]: 100` and `[2]: 101` with no errors. In the FUXA Tag Property dialog shown in the lab, the first register is **Address offset `1`**; the tag should display `100`, and offset `2` should display `101`. The earlier offset-101 suggestion does not apply to this simulator. If the server datastore is changed later, repeat the read-only verification and update the FUXA offset accordingly.

`UINT16` is appropriate only if the simulator stores an unsigned 16-bit register. Choose `INT16` if the server treats that register as signed. For 32-bit integers or floating-point values, confirm the simulator's multi-register layout and byte/word order before selecting a FUXA type. Keep the tag read-only, save it, and confirm its live value updates without a communication error.

To make the read visible in the demonstration, open **Screens**, create or open a screen, add a numeric/value display widget, bind its data source to the saved tag, and save. Switch to **Runtime/Play** and confirm the value is visible and changes when the simulator's sample value changes. Do not bind a write-capable control or change simulator values through FUXA for this read-only exercise. UI labels may vary by FUXA version; the required result is a healthy Modbus connection, a read-only live tag, and a runtime widget bound to that tag.

### 7.3 Install Wazuh Agent and test tools

Deploy the Wazuh Agent from the Wazuh Dashboard on VM 1 (`https://192.168.35.10`). In the agent deployment workflow, select Linux, the endpoint's architecture, manager address `192.168.35.10`, group `default`, and a unique agent name such as `OT-Supervisory-WAgent`. Use the generated command so the downloaded package version matches the installed manager. The example below is for Ubuntu AMD64 with Wazuh `4.14.9`; substitute the dashboard's current package URL and values if they differ.

**Purpose:** Download and install the Wazuh Agent package with its manager, group, and agent-name settings on OT-Supervisory.

```bash
wget https://packages.wazuh.com/4.x/apt/pool/main/w/wazuh-agent/wazuh-agent_4.14.9-1_amd64.deb
sudo env WAZUH_MANAGER="192.168.35.10" \
  WAZUH_AGENT_GROUP="default" \
  WAZUH_AGENT_NAME="OT-Supervisory-WAgent" \
  dpkg -i ./wazuh-agent_4.14.9-1_amd64.deb
```

Enable and start the agent service:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now wazuh-agent
```

**Purpose:** Verify the installed package version and running service on OT-Supervisory.

```bash
dpkg-query -W -f='${Version}\n' wazuh-agent
sudo systemctl is-active wazuh-agent
sudo systemctl status wazuh-agent --no-pager
```

Expected: package version `4.14.9-1` and service state `active`. On VM 1, verify that the manager lists the agent as active:

```bash
sudo /var/ossec/bin/agent_control -l
```

The verified lab output includes:

```text
ID: 001, Name: OT-Supervisory-WAgent, IP: any, Active
```

`IP: any` is expected when the agent was enrolled without a fixed IP; the important status is `Active`. The Wazuh Dashboard should show the same agent as active. If it is absent or inactive, inspect the endpoint log:

```bash
sudo tail -n 50 /var/ossec/logs/ossec.log
```

The endpoint must reach VM 1 on TCP/1514 for ongoing agent communication. TCP/1515 is used for enrollment; after confirming enrollment, remove any temporary OPNsense rule opened specifically for enrollment if it is no longer required. Install `auditd`, Python venv tools, and protocol clients as needed.

**Purpose:** Create an isolated user-owned Python environment for protocol test clients.

```bash
python3 -m venv ~/ot-tools
~/ot-tools/bin/python -m pip install --upgrade pip
~/ot-tools/bin/python -m pip install pymodbus scapy
```

Only run tests against the isolated lab targets, never production devices.

**Start the Supervisory VM services with the initializer**

The companion `virtual-Box/OT ICS IDPS/OT-Supervisory/initialize-supervisory.sh` starts and enables Docker, the existing `fuxa` container, the Wazuh Agent, and SSH for SCP access. Copy the script to the Supervisory VM using the configured VirtualBox shared folder or another approved transfer method, then run:

```bash
chmod +x ~/initialize-supervisory.sh
sudo ~/initialize-supervisory.sh
```

Run it after the Docker Engine, FUXA container named `fuxa`, and Wazuh Agent are installed/configured. The script reports an error if a required service or the FUXA container is missing; it does not create a replacement container or install packages. It enables the system services for boot and starts the FUXA container. The DNP3 `example-master` is an interactive test client, not a background service; start it separately for a DNP3 read when needed. Check service logs with `sudo journalctl -u <service-name> -n 50 --no-pager` and FUXA container output with `sudo docker logs fuxa`.

The companion [`init2`](./init2) script runs the interactive DNP3 master client on this VM. Copy it to `~/init2` after building the master in `~/src/dnp3`, then run it as `ot-super`:

```bash
chmod +x ~/init2
~/init2
```

Do not run Cargo with `sudo`: root may select an older Cargo that cannot read the version 4 lockfile. The script uses the built executable directly, verifies that the Field-Sim outstation is reachable first, and attempts a locked offline build only if the executable is missing. If the reachability check fails, start the outstation on Field-Sim with `~/init` as `ot-sim`.

## 8. VM 5 — OT-Field-Sim

**Role:** Debian 13 Field network host. One guest hosts three distinct service IPs. Use `ot-sim` for administration.

### 8.1 Confirm network and persist return routing

VirtualBox Adapter 1 is NAT (`enp0s3`, `10.0.2.15/24`); Adapter 2 is `vSwitch_L1_Field` (`enp0s8`, `192.168.10.10/24`). Aliases are `.11/32` and `.12/32`. The Debian guest uses ifupdown.

**Purpose:** Verify addresses and routes before starting simulators or changing network configuration.

```bash
ip -br address
ip route
ip route get 192.168.20.20
```

The route to `192.168.20.20` must use `192.168.10.1 dev enp0s8`; otherwise the SSH reply may go out NAT. The working temporary route is:

**Purpose:** Route replies to the single Supervisory client back through OPNsense without changing NAT's default route.

```bash
sudo ip route replace 192.168.20.20/32 via 192.168.10.1 dev enp0s8
ip route get 192.168.20.20
```

Persist the host route in `/etc/network/interfaces` inside the existing `iface enp0s8 inet dhcp` stanza:

```text
allow-hotplug enp0s8
iface enp0s8 inet dhcp
    post-up ip address add 192.168.10.11/32 dev enp0s8
    post-up ip address add 192.168.10.12/32 dev enp0s8
    pre-down ip address del 192.168.10.11/32 dev enp0s8
    pre-down ip address del 192.168.10.12/32 dev enp0s8
post-up ip route replace 192.168.20.20/32 via 192.168.10.1 dev enp0s8
pre-down ip route del 192.168.20.20/32 via 192.168.10.1 dev enp0s8
```

Keep the existing `enp0s3` NAT DHCP stanza as-is. Do not duplicate an existing `enp0s8` stanza. Do not bounce `enp0s8` over SSH. Verify `ip route get 192.168.20.20` after a planned reboot.

### 8.2 Install common tools

**Purpose:** Install compilers and runtime tools for the three simulator packages; keep Python packages in a venv.

```bash
sudo apt update
sudo apt install -y build-essential cmake git curl ca-certificates \
  python3-venv python3-pip rustc cargo tmux
python3 -m venv ~/ot-tools
~/ot-tools/bin/python -m pip install --upgrade pip
~/ot-tools/bin/python -m pip install pymodbus cpppo
~/ot-tools/bin/python -m pip freeze > ~/ot-tools/requirements.lock.txt
rustc --version
cargo --version
```

The current Step Function I/O DNP3 example requires Rust 1.85 or later. If Debian's `rustc` is older, stop and select an approved toolchain. If `rustc` or `tmux` says `command not found`, install the matching Debian package first and verify the version.

### 8.3 Modbus TCP — Pymodbus at `192.168.10.10:502`

Create `~/ot-tools/modbus_server.py` with a `SimDevice` holding-register datastore and `StartAsyncTcpServer(context=device, address=("192.168.10.10", 502))`, following the current [Pymodbus server documentation](https://pymodbus.readthedocs.io/en/latest/source/server.html). Use unit ID 1 and predictable test data. In the verified example, zero-based datastore addresses `0`–`99` contain values `100`–`199`, respectively. TCP/502 is privileged; run the service as `ot-sim` and grant only `CAP_NET_BIND_SERVICE` in its systemd unit. Do not run the entire server as root.

**Purpose:** Confirm the Modbus listener is bound to the specific field address, not all VM interfaces.

```bash
sudo ss -lntp | grep '192.168.10.10:502'
sudo systemctl status --no-pager ot-modbus
```

If `ot-modbus` is inactive, start it with `sudo systemctl start ot-modbus`, then inspect failures with `sudo journalctl -u ot-modbus -n 50 --no-pager`. From VM 4, verify holding registers with:

```bash
mbpoll -m tcp -a 1 -r 1 -c 10 192.168.10.10
```

For this simulator, `mbpoll` reference `1` addresses datastore offset `0`; the expected first ten values are `100`–`109`. `Illegal data address` means the request is outside the configured datastore range, not that TCP itself failed. For example, `-r 100 -c 10` requests beyond the configured `0`–`99` offsets. A successful `nc` connection checks TCP only, not Modbus protocol behavior.

### 8.4 DNP3 — Step Function I/O example at `192.168.10.11:20000`

The archived OpenDNP3 repository is end-of-life. The active [Step Function I/O DNP3 repository](https://github.com/stepfunc/dnp3) includes master/outstation examples. Its license is **non-commercial/non-production**; use only when your lab use is permitted by that license. Commercial use requires a commercial license. The example is for testing, not a production outstation.

**Purpose:** Clone and compile the upstream master and outstation examples once, while network access is available.

```bash
mkdir -p ~/src
git clone --depth 1 https://github.com/stepfunc/dnp3.git ~/src/dnp3
cd ~/src/dnp3
cargo build --release --locked -p example-outstation
```

The companion [`init`](./init) script starts the outstation in a persistent tmux session, avoids duplicate starts, and uses the compiled binary without contacting crates.io. Save it as `~/init` on Field-Sim. Run it as `ot-sim` (no `sudo` is needed); if invoked with `sudo`, it drops back to the calling user.

**Purpose:** Start the example outstation on the configured service address and port.

```bash
chmod +x ~/init
~/init
```

The script enables the outstation and verifies the listener. Attach with `tmux attach -t dnp3-outstation`; use `bi`, `co`, or `ai` at its prompt to change sample points. Detach with Ctrl-B then D. Run `~/init` again after a reboot. If the first run finds a listener outside `ot-sim`'s tmux session, stop the old root-owned session once with `sudo tmux kill-session -t dnp3-outstation`, then retry. If the compiled binary is missing, the script attempts an offline build and prints a specific error if dependencies are not cached; restore DNS/network access and build once with the command above.

**Purpose:** Check that the DNP3 example is listening on the field alias.

```bash
ss -lnt | grep '192.168.10.11:20000'
```

The example master runs on OT-Supervisory, not on Field-Sim. Build it on OT-Supervisory with a current stable Rust toolchain while crates.io is reachable, then start it with the companion `init2` script described in section 7:

**Purpose:** Build the DNP3 master binary on OT-Supervisory for protocol-level validation.

```bash
cd ~/src/dnp3
cargo build --release --locked -p example-master
```

At the master prompt, `rmo` requests binary and analog output statuses. Use only benign reads until the expected control behavior is defined.

### 8.5 EtherNet/IP/CIP — cpppo at `192.168.10.12:44818`

cpppo provides a subset EtherNet/IP/CIP controller simulator. Configure sample tags and bind to the service alias; do not enable the optional HTTP web API.

**Purpose:** Start cpppo with sample CIP tags, bound only to the EtherNet/IP service address.

```bash
~/ot-tools/bin/python -m cpppo.server.enip \
  --address 192.168.10.12:44818 --print \
  SCADA=INT[1000] TEXT=SSTRING[100] FLOAT=REAL
```

For persistence, run the command from a systemd unit running as `ot-sim`; use absolute paths for the venv Python and set `NoNewPrivileges=true`. Verify the exact bind:

**Purpose:** Confirm the CIP server is listening on its configured address and port.

```bash
sudo ss -lntp | grep '192.168.10.12:44818'
sudo systemctl status --no-pager ot-cip
```

Use the cpppo client for a protocol-level tag read:

**Purpose:** Read the initial values of the sample SCADA tags from the local CIP simulator.

```bash
~/ot-tools/bin/python -m cpppo.server.enip.client \
  --address 192.168.10.12 --print 'SCADA[0-3]'
```

### 8.6 Field-Sim service troubleshooting commands

**Purpose:** Show the most recent failure/startup messages for a simulator service.

```bash
sudo journalctl -u ot-modbus -n 50 --no-pager
sudo journalctl -u ot-cip -n 50 --no-pager
```

For the interactive DNP3 tmux process, reattach to its session and inspect the console output. Never infer a running simulator from a successful SSH connection.

## 9. Start and practice the lab

### 9.1 Safe startup order

1. Start **VM 3 OT-Gateway**; confirm zone interfaces, DHCP, and rules.
2. Start **VM 1 OT-DMZ-SOC**; verify Wazuh Dashboard and Manager.
3. Start **VM 2 OT-Sensor-Node**; verify Wazuh Agent, Zeek, Suricata, and packet visibility.
4. Start **VM 5 OT-Field-Sim**; verify addresses/return route and start the three simulators.
5. Start **VM 4 OT-Supervisory**; use FUXA and protocol clients to perform controlled benign reads.

Do not start a test if the service is not listening or the sensor cannot see the test flow.

### 9.2 Essential ready checks by VM

Run each command on the indicated VM:

**VM 1 — Purpose:** Confirm the Wazuh services are running.

```bash
sudo systemctl --no-pager --type=service --state=running | grep -i wazuh
```

**VM 2 — Purpose:** Confirm Zeek/Suricata and Wazuh Agent are active before generating lab traffic.

```bash
sudo systemctl --no-pager --type=service --state=running | grep -E 'zeek|suricata|wazuh'
```

**VM 3 — Purpose:** Use the OPNsense UI or console to confirm expected interface addresses and rule states.

```text
Expected: 192.168.35.1/24, 192.168.30.1/24, 192.168.20.1/24, 192.168.10.1/24
```

**VM 4 — Purpose:** Confirm the management address, engineering alias, and gateway route before testing targets.

```bash
ip -br -4 address
ip route show default
```

**VM 5 — Purpose:** Confirm every service is listening only on its intended address.

```bash
sudo ss -lntp | grep -E '192\\.168\\.10\\.(10:502|11:20000|12:44818)'
ip route get 192.168.20.20
```

### 9.3 Benign protocol practice sequence

1. From VM 4, read a small range of Modbus holding registers from unit ID 1. Confirm FUXA shows a healthy connection and values.
2. From VM 4 or a test master, perform a DNP3 class read. Change only a sample point in the simulator and confirm the next poll records the change.
3. Read the cpppo `SCADA` CIP tag array. Do not test writes until you have snapshots and a documented expected value.
4. On VM 2, capture the flow and verify Zeek/Suricata records. Confirm Wazuh ingests the sensor logs.
5. Record source, destination, protocol/function, timestamps, alert/log locations, and cleanup.

**Purpose:** Check TCP reachability from VM 4; this is a transport check and does not replace a protocol read.

```bash
nc -vz -w 3 192.168.10.10 502
nc -vz -w 3 192.168.10.11 20000
nc -vz -w 3 192.168.10.12 44818
```

### 9.4 Lab Practice — Generate, Capture, and Analyze Protocol Traffic

Use this workflow only in the isolated lab and only against the VM 5 Field-Sim targets. It generates ordinary read/poll traffic; it does not require writes, disruptive tests, or traffic against production devices. Start VMs in the order in section 9.1. The source/destination addresses and TCP ports are:

| Protocol | Client | Field-Sim target | TCP port |
|---|---|---|---:|
| Modbus TCP | VM 4 `192.168.20.20` | VM 5 `192.168.10.10` | `502` |
| DNP3/TCP | VM 4 `192.168.20.20` | VM 5 `192.168.10.11` | `20000` |
| EtherNet/IP/CIP | VM 4 `192.168.20.20` | VM 5 `192.168.10.12` | `44818` |

These are routed connections through the OPNsense gateway (`192.168.20.1` and `192.168.10.1`). A TCP handshake or an open FUXA connection alone does not prove a successful protocol read.

**1. Confirm the Field-Sim listeners**

On VM 5, start the simulator services described in sections 8.3–8.5 and confirm their listeners:

```bash
sudo ss -lntp | grep -E '192\.168\.10\.(10:502|11:20000|12:44818)'
ip route get 192.168.20.20
```

The route back to VM 4 must use `192.168.10.1` on the Field interface. Do not continue if a required listener is absent or bound to the wrong address.

**2. Configure FUXA and generate Modbus traffic**

On VM 4, open `http://192.168.20.20:1881/editor`. Follow section 7.2: use the existing healthy `OpenPLC-FieldSim` Modbus TCP connection if present, or create one for `192.168.10.10:502`, unit ID 1, with a 1000 ms poll interval. For the verified simulator datastore, create a read-only `UINT16` holding-register tag with FUXA address offset `1` and divisor `1`; it should show `100`. Offset `2` should show `101`. If the simulator code or datastore changes, repeat the independent `mbpoll` check and adjust the tag to match. Save a screen with a value widget bound to the tag and confirm the value in Runtime/Play.

FUXA's configuration in this lab is for Modbus TCP. Do not assume it generates DNP3 or EtherNet/IP/CIP traffic. Use the protocol clients below for those protocols unless the installed FUXA release has a separately configured, tested driver for them.

For an independent Modbus read from VM 4, `mbpoll` can be used in addition to the FUXA read. Install it if it is not already present. Adjust the starting register to match the actual simulator map:

```bash
sudo apt update
sudo apt install -y mbpoll
mbpoll -m tcp -a 1 -r 1 -c 10 192.168.10.10
```

The expected values are `100`–`109`; `-r` is the Modbus reference (1-based here), while the server's datastore offsets are zero-based. Do not use `-r 100` for this 100-register map.

**3. Generate DNP3 and CIP traffic from VM 4**

These are interactive, read-only client tests from **VM 4 — OT-Supervisory** to the simulator services on **VM 5 — OT-Field-Sim**. They do not start the outstation/server. First confirm VM 5 is running its DNP3 and CIP simulators, its listeners are bound to `192.168.10.11:20000` and `192.168.10.12:44818`, and its route back to `192.168.20.20` uses `192.168.10.1` on the Field interface.

**Run on VM 5 — OT-Field-Sim:** check the DNP3 and CIP listeners and return route:

```bash
sudo systemctl status ot-dnp3 ot-cip --no-pager
sudo ss -lntp | grep -E '192\.168\.10\.(11:20000|12:44818)'
ip route get 192.168.20.20
```

The DNP3 outstation may instead be running in tmux; in that case inspect it with `tmux attach -t dnp3-outstation`. The route to VM 4 should go via `192.168.10.1` on the Field interface.

**Run on VM 4 — OT-Supervisory:** test TCP reachability. These checks do not perform protocol reads:

```bash
nc -vz -w 3 192.168.10.11 20000
nc -vz -w 3 192.168.10.12 44818
```

**DNP3 master client**

The lab uses the Step Function I/O DNP3 example. Its license is non-commercial/non-production; confirm that it permits your lab use. Install Git, curl, certificates, and build tools on VM 4 if needed. The repository includes a Rust toolchain file; use rustup so the repository-selected toolchain and version-4 Cargo lockfile are supported. Do not edit or delete `Cargo.lock` to work around an old Cargo version.

**Run on VM 4 — OT-Supervisory:** install prerequisites and rustup for the `ot-super` login (do not run rustup as root):

```bash
sudo apt update
sudo apt install -y build-essential pkg-config libssl-dev git curl ca-certificates
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
. "$HOME/.cargo/env"
```

The rustup installer may warn that Ubuntu's `/usr/bin` Rust already exists. The `-y` option allows rustup to install alongside it. Open a new terminal or source the environment in the current terminal as shown above. The repository pins a toolchain; when commands are run inside the repository, rustup selects that version. Verify the selected versions:

**Run on VM 4 — OT-Supervisory:** clone the DNP3 project if needed and check the toolchain. These commands must run in the `ot-super` account:

```bash
mkdir -p ~/src
if [ ! -f ~/src/dnp3/Cargo.toml ]; then
  git clone --depth 1 https://github.com/stepfunc/dnp3.git ~/src/dnp3
fi
cd ~/src/dnp3
rustc --version
cargo --version
```

Running `rustc --version` inside the repository makes rustup select (and, if needed, install) the toolchain named in `rust-toolchain.toml`. If automatic installation is disabled, read the channel in that file and install that exact channel with `rustup toolchain install <channel>`. Verify the selected versions again. The example requires Rust 1.85 or later; the version pinned by the checked-out repository may be newer. Build the client from the directory containing `Cargo.toml`:

**Run on VM 4 — OT-Supervisory, from `~/src/dnp3`:**

```bash
cd ~/src/dnp3
cargo build --release --locked -p example-master
```

Copy the companion `init2` script to `~/init2`, then launch the interactive DNP3 master client from any directory:

```bash
chmod +x ~/init2
~/init2
```

This launches an interactive master client: `--master-address 1` is the master's DNP3 address, `tcp-client` selects TCP, `--endpoint` is the VM 5 outstation IP and port, and `--outstation-address 1024` is its DNP3 address. At the client prompt, enter `rmo` for the example's read of analog-output-status points. `rmo: success` and returned points confirm the DNP3 session and read completed; this does not mean that those points are analog inputs or that their values are application measurements. In the verified lab run, AOS values were `0` with flags `0x02` and no timestamp. The `0x02` flag indicates RESTART; ONLINE (`0x01`) was not set. Treat these as simulator/default restart-state values, not proof of a live process measurement. For analog input points, use the outstation's supported prompt commands (check its `help`) to configure an AI point, then use a client read that requests that point. Keep tests read-only unless a separately approved control exercise requires otherwise.

**DNP3 troubleshooting**

- `could not find Cargo.toml`: Cargo was run from the home directory or another folder. Run `cd ~/src/dnp3`, check `test -f Cargo.toml`, and retry.
- `lock file version 4 requires -Znext-lockfile-bump`: the active Cargo is too old. Source `~/.cargo/env`, check `which cargo` and `cargo --version` from the repository, and use the repository-selected rustup toolchain. Do not use the unstable `-Z` workaround or modify the lockfile.
- Master cannot connect: on VM 5 check `sudo ss -lntp | grep '192.168.10.11:20000'` and `sudo journalctl -u ot-dnp3 -n 50 --no-pager` if using that unit; if running the example in tmux, inspect it with `tmux attach -t dnp3-outstation`. On VM 4, verify `ip route get 192.168.10.11` and `nc -vz -w 3 192.168.10.11 20000`. Confirm OPNsense permits only the intended test flow.
- `rmo: success` but no expected measurement: the command reads AOS points. Check which points the outstation actually configures and their flags/classes; configure a supported AI point for an analog-input exercise.

**EtherNet/IP/CIP client**

The CIP server runs on VM 5. The client and its Python package belong on VM 4; do not install/run the client on VM 5 when testing the VM 4-to-VM 5 path.

**Run on VM 5 — OT-Field-Sim:** the configured `ot-cip.service` should run the server with `SCADA=INT[1000]`. Confirm the service and listening address:

```bash
sudo systemctl status ot-cip --no-pager
sudo ss -lntp | grep '192.168.10.12:44818'
```

**Run on VM 4 — OT-Supervisory:** create the isolated Python environment if needed and install cpppo into that environment. Do not use `sudo pip` or install into system Python:

```bash
python3 -m venv ~/ot-tools
~/ot-tools/bin/python -m pip install --upgrade pip
~/ot-tools/bin/python -m pip install cpppo
```

If pip reports that it cannot resolve `pypi.org`, run these checks on **VM 4** and resolve its DNS/package-download connectivity before retrying:

```bash
getent hosts pypi.org
ip route
```

**Run on VM 4 — OT-Supervisory:** once cpppo is installed, read the sample `SCADA` tag from the VM 5 server:

```bash
~/ot-tools/bin/python -m cpppo.server.enip.client \
  --address 192.168.10.12 --print 'SCADA[0-3]'
```

The verified output was `SCADA[0][0-3] ... [0, 0, 0, 0]: 'OK'`, confirming the VM 4 client reached VM 5 and read four values. The zero values are the simulator's current/default values. If the command reports `No module named cpppo`, install the package in VM 4's `~/ot-tools` as above. If you accidentally ran the client on VM 5, that only tested a local request; run it on VM 4 to validate the intended supervisory-to-field path.

**CIP troubleshooting**

- `No module named cpppo`: install on **VM 4** using `~/ot-tools/bin/python -m pip install cpppo`, then invoke the client with that same interpreter.
- pip cannot resolve `pypi.org`: on **VM 4**, check `getent hosts pypi.org` and `ip route`; fix DNS/approved package-download connectivity before retrying.
- Connection refused or timeout: on **VM 5** check `sudo ss -lntp | grep '192.168.10.12:44818'`, `sudo systemctl status ot-cip --no-pager`, and `sudo journalctl -u ot-cip -n 50 --no-pager`. On **VM 4** check `ip route get 192.168.10.12` and `nc -vz -w 3 192.168.10.12 44818`.
- TCP connects but the tag read fails: confirm the server exposes the requested `SCADA` tag and that the client tag syntax matches the running cpppo example. A successful `nc` test alone does not validate CIP.

**4. Capture the client traffic on VM 4**

**Run on VM 4 — OT-Supervisory:** identify the interface and route to the Field-Sim:

```bash
ip -br -4 address
ip route get 192.168.10.12
```

Use the interface named after `dev` in `ip route get` (in the verified VM 4 setup this is `enp0s8`). Start the capture in one VM 4 terminal, then run the cpppo client in a second VM 4 terminal. Stop the capture with Ctrl+C after the read:

```bash
mkdir -p ~/pcaps
sudo tcpdump -ni enp0s8 -s 0 -w "$HOME/pcaps/supervisory-cip.pcap" \
  'host 192.168.10.12 and tcp port 44818'
```

If the route command shows a different interface, replace `enp0s8` with the actual interface. This capture confirms packets on VM 4; it does not prove VM 2 receives a mirrored copy.

**5. Capture both TAP paths on VM 2**

The architecture diagram maps VM 2 Adapter 2 (`enp0s9`) to `vSwitch_L2_Supervisory` and Adapter 3 (`enp0s10`) to `vSwitch_L1_Field`; these are the passive L2 and L1 capture paths. Verify the adapter/MAC mapping against the actual VirtualBox VM configuration before relying on these interface names. `enp0s8` is the sensor management interface, not either TAP capture interface.

**Run on VM 2 — OT-Sensor-Node:** create a directory and run one capture per interface in separate terminals while running the client on VM 4. Confirm the NIC/MAC mapping first; in the documented mapping, `enp0s9` is L2 Supervisory and `enp0s10` is L1 Field.

```bash
mkdir -p ~/pcaps
sudo tcpdump -ni enp0s9 -s 0 -w "$HOME/pcaps/tap-l2-supervisory.pcap" \
  'host 192.168.20.20 and (host 192.168.10.10 or host 192.168.10.11 or host 192.168.10.12) and (tcp port 502 or tcp port 20000 or tcp port 44818)'
```

```bash
sudo tcpdump -ni enp0s10 -s 0 -w "$HOME/pcaps/tap-l1-field.pcap" \
  'host 192.168.20.20 and (host 192.168.10.10 or host 192.168.10.11 or host 192.168.10.12) and (tcp port 502 or tcp port 20000 or tcp port 44818)'
```

Stop each capture with Ctrl+C after the reads. A non-empty PCAP on VM 4 but no matching packets on VM 2 means the capture path is not receiving the traffic; it is not evidence that the protocol client failed. VirtualBox Internal Networks and promiscuous mode alone do not guarantee port mirroring. To observe routed unicast on both sides, the L1 and L2 TAP/mirror outputs must actually be connected to the sensor capture NICs, or a supported virtual-switch/gateway mirror must be configured. Do not bridge the OT networks or change firewall policy just to make a capture appear.

**6. Analyze the PCAPs with tshark and Scapy**

Run analysis on the VM where the capture file is saved. The following first commands analyze the VM 4 capture at `~/pcaps/supervisory-cip.pcap`.

**Run on VM 4 — OT-Supervisory:** install tshark if needed and inspect CIP packets:

```bash
sudo apt install -y tshark
tshark -r "$HOME/pcaps/supervisory-cip.pcap" -Y 'tcp.port == 44818' -V
```

Wireshark/tshark dissectors decode application details only when supported by the installed version and when the packets are recognized on the selected ports. Check TCP endpoints, request/response direction, retransmissions, and timing even when a protocol dissector is unavailable. Do not interpret encrypted or unsupported payloads as decoded protocol operations.

**Run on VM 4 — OT-Supervisory:** summarize the saved CIP packet endpoints with Scapy. The `~/ot-tools` environment from section 7.3 includes Scapy; if it is missing, install Scapy there with `~/ot-tools/bin/python -m pip install scapy`.

```bash
PCAP="$HOME/pcaps/supervisory-cip.pcap" ~/ot-tools/bin/python - <<'PY'
import os
from scapy.all import IP, TCP, rdpcap

ports = {44818}
packets = rdpcap(os.environ["PCAP"])
print(f"Packets read: {len(packets)}")
for packet in packets:
    if IP in packet and TCP in packet:
        tcp = packet[TCP]
        if tcp.sport in ports or tcp.dport in ports:
            print(
                f"{packet.time} {packet[IP].src}:{tcp.sport} -> "
                f"{packet[IP].dst}:{tcp.dport} flags={tcp.flags} bytes={len(packet)}"
            )
PY
```

This is a packet/flow summary, not a complete Modbus, DNP3, or CIP semantic decoder. Use the relevant protocol client output and supported Wireshark dissector for application-level interpretation.

**7. Use Zeek and Suricata on VM 2**

**Run on VM 2 — OT-Sensor-Node:** while generating a read from VM 4, follow Zeek connection logs for both capture interfaces:

```bash
sudo tail -F /var/log/zeek/enp0s9/conn.log /var/log/zeek/enp0s10/conn.log
```

Zeek connection records are useful for confirming observed endpoints, ports, and connection state. Protocol-specific logs appear only when that analyzer is available, enabled, and the traffic reaches that interface.

**Run on VM 2 — OT-Sensor-Node:** analyze the saved L1 capture offline from a separate output directory:

```bash
mkdir -p ~/pcaps/zeek-l1
cd ~/pcaps/zeek-l1
/opt/zeek/bin/zeek -r "$HOME/pcaps/tap-l1-field.pcap" local
ls -l
```

Repeat with `tap-l2-supervisory.pcap` and a different output directory on VM 2. Review `conn.log` first; do not assume a `modbus.log` or `dnp3.log` exists unless the corresponding Zeek analyzer is installed and enabled.

**Run on VM 2 — OT-Sensor-Node:** replay the saved L1 capture through Suricata into a separate output directory. This does not replace or restart the live Suricata service.

```bash
mkdir -p ~/pcaps/suricata-l1
sudo suricata -r "$HOME/pcaps/tap-l1-field.pcap" \
  -c /etc/suricata/suricata.yaml -l "$HOME/pcaps/suricata-l1"
sudo jq -c 'select(.event_type == "flow" or .event_type == "alert")' \
  "$HOME/pcaps/suricata-l1/eve.json" | tail -n 50
```

Repeat with `tap-l2-supervisory.pcap` and a separate output directory on VM 2. No alert is expected unless an enabled rule matches the replayed traffic.

**Run on VM 2 — OT-Sensor-Node:** inspect live Suricata EVE records while the client is running on VM 4:

```bash
sudo jq -c 'select(.event_type == "flow" and (.dest_port == 502 or .dest_port == 20000 or .dest_port == 44818)) | {timestamp,src_ip,src_port,dest_ip,dest_port,proto,app_proto}' \
  /var/log/suricata/eve.json | tail -n 50
sudo jq -c 'select(.event_type == "alert" and (.dest_port == 502 or .dest_port == 20000 or .dest_port == 44818))' \
  /var/log/suricata/eve.json | tail -n 50
```

These queries require the Suricata EVE `flow` and `alert` event types to be enabled and `jq` installed. No matching alert does not mean no packets were captured: verify the TAP PCAP, EVE flow records, enabled rules, and Suricata's application-protocol support separately. Keep the saved PCAP and client output together with timestamps when documenting a test.

### 9.5 Detection pipeline

VM 2 captures authorized Level 2-to-Level 1 traffic using Zeek and Suricata; a correlator normalizes events to JSON; its Wazuh Agent sends logs to the Manager on VM 1; analysts review alerts in Wazuh Dashboard. Map detections to MITRE ATT&CK for ICS only after verifying the underlying event and rule behavior. Do not treat a configured diagram or an installed parser as evidence of actual packet visibility.

### 9.6 End-to-end benign Suricata alert in Wazuh

This exercise generates one clearly labeled **lab test alert** when FUXA makes an ordinary, read-only Modbus TCP connection. It is a visibility/integration test, not a malicious-traffic signature or evidence of an attack. Keep the lab isolated, take snapshots before changing rules, and use only the simulator. The Suricata rule matches a TCP session to the simulator's Modbus port; it does not inspect or validate the Modbus function or payload.

The event path is: **VM 4 FUXA read → VM 3 routes the permitted flow → VM 2 Suricata captures it and writes EVE JSON → the VM 2 Wazuh Agent forwards EVE → VM 1 Manager applies a local rule → VM 1 Indexer and Dashboard show the alert.** VM 5 is the simulated Modbus target. No Wazuh Agent is required on VM 5 for this network-detection exercise.

**Prepare and verify the lab**

1. Start VMs in the order in section 9.1. On VM 1, verify the Dashboard, Manager, and Indexer services are healthy. On VM 2, verify Suricata, the Wazuh Agent, and the intended capture NICs. On VM 3, verify the four zone interfaces and that firewall policy permits only the lab client `192.168.20.20` to reach the Modbus simulator `192.168.10.10` on TCP/502. Do not add an any-to-any rule.
2. On VM 5, start the Modbus simulator as described in section 8.3. Verify it listens on `192.168.10.10:502` and the return route to VM 4 uses `192.168.10.1` on the Field interface.
3. On VM 4, open the FUXA editor at `http://192.168.20.20:1881/editor` and follow the UI workflow in section 7.2. Use the existing healthy `OpenPLC-FieldSim` connection if present; do not create a duplicate. Confirm a **read-only** tag using the simulator's actual register map is updating, then show it on a saved screen in **Runtime/Play**. Do not enable writes.

**Configure Suricata and forward its EVE alerts**

On VM 2, first confirm the capture interface by MAC mapping and verify packet visibility during a FUXA read. Replace `<field-capture-interface>` with the VM's actual interface for `vSwitch_L1_Field`; do not assume the example NIC name:

```bash
ip -br link
sudo tcpdump -ni <field-capture-interface> 'host 192.168.20.20 and host 192.168.10.10 and tcp port 502'
```

While that capture runs, let FUXA poll for several seconds, then stop tcpdump with Ctrl+C. Proceed only if packets for this flow are visible. VirtualBox Internal Networks are not SPAN ports; if packets are absent, resolve the capture topology as described in section 5.5 before diagnosing the alert pipeline.

FUXA does **not** create or generate Suricata rules. It generates ordinary Modbus polling traffic; the test signature configured below on VM 2 detects that traffic and produces a Suricata EVE alert. The matching Wazuh rule on VM 1 turns the forwarded event into a Dashboard alert. Configure those two rules before demonstrating the FUXA read.

Back up the active Suricata rules file, add a rate-limited rule, validate the config, and restart Suricata. The lab setup uses `/var/lib/suricata/rules/suricata.rules`; confirm this file is listed under `rule-files` in `/etc/suricata/suricata.yaml` before adding the rule:

```bash
sudo grep -n -A12 'rule-files:' /etc/suricata/suricata.yaml
sudo cp -a /var/lib/suricata/rules/suricata.rules \
  /var/lib/suricata/rules/suricata.rules.pre-lab-alert
echo 'alert tcp any any -> 192.168.10.10 502 (msg:"OT-LAB Modbus TCP session observed"; flow:to_server,established; threshold:type limit, track by_src, count 1, seconds 60; sid:1000501; rev:1;)' \
  | sudo tee -a /var/lib/suricata/rules/suricata.rules
sudo suricata -T -c /etc/suricata/suricata.yaml
sudo systemctl restart suricata.service
sudo systemctl is-active suricata.service
```

If the active rules path differs, add the same rule to the file actually loaded by Suricata instead. Do not overwrite the rules file. The `threshold` limits this test signature to one alert per source per 60 seconds. Confirm the Suricata Agent can read EVE and add this `localfile` block once inside the existing `<ossec_config>` element in `/var/ossec/etc/ossec.conf` on VM 2:

```xml
<localfile>
  <location>/var/log/suricata/eve.json</location>
  <log_format>json</log_format>
</localfile>
```

Ensure the Wazuh Agent can traverse `/var/log/suricata` and read `eve.json` without making the log world-readable. If permissions prevent access, grant the Agent's service account narrowly scoped read/traverse access and preserve it for rotated EVE files. Restart and verify the Agent:

```bash
sudo systemctl restart wazuh-agent
sudo systemctl is-active wazuh-agent
sudo tail -n 30 /var/ossec/logs/ossec.log
```

**Add the Wazuh alert rule**

On VM 1, check that custom rule ID `100501` is unused, then back up `/var/ossec/etc/rules/local_rules.xml`. Add this group alongside existing groups in that file; do not replace existing local rules:

```xml
<group name="local,suricata,">
  <rule id="100501" level="7">
    <decoded_as>json</decoded_as>
    <field name="event_type">^alert$</field>
    <field name="alert.signature">^OT-LAB Modbus TCP session observed$</field>
    <description>OT lab test: Suricata observed a Modbus TCP session from FUXA.</description>
    <group>suricata,ot_lab,</group>
  </rule>
</group>
```

Validate and restart the Manager:

```bash
sudo grep -R 'id="100501"' /var/ossec/etc/rules
sudo /var/ossec/bin/wazuh-analysisd -t
sudo systemctl restart wazuh-manager
sudo systemctl is-active wazuh-manager
```

If the ID check finds an existing rule, choose an unused ID in Wazuh's custom range and use that same ID throughout this exercise. Verify the VM 2 Agent is `Active` on VM 1 before testing:

```bash
sudo /var/ossec/bin/agent_control -l
```

**Generate and verify the alert**

On VM 2, follow the EVE log while FUXA continues read-only polling. If Suricata or the Agent was restarted, trigger a new FUXA read after it is active. If FUXA has kept an existing TCP session open, disable then re-enable the `OpenPLC-FieldSim` connection in **Connections settings** (or restart the FUXA polling connection) to create a fresh session; do not add another connection:

```bash
sudo jq -c 'select(.event_type == "alert" and .alert.signature == "OT-LAB Modbus TCP session observed")' \
  /var/log/suricata/eve.json | tail
```

The JSON event should show the expected signature, source `192.168.20.20`, destination `192.168.10.10`, and destination port `502`. In the Wazuh Dashboard on VM 1, open **Threat Hunting / Security events**, set the time range to the last 15 minutes, and filter for `rule.id:100501`. Confirm the event description and endpoint identify the intended lab test. Dashboard menu names can differ slightly by Wazuh release.

If the EVE event exists but the dashboard alert does not, check in order: VM 2 Agent is active; the Agent can read the EVE file and its logcollector has no errors; VM 1 Manager rule validation passed and the Manager restarted; the JSON field names/signature exactly match the rule; and the Dashboard time range includes the test. A Suricata EVE event alone proves detection, not that Wazuh created an alert.

**Remove the temporary test signature**

When the demonstration is complete, remove only the temporary test rule from the active Suricata rules file, validate, and restart Suricata. Remove the matching custom Wazuh rule from `local_rules.xml`, validate, and restart the Manager. Keep or remove the EVE `localfile` block according to whether ongoing Suricata alert monitoring is wanted. Do not restore an old full rules backup if rules have changed since it was made.

### 9.7 Vulnerability inhouse reproduction

This exercise models an unauthorized control action using **only the Modbus simulator on VM 5**. It sends one Modbus function 06 (write single holding register) request from VM 4, confirms the changed test value, and restores the original value. Do not run these commands against a real PLC, production network, or any device you do not own and explicitly control. Take a VM 5 snapshot first.

Modbus TCP in this lab has no user authentication. For this exercise, “unauthorized” means a write that is outside the lab's intended read-only workflow, not a bypass of an authentication mechanism. A successful write proves that the current network and simulator configuration permits it; it does not prove a specific product vulnerability. Keep the exercise isolated and do not add a broad firewall rule to make it work.

**What about Stuxnet?**

Do not install, execute, or fetch Stuxnet or other malware samples for this exercise. Stuxnet was a targeted worm that combined propagation and Windows compromise with PLC-specific manipulation and concealment. A Modbus register write is not a Stuxnet reproduction and does not reproduce its infection chain, PLC payload, or stealth. Instead, use the controlled write below as a safe behavioral analogue for the narrow network-observable idea “an engineering client changed a controller value.” Label captures and alerts as lab simulation; do not claim they are Stuxnet indicators.

**Roles of the detection components**

- **Suricata** inspects the captured stream and can alert on a Modbus function code such as FC06. An alert rule reports a match; it does not authenticate the operator or block the request. This exercise uses alert-only monitoring.
- **Zeek** records connection metadata and, when its Modbus analyzer is installed and enabled, Modbus transaction details. Its connection log helps establish who talked to whom, when, and with what connection result. Protocol logs can add transaction/function context, but field names and availability depend on the installed Zeek/analyzer version.
- **The Go correlator** joins an existing Suricata EVE `alert` to a Zeek JSON `conn.log` record using the bidirectional 5-tuple and 10-second timestamp window. It adds flow context; it does not detect writes, determine authorization, or create the Suricata alert. It emits nothing if either input is absent, the tuple differs, or timestamps fall outside the window. It starts reading at the current end of each input file, so start it before generating the test.
- **Wazuh** can ingest the correlated JSONL or Suricata EVE data. Ingestion alone is not an alert: a Wazuh rule is needed if the event should appear as a Wazuh alert.

The useful behavioral baseline is not just “port 502 was used.” Compare a known read with the test write, then look for unexpected write function codes, unexpected client addresses, disallowed register ranges, changes outside an approved window, repeated writes, and the simulator's response. Source address alone is not identity, and a packet signature cannot decide whether a change was authorized; that requires an explicit lab policy and supporting context.

**1. Prepare and capture**

Start the gateway, sensor, Field-Sim, and Supervisory VMs as described in section 9.1. On VM 5 confirm the simulator is listening at `192.168.10.10:502`. On VM 2 confirm both sensor tools are active and that the capture interface actually sees VM 4-to-VM 5 traffic. Start the correlator before the test and verify its service is active. If Zeek's Modbus analyzer is not enabled, you can still use `conn.log` for flow correlation, but do not expect Modbus transaction logs.

On VM 2, replace `<field-capture-interface>` with the verified Level 1 capture interface and start a fresh capture:

```bash
mkdir -p ~/pcaps
sudo tcpdump -ni <field-capture-interface> -s 0 \
  -w "$HOME/pcaps/modbus-single-write.pcap" \
  'host 192.168.20.20 and host 192.168.10.10 and tcp port 502'
```

Keep this running while performing the next steps. In another VM 2 terminal, follow the Suricata and Zeek records:

```bash
sudo tail -F /var/log/suricata/eve.json \
  /var/log/zeek/enp0s10/conn.log
```

Replace `enp0s10` if MAC mapping shows a different Field capture interface. If the Zeek Modbus analyzer is active, also follow its `modbus.log` in the relevant per-interface log directory. Stop the capture with Ctrl+C after the write and restore steps.

**2. Record a baseline and make one reversible write**

Run these commands on **VM 4 — OT-Supervisory**. First read one holding register; the verified simulator returns `100` for reference 1 (zero-based datastore offset 0). Confirm the installed `mbpoll --help` supports the shown write syntax before proceeding.

```bash
mbpoll -m tcp -a 1 -t 4 -r 1 -c 1 -1 192.168.10.10
```

This is a one-shot, read-only holding-register query: `-m tcp` selects Modbus TCP, `-a 1` selects unit ID 1, `-t 4` selects holding registers, `-r 1` starts at reference 1, `-c 1` reads one register, and `-1` exits after one query.

Write the single test value `321` to that same register. This should produce one function 06 request; do not use a range or a write loop:

```bash
mbpoll -m tcp -a 1 -r 1 -t 4 -1 192.168.10.10 321
```

Read it back and confirm the simulator now reports `321`:

```bash
mbpoll -m tcp -a 1 -t 4 -r 1 -c 1 -1 192.168.10.10
```

Restore the original test value `100`, then read it back again. If a command's output does not clearly indicate a single-register write or the target address is not exactly `192.168.10.10`, stop rather than adapting the command against another target.

```bash
mbpoll -m tcp -a 1 -r 1 -t 4 -1 192.168.10.10 100
mbpoll -m tcp -a 1 -t 4 -r 1 -c 1 -1 192.168.10.10
```

The expected sequence is `100` baseline, `321` after the test write, and `100` after restoration. If the simulator does not support writes, do not change its implementation or move this test to a real device; use the captured benign read as the baseline and document that write testing is unavailable.

**3. Add a narrow Suricata test signature**

On VM 2, verify that the active Suricata configuration loads the rules file and has Modbus application-layer parsing enabled. Back up the file before adding this lab-only rule. It matches FC06 requests from the single lab client to the simulator; it is an alert, not a blocking rule.

```bash
sudo grep -n -A12 'rule-files:' /etc/suricata/suricata.yaml
sudo grep -n -A12 -i 'modbus:' /etc/suricata/suricata.yaml
sudo cp -a /var/lib/suricata/rules/suricata.rules \
  /var/lib/suricata/rules/suricata.rules.pre-modbus-write
echo 'alert modbus 192.168.20.20 any -> 192.168.10.10 502 (msg:"OT-LAB Modbus FC06 single-register write"; flow:established,to_server; modbus:function 6; sid:1000502; rev:1;)' \
  | sudo tee -a /var/lib/suricata/rules/suricata.rules
sudo suricata -T -c /etc/suricata/suricata.yaml
sudo systemctl restart suricata.service
sudo systemctl is-active suricata.service
```

If the installed Suricata build rejects the `modbus` protocol or `modbus:function` keyword, do not silently replace this with a broad TCP/502 alert and call it a write detection. Check the installed version's rule keyword support and Modbus configuration, then validate again with `suricata -T`. A generic port rule only detects a connection, not a write function.

To test the signature against the saved PCAP without transmitting packets to the simulator or live network, run Suricata offline in a separate output directory:

```bash
sudo mkdir -p /tmp/suricata-pcap-test
sudo suricata -c /etc/suricata/suricata.yaml \
  -r "$HOME/pcaps/modbus-single-write.pcap" \
  -l /tmp/suricata-pcap-test
sudo jq -c 'select(.event_type == "alert" and .alert.signature == "OT-LAB Modbus FC06 single-register write")' \
  /tmp/suricata-pcap-test/eve.json
```

An alert confirms that the saved traffic matched the signature; offline analysis does not repeat the Modbus write. The capture must include the TCP handshake for `flow:established` and the matching FC06 request from `192.168.20.20` to `192.168.10.10:502`. If no alert appears, confirm the PCAP path and inspect its Modbus packets before testing against live traffic.

Repeat the one-write-and-restore sequence after the rule is active. On VM 2, verify the EVE event's signature, source, destination, destination port, and timestamp:

```bash
sudo jq -c 'select(.event_type == "alert" and .alert.signature == "OT-LAB Modbus FC06 single-register write")' \
  /var/log/suricata/eve.json | tail
```

Inspect the saved PCAP as well as the alert. For example, on VM 2:

```bash
tshark -r "$HOME/pcaps/modbus-single-write.pcap" -Y 'modbus' -V
```

If the installed tshark does not decode Modbus automatically, select the supported Modbus dissector or inspect TCP/502 packets and compare with the client output. A PCAP confirms what crossed the capture point; it does not by itself establish authorization or malicious intent.

**4. Verify Zeek and correlator evidence**

On VM 2, check that Zeek recorded the same connection in JSON `conn.log`. If the Modbus analyzer is enabled, inspect `modbus.log` for the transaction and function code; do not assume that log exists just because Zeek is running. Correlator records should appear only when its Suricata alert and Zeek connection match within the configured 10-second window:

```bash
sudo jq -c 'select(.id != null and .proto == "tcp" and (.id.resp_p == 502 or .id.orig_p == 502))' \
  /var/log/zeek/enp0s10/conn.log | tail
sudo tail -n 20 /var/log/ot-correlator/correlated.jsonl
sudo journalctl -u ot-correlator -n 30 --no-pager
```

Replace `enp0s10` with the actual Field capture instance directory. If the correlator journal reports `unsupported timestamp` for Suricata timestamps ending in an offset such as `+0000`, update and rebuild the correlator from the companion source as described in section 5.3, then restart its service. Restarting begins reading the input logs at their current ends; it does not replay previously skipped alerts, so generate a new authorized test event after the update. A missing correlation is not proof that the write did not happen: first compare the EVE alert and Zeek connection timestamps and both directions of the tuple, confirm both logs describe the same observed flow within 10 seconds, and check correlator logs. The current correlator does not copy Zeek Modbus transaction logs into its output.

**5. Record results and clean up**

Record the test date, VM snapshots, client/source and simulator/destination, register reference, before/write/restore values, capture filename, Suricata alert, Zeek connection/Modbus records, and correlator output. This gives you a labeled baseline for later tuning without mislabeling a simulated write as Stuxnet.

After saving evidence, remove only the temporary SID `1000502` rule from the active Suricata rules file, validate the configuration, and restart Suricata. Do not restore an old whole-file backup if other rule changes were made. Remove any temporary Wazuh rule created for this event after validating and restarting the Manager. Keep the PCAP only as long as needed for the lab and protect it as operational evidence.

## 10. Troubleshooting

Troubleshoot in this order: **link/adapter → address → route → firewall/state → target listener → application protocol → telemetry**. Change one variable at a time and capture before/after evidence.

### 10.1 No address or wrong subnet

**Purpose:** Check link, address, route, and neighbor state from the Linux VM being diagnosed.

```bash
ip -br link
ip -br -4 address
ip route
ip neigh
```

Check VirtualBox adapter enabled, exact Internal Network name, Cable Connected, and the correct DHCP reservation/MAC. On Field-Sim, use `sudo /usr/sbin/ifup enp0s8` if bringing up its ifupdown-managed OT NIC. Do not install Netplan or NetworkManager to fix an interface-name/path issue.

### 10.2 SSH times out but firewall log says pass

**Purpose:** See which interface and gateway Linux will use to reply to a client.

```bash
ip route get 192.168.20.20
```

On Field-Sim, the result must use `via 192.168.10.1 dev enp0s8`. A route via `10.0.2.2 dev enp0s3` is asymmetric for this inter-zone connection. The narrow route fix is documented in section 8.1.

**Purpose:** Capture only the SSH flow on the Field-Sim OT interface during one connection attempt.

```bash
sudo tcpdump -ni enp0s8 'host 192.168.20.20 and tcp port 22'
```

Interpret results: no SYN means troubleshoot OPNsense route/policy; SYN with no SYN-ACK/RST means check the guest route, guest firewall, and `sshd`; SYN/SYN-ACK with no completed handshake means investigate return routing/state. A pass log does not prove a complete handshake. Check the listener:

**Purpose:** Confirm sshd has a TCP/22 listener and inspect its service logs.

```bash
sudo ss -lntp | grep ':22'
sudo systemctl status --no-pager ssh
sudo journalctl -u ssh -n 50 --no-pager
```

### 10.3 TCP timeout vs connection refused

- **Timeout:** Check VM power/link, route, OPNsense rule/state, target return route, and packet capture.
- **Connection refused:** Destination is reachable, but no service is listening on that address/port or a host policy actively rejected it.
- **TCP succeeds but protocol read fails:** Verify simulator logs, device/unit ID, protocol service configuration, and exact client request.

**Purpose:** Check service listeners on the target VM.

```bash
sudo ss -lntp
```

### 10.4 Sensor sees no traffic

**Purpose:** Identify available VM 2 interfaces and capture a narrow test flow on the suspected capture NIC.

```bash
ip -br link
sudo tcpdump -ni <capture-interface> 'host 192.168.20.20 and tcp'
```

Verify both Internal Network names and promiscuous mode, then verify capture during a new connection. VirtualBox does not guarantee SPAN. If packets are absent, use a mirror-capable switch/virtual network or a supported inline/passive design.

### 10.5 DNP3 listener missing

**Purpose:** Check the DNP3 toolchain and tmux when the binary has not yet been built.

```bash
rustc --version
cargo --version
tmux -V
```

Use Rust >= 1.85 and a current stable Cargo; if needed, install stable with rustup rather than relying on an older distro Cargo. Install tmux with `sudo apt install tmux`. Build from `~/src/dnp3` while DNS/network access is available, then run `~/init` as `ot-sim` (not `sudo bash init`). The script checks for an existing listener and reports its tmux output if startup fails. Check the port with `ss -lnt | grep 20000`.

### 10.6 DNS/package downloads fail

Determine whether failure is DNS, route, or firewall before changing DNS or adding broad rules.

**Purpose:** Check resolver settings, a DNS lookup, and the selected route.

```bash
resolvectl status
getent hosts deb.debian.org
ip route
```

On OPNsense verify WAN, Unbound/Dnsmasq roles, DHCP-advertised DNS, outbound NAT, and narrow DNS plus HTTP/HTTPS rules. A DNS lookup failure occurs before testing HTTPS connectivity. Retain NAT temporarily if the approved routed update path is not ready.

### 10.7 Netplan changes revert or disconnect

Use the VirtualBox console, not SSH, while applying guest network changes. Check `/etc/netplan/` for multiple definitions and inspect cloud-init status before disabling cloud-init network management. Back up active configuration first. Apply with `netplan generate`, then `netplan try`, and confirm only after testing the expected routes.

### 10.8 Service fails to start

**Purpose:** Show service status and recent logs for a systemd-managed simulator.

```bash
sudo systemctl status --no-pager <service-name>
sudo journalctl -u <service-name> -n 100 --no-pager
```

Check the executable/venv path, ownership, port conflicts, bind address existence, and syntax. Do not hide errors with broad shell redirects or run a service as root as a shortcut.

## 11. Reset, snapshots, and completion

### 11.1 Snapshot checkpoints

- **Network baseline:** After OS, addresses, DHCP, OPNsense routes, and SSH are verified; before simulator installation.
- **Simulator baseline:** After listeners, protocol-level reads, and sensor visibility are verified; before custom PLC logic or adversarial exercises.
- Snapshot powered-off VMs where practical. Keep a separate secure backup of credentials and configuration. Snapshots are not a substitute for backups.

### 11.2 Completion checklist

- [ ] Four isolated VirtualBox Internal Networks exist with exact names; no OT interface is bridged.
- [ ] OPNsense has correct interface assignments, addresses, DHCP reservations, and scoped stateful rules.
- [ ] VM 1 Wazuh dashboard loads and credentials are secured.
- [ ] VM 2 packet visibility is proven and Zeek/Suricata/Wazuh Agent produce useful records.
- [ ] VM 4 has correct `.20` primary and `.50` alias on its Level 2 NIC; FUXA reaches the simulator.
- [ ] VM 5 has the `.20` return route persistently configured and reboot-verified.
- [ ] Modbus, DNP3, and CIP listeners bind to `.10:502`, `.11:20000`, and `.12:44818`, respectively.
- [ ] Protocol-level reads succeed from the intended client and telemetry is visible.
- [ ] Baseline snapshots and configuration/credential backups are protected.

## 12. References

- [Wazuh Quickstart](https://documentation.wazuh.com/current/quickstart.html)
- [OPNsense Virtual Machine Guide](https://docs.opnsense.org/manual/virtuals.html)
- [Pymodbus Server Documentation](https://pymodbus.readthedocs.io/en/latest/source/server.html)
- [Pymodbus Examples](https://pymodbus.readthedocs.io/en/latest/source/examples.html)
- [Step Function I/O DNP3](https://github.com/stepfunc/dnp3) — review its current non-commercial/non-production license before use.
- [cpppo on PyPI](https://pypi.org/project/cpppo/) and [cpppo source](https://github.com/pjkundert/cpppo)
- [FUXA](https://github.com/frangoteam/FUXA)
- [MITRE ATT&CK for ICS](https://attack.mitre.org/matrices/ics/)
