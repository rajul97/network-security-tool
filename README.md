# Network Security Tool

**A command-line wrapper around Nmap and TShark for quick network assessments: service and OS discovery on a target, plus timed packet capture saved as a PCAP.**

![Python](https://img.shields.io/badge/Python-3.8+-3776AB?style=flat-square&logo=python&logoColor=white)
![Nmap](https://img.shields.io/badge/Nmap-scanning-0E83CD?style=flat-square)
![Wireshark](https://img.shields.io/badge/TShark-capture-1679A7?style=flat-square&logo=wireshark&logoColor=white)

---

## Features

| Option | What happens | Output |
|---|---|---|
| `--scan <target>` | `nmap -sV -O` (service versions + OS fingerprint) | Printed and saved to `nmap_scan_<target>.txt` |
| `--capture <iface>` | `tshark -i <iface> -a duration:N` | `traffic_capture_<timestamp>.pcap`, ready for Wireshark |
| `--duration N` | Capture length in seconds | Default 60 |

Both can run in one command, so you get a scan report and the traffic it generated side by side.

## Requirements

- Python 3.8+ (standard library only)
- [Nmap](https://nmap.org/download.html) and [Wireshark/TShark](https://www.wireshark.org/download.html) on your `PATH`
- Root / Administrator rights (OS detection and packet capture need them)

## Usage

```bash
git clone https://github.com/rajul97/network-security-tool.git
cd network-security-tool

sudo python network_security_tool.py --scan 192.168.56.104
sudo python network_security_tool.py --capture eth0 --duration 30
sudo python network_security_tool.py --scan 192.168.56.104 --capture eth0 --duration 120
```

Find interface names with `tshark -D`.

## Example workflow

1. Start a 2-minute capture on the lab interface and scan a Metasploitable VM in the same command.
2. Open the PCAP in Wireshark and filter `tcp.flags.syn==1 && tcp.flags.ack==0` to see the scan from the network's point of view.
3. Compare open ports in the Nmap report with what the capture shows.

## Roadmap

- [ ] Parse Nmap XML (`-oX`) into a summary table of risky services
- [ ] Optional NSE `vuln` scripts
- [ ] Input validation for targets and interfaces

## Ethical use

Scan and capture only on systems and networks you own or have written permission to test.

---

**[Rajul Gupta](https://github.com/rajul97)** · SOC Analyst · London
