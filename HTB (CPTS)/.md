# NMAP

## NMAP Basic Scan

```bash
nmap ${TARGET_IP} -options
TARGET_IP: TARGET_IP, TARGET_SUBNET
options: -p-, -sn, -Pn, -sV, -sC, --script, -D RND, -T, -sU, -sA, -sS, --open, -oN, -oG, -oX, -oA ...
```

Tool for enumerating ports and/or services in a machine or subnet.

Remember:

NMAP sends packets to the target and analyses the responses to determine which ports are open, closed or filtered, and what services are running on them.

---

## NMAP Host Discovery

```bash
sudo nmap -sn ${TARGET}
TARGET: TARGET_IP, TARGET_SUBNET (e.g. 10.10.10.0/24)
```

Performs host discovery **without port scanning** — just checks which hosts are alive.

Remember:

- **ICMP (Layer 3):** Used when hosts are on different networks. Sends echo requests to check if a host is reachable.
- **ARP (Layer 2):** Used on the same LAN. Maps IP → MAC address. More reliable on local networks.

```bash
# ARP ping (same network)
sudo nmap -sn -PR ${TARGET_SUBNET}

# ICMP ping (outside network)
sudo nmap -sn -PE ${TARGET}
```

Determining OS based on TTL (via `--packet-trace`):

- `TTL = 128` → Windows
- `TTL = 64` → Linux

---

## NMAP Port Scanning

```bash
nmap ${TARGET_IP} -p- -sS -sV -sC --open -oG scan.gnmap
TARGET_IP: TARGET_IP, TARGET_SUBNET
```

Full port scan with version detection and default scripts, saving results in a grepable format.

Remember:

Port states NMAP may return:

- **open** — service is actively accepting connections
- **closed** — port is accessible but no service is running
- **filtered** — firewall or filter is blocking the probe

---

## NMAP TCP SYN Scan

```bash
sudo nmap -sS ${TARGET_IP}
```

Sends a TCP SYN packet and waits for a response — **does NOT complete the handshake**, making it stealthier.

Remember:

- SYN + ACK response → port is **open**
- RST response → port is **closed**
- No response / ICMP error → port is **filtered**

---

## NMAP TCP ACK Scan

```bash
sudo nmap -sA ${TARGET_IP}
```

Used to **map firewall rules** rather than detect open ports. Useful to determine if ports are filtered or unfiltered.

---

## NMAP UDP Scan

```bash
sudo nmap -sU ${TARGET_IP}
```

Scans for open UDP ports. Slower than TCP scans since UDP is connectionless and NMAP must rely on ICMP error responses or service replies.

Remember:

- No response → port may be **open or filtered**
- ICMP type 3 error → port is **closed**

---

## NMAP Version & Script Scan

```bash
nmap -sV -sC -p- ${TARGET_IP}
options:
-sV: version detection (service/version info)
-sC: runs default NSE scripts for more detailed info
-p-: scans all 65535 ports
```

Gets detailed version information about services running on open ports and runs default scripts against them.

Remember:

Knowing the service version is critical — you can search for CVEs or public exploits based on the version found (e.g. `OpenSSH 7.2` → searchsploit, Google, NVD).

---

## NMAP Scripting Engine (NSE)

```bash
sudo nmap ${TARGET_IP} --script SCRIPT
SCRIPT: http*, smb*, impi*, etc
NAME: smb-os-discovery, ftp-anon, rdp-vuln-ms12-020 ...
```

NSE allows running scripts against targets for deeper enumeration, vulnerability detection or brute-force.

Remember:

All available scripts are located at `/usr/share/nmap/scripts`. You can filter them with:

```bash
ls /usr/share/nmap/scripts | grep ${SERVICE}
```

---

## NMAP Evasion & Performance

```bash
nmap ${TARGET_IP} -options

-D RND:5
-T0 to -T5
--packet-trace
```

Used to evade Firewalls and IDS/IPS systems or to adjust scan speed

Remember:

- `T5` is very noisy and may trigger IDS alerts
- `D RND:5` makes it harder for the target to identify the real source of the scan
- `Pn` is useful when the host blocks ICMP but still has open ports

---

## NMAP Output Formats

```bash
nmap ${TARGET_IP} -oN output.txt   # Normal
nmap ${TARGET_IP} -oG output.gnmap # Grepable
nmap ${TARGET_IP} -oX output.xml   # XML
nmap ${TARGET_IP} -oA output       # All formats at once
```

Saving scan results avoids re-running scans and reduces noise on the network.

---

## NMAP + tcpdump (Packet Analysis)

```bash
nc ${TARGET_IP} 25 && tcpdump -i eth0 port 25
```

Combines NMAP/netcat with tcpdump to capture and analyse packets in real time when interacting with a service.

Remember:

Useful to inspect raw traffic when establishing a connection — may reveal banner information or interesting protocol details.
