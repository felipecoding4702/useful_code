# CS176A — Computer Networking: A Cybersecurity Engineer's Reference
> **Source:** Kurose & Ross, *Computer Networking: A Top-Down Approach*, 8th Edition  
> **Focus:** Protocols, attack surfaces, and security mechanisms relevant to cybersecurity engineering

---

## Table of Contents

1. [Network Architecture & Protocol Layers](#1-network-architecture--protocol-layers)
2. [Networks Under Attack — Threat Model](#2-networks-under-attack--threat-model)
3. [Application Layer — HTTP](#3-application-layer--http)
4. [Application Layer — DNS](#4-application-layer--dns)
5. [Application Layer — SMTP & Email](#5-application-layer--smtp--email)
6. [Transport Layer — UDP](#6-transport-layer--udp)
7. [Transport Layer — TCP](#7-transport-layer--tcp)
8. [Network Layer — IPv4](#8-network-layer--ipv4)
9. [Network Layer — NAT](#9-network-layer--nat)
10. [Network Layer — IPv6](#10-network-layer--ipv6)
11. [Network Layer — ICMP](#11-network-layer--icmp)
12. [Network Layer — Routing (BGP & OSPF)](#12-network-layer--routing-bgp--ospf)
13. [Link Layer — ARP & MAC Addressing](#13-link-layer--arp--mac-addressing)
14. [Link Layer — Ethernet & Switches](#14-link-layer--ethernet--switches)
15. [Link Layer — VLANs](#15-link-layer--vlans)
16. [Security — Cryptography Fundamentals](#16-security--cryptography-fundamentals)
17. [Security — Message Integrity & Digital Signatures](#17-security--message-integrity--digital-signatures)
18. [Security — End-Point Authentication](#18-security--end-point-authentication)
19. [Security — TLS (Transport Layer Security)](#19-security--tls-transport-layer-security)
20. [Security — IPsec & VPNs](#20-security--ipsec--vpns)
21. [Security — Wireless & Cellular Security](#21-security--wireless--cellular-security)
22. [Security — Firewalls](#22-security--firewalls)
23. [Security — Intrusion Detection Systems (IDS)](#23-security--intrusion-detection-systems-ids)
24. [Quick Reference: Ports & Protocol Numbers](#24-quick-reference-ports--protocol-numbers)

---

## 1. Network Architecture & Protocol Layers

### 1.1 The Internet as a System

The Internet is a network of networks — billions of end systems (hosts) connected through packet switches (routers and link-layer switches) and communication links. Every device on the Internet must implement the **IP protocol**, which is why it's called the glue that binds the Internet together.

**Key terminology:**
- **Host / End system** — any device at the edge (laptop, phone, server, IoT device)
- **Packet switch** — forwards packets; two types:
  - **Router** — used in the network core; operates at layers 1–3
  - **Link-layer switch** — used in access networks; operates at layers 1–2 only
- **ISP** — Internet Service Provider; organized in a hierarchy (access → regional → tier-1)
- **IXP (Internet Exchange Point)** — physical facility where multiple ISPs peer; ~600 worldwide
- **Protocol** — defines the **format and order of messages** exchanged between communicating entities, and the **actions taken** on transmission/receipt

**Internet standards** are defined by the IETF as **RFCs (Requests for Comments)**. ~9,000 RFCs exist defining protocols like TCP, IP, HTTP, SMTP. IEEE 802 specifies Ethernet and WiFi.

### 1.2 The Five-Layer TCP/IP Model

The Internet uses a **5-layer protocol stack**. Each layer provides services to the layer above and uses services from the layer below.

| Layer | Number | PDU Name | Protocols | Implemented In |
|-------|--------|----------|-----------|----------------|
| Application | 5 | **Message** | HTTP, DNS, SMTP, FTP, SSH | Software on end systems |
| Transport | 4 | **Segment** | TCP, UDP | Software on end systems |
| Network | 3 | **Datagram** | IP, ICMP, OSPF, BGP | Routers + end systems |
| Link | 2 | **Frame** | Ethernet, WiFi, PPP, DOCSIS | NIC hardware |
| Physical | 1 | **Bit** | (medium-dependent) | NIC hardware |

**What each layer does:**

**Application Layer** — Network applications and their protocols live here. HTTP serves Web pages. DNS translates hostnames to IPs. SMTP transfers email. All implemented purely in software on end systems.

**Transport Layer** — Transports application messages between endpoints. TCP provides reliable, ordered, connection-oriented delivery with flow and congestion control. UDP is connectionless with no guarantees — minimal overhead.

**Network Layer** — Moves packets from source to destination. The **IP protocol** defines the datagram format and governs how routers handle datagrams. Routing protocols (OSPF, BGP) populate forwarding tables. Every Internet device has a network layer — there is **exactly one IP protocol**.

**Link Layer** — Moves an IP datagram from one node to the *next* node along the route. The network layer hands a datagram down to the link layer at each hop; the link layer delivers it to the next hop, which passes it back up to the network layer. Different link-layer protocols (Ethernet, WiFi) may be used on different hops of the same end-to-end path.

**Physical Layer** — Moves individual bits across the physical medium. Protocol depends on both the link type and the transmission medium.

### 1.3 Encapsulation

At the sender, each layer wraps the PDU from the layer above with its own header (and sometimes trailer), producing a new PDU:

```
Application:  [        Message (M)        ]
Transport:    [ H_t |      Message (M)    ]   ← segment
Network:      [ H_n | H_t |   Message    ]   ← datagram
Link:         [ H_l | H_n | H_t |  Msg  ]   ← frame
Physical:     bits transmitted on wire
```

At the receiver, each layer strips its own header and passes the payload upward. **Routers** only process up to layer 3 (they strip and re-add the link header at each hop). **Link-layer switches** only process up to layer 2.

> **Security implication:** Because routers process only up to layer 3, they cannot inspect application-layer content by default — deep packet inspection (DPI) requires specialized hardware.

### 1.4 Packet Switching vs. Circuit Switching

**Packet switching** (used in the Internet): data broken into packets, each forwarded independently through the network based on destination address. No resources reserved in advance. Supports **statistical multiplexing**.

- **Store-and-forward**: a router must receive the *entire* packet before forwarding it
- **Queuing delay**: if a link is busy, packets queue in the output buffer
- **Packet loss**: if the buffer is full, the arriving packet (or a queued packet) is dropped

**Circuit switching** (used in telephone networks): a dedicated end-to-end path is reserved before communication. Resources reserved using FDM (each circuit gets a frequency band) or TDM (each circuit gets a time slot in every frame). Guarantees constant rate but wastes capacity during silent periods.

---

## 2. Networks Under Attack — Threat Model

### 2.1 The Fundamental Problem

The Internet was designed assuming "mutually trusting users attached to a transparent network" — security was not a design goal. Sending packets to any user is the **default**, and source addresses are taken at face value with no cryptographic verification.

### 2.2 Attack Categories

#### Malware & Botnets
- **Malware**: malicious software that enters via the Internet, can delete files, install spyware (stealing passwords, SSNs, keystrokes), and exfiltrate data
- **Self-replicating malware**: once it infects a host, it seeks entry into other hosts — spreads exponentially
- **Botnet**: thousands of compromised devices ("zombies") under attacker control; used for spam and DDoS attacks

#### Denial-of-Service (DoS) Attacks
Three categories:

| Type | Mechanism | Defense |
|------|-----------|---------|
| **Vulnerability attack** | Send a few crafted packets targeting a bug in app/OS → crash or stop service | Patching; input validation |
| **Bandwidth flooding** | Send volume ≈ victim's access link rate R bps → legitimate traffic can't reach server | Rate limiting; upstream scrubbing |
| **Connection flooding** | Establish many half-open or fully open TCP connections → server's state tables exhausted | SYN cookies (RFC 4987) |

**DDoS (Distributed DoS)**: Attacker controls many zombies, each sending traffic simultaneously. Aggregate rate needs to ≈ R. Harder to block because traffic comes from many legitimate-looking sources.

#### Packet Sniffing
- A **passive receiver** near a wireless transmitter captures every packet in range
- On wired broadcast media (Ethernet LAN, cable), sniffers capture broadcast traffic
- Key property: **passive** — impossible to detect by observing network behavior
- Sniffing software is freely available (e.g., Wireshark)
- Captures passwords, session tokens, private data in unencrypted protocols (HTTP, Telnet, FTP)
- **Defense**: cryptography (TLS, IPsec, SSH)

#### IP Spoofing
- IP does not verify source addresses — an attacker can craft a packet with any source IP
- Spoofed packets are forwarded normally by the Internet
- Enables: DDoS amplification (spoof victim's IP as source → reflectors flood victim), session hijacking, firewall evasion
- **Defense**: end-point authentication; ingress filtering (RFC 2827)

#### Man-in-the-Middle (MITM)
- Attacker inserts themselves between communicating parties
- Can intercept, modify, or inject messages
- Possible via: ARP spoofing, DNS cache poisoning, BGP hijacking, rogue APs
- **Defense**: TLS/certificate verification, DNSSEC, BGPsec/RPKI

---

## 3. Application Layer — HTTP

### 3.1 Overview

**HyperText Transfer Protocol (HTTP)** is the Web's application-layer protocol (RFC 1945, RFC 7230, RFC 7540). It defines how clients request and servers deliver Web objects (HTML, images, JavaScript, etc.).

Key properties:
- Runs over **TCP** (port **80** for HTTP, port **443** for HTTPS/TLS)
- **Stateless**: server maintains no state about clients between requests — cookies layer state on top
- A **URL** has two components: `hostname/path` — e.g., `http://www.example.edu/dir/page.html`

### 3.2 Persistent vs. Non-Persistent Connections

| Type | Behavior | RTT Cost |
|------|----------|----------|
| **Non-persistent (HTTP/1.0)** | One TCP connection per object | 2 RTT per object (1 for TCP handshake + 1 for request/response) |
| **Persistent (HTTP/1.1 default)** | Multiple objects over same TCP connection | 1 RTT per object after connection established |
| **Persistent + pipelining** | Multiple requests in flight without waiting for replies | < 1 RTT per object |

### 3.3 HTTP Request Format

```
GET /somedir/page.html HTTP/1.1\r\n
Host: www.someschool.edu\r\n
Connection: close\r\n
User-agent: Mozilla/5.0\r\n
Accept-language: fr\r\n
\r\n
[entity body — present for POST, PUT, etc.]
```

**Request line**: `[Method] [URL] [HTTP Version]`

#### HTTP Methods

| Method | Description | Has Body? | Security Notes |
|--------|-------------|-----------|----------------|
| `GET` | Retrieve object | No | Parameters in URL — logged in server logs, browser history, Referer header |
| `POST` | Submit form data | Yes | Body not in URL but still plaintext over HTTP |
| `HEAD` | Like GET but no body returned | No | Used for debugging/probing |
| `PUT` | Upload object to server | Yes | Potential for unauthorized file upload if misconfigured |
| `DELETE` | Delete object on server | No | Dangerous if not properly access-controlled |
| `OPTIONS` | Query supported methods | No | Can reveal server capabilities to attacker |

#### Common Request Headers

| Header | Purpose |
|--------|---------|
| `Host:` | Required. Specifies server hostname (needed for virtual hosting and proxy caches) |
| `User-Agent:` | Browser/client identifier. Used for content negotiation; also for fingerprinting |
| `Accept:` | MIME types client can handle |
| `Accept-Language:` | Content negotiation for language |
| `Connection: close` | Signals server to close TCP connection after response |
| `If-Modified-Since:` | Conditional GET — only return object if modified after this date |
| `Cookie:` | Sends stored cookie value to server |
| `Authorization:` | HTTP Basic/Bearer authentication credentials |
| `Referer:` | URL of page that triggered this request — privacy leak |

### 3.4 HTTP Response Format

```
HTTP/1.1 200 OK\r\n
Connection: close\r\n
Date: Tue, 18 Aug 2015 15:44:04 GMT\r\n
Server: Apache/2.2.3 (CentOS)\r\n
Last-Modified: Tue, 18 Aug 2015 15:11:03 GMT\r\n
Content-Length: 6821\r\n
Content-Type: text/html\r\n
\r\n
[entity body]
```

#### HTTP Status Codes

| Code | Meaning | Security Relevance |
|------|---------|-------------------|
| `200 OK` | Request succeeded | Normal |
| `301 Moved Permanently` | Object has new URL (in `Location:` header) | Open redirect potential |
| `304 Not Modified` | Conditional GET — cached copy is fresh | Normal cache operation |
| `400 Bad Request` | Malformed request | Server error handling |
| `401 Unauthorized` | Authentication required | Auth bypass attacks |
| `403 Forbidden` | Server refuses request | Authorization issues |
| `404 Not Found` | Object doesn't exist | Directory enumeration |
| `500 Internal Server Error` | Server-side error | May reveal stack traces |
| `505 Version Not Supported` | HTTP version not supported | Version downgrade |

#### Common Response Headers

| Header | Purpose |
|--------|---------|
| `Content-Type:` | MIME type of response body (authoritative — not the file extension) |
| `Content-Length:` | Size of response body in bytes |
| `Last-Modified:` | When object was last changed — used by caches |
| `Set-Cookie:` | Creates a cookie on the client |
| `Location:` | New URL for 3xx redirects |
| `Server:` | Server software identifier — can be suppressed for security |
| `X-Frame-Options:` | Clickjacking protection (not in Kurose but standard) |
| `Strict-Transport-Security:` | HSTS header (not in Kurose but standard) |

### 3.5 Cookies

**Purpose**: Layer stateful sessions on top of stateless HTTP. Defined in RFC 6265.

**Four components of the cookie system:**
1. `Set-Cookie:` header line in HTTP **response** (server → client)
2. `Cookie:` header line in HTTP **request** (client → server)
3. **Cookie file** stored on client, managed by browser
4. **Back-end database** at the Web server

**Mechanism step by step (Amazon example):**
1. First visit: Amazon server generates unique ID (e.g., 1678), creates DB entry indexed by 1678
2. Server sends `Set-Cookie: 1678` in HTTP response
3. Browser stores `amazon.com: 1678` in cookie file
4. On every subsequent request to Amazon: browser sends `Cookie: 1678`
5. Amazon correlates requests to same user → tracks pages visited, builds profile

**Security implications:**
- Cookies sent in **plaintext over HTTP** — interceptable via sniffing
- **Session hijacking**: attacker who steals session cookie can impersonate the user without knowing their password
- **Cross-Site Request Forgery (CSRF)**: malicious site tricks browser into sending requests with victim's cookies to another site
- **Privacy**: cookies + user-supplied account info = full identity profile; can be sold to third parties
- **Secure flag**: cookie only sent over HTTPS; **HttpOnly flag**: cookie inaccessible to JavaScript (mitigates XSS)

### 3.6 Web Caching (Proxy Servers)

A **proxy server** stores copies of recently requested objects, satisfying future requests without contacting the origin server.

**Operation:**
1. Browser sends all requests to cache (proxy server)
2. Cache checks local storage
   - **Hit**: serve directly from cache (milliseconds)
   - **Miss**: fetch from origin server, store locally, then serve to client

**Conditional GET**: Cache includes `If-Modified-Since: [date]` header. Server responds with `304 Not Modified` (empty body) if unchanged → saves bandwidth.

**Security implications:**
- A **compromised proxy cache** can serve stale, modified, or malicious content to all clients routing through it
- Proxy caches log all URLs requested by all clients — significant privacy exposure

### 3.7 HTTP/2

HTTP/2 (RFC 7540, 2015) primarily solves **Head-of-Line (HOL) blocking** — where a large object blocks smaller objects waiting behind it on the same TCP connection.

**Key features:**
- **Framing**: Each message broken into small frames that can be **interleaved** on a single TCP connection. Solves HOL blocking without multiple parallel TCP connections.
- **Binary encoding**: Frames are binary (not text). More efficient but harder to inspect manually.
- **Multiplexing**: Multiple streams (objects) in flight simultaneously over one TCP connection
- **Server push**: Server can proactively send objects it knows the client will need (before client requests them)
- **Header compression (HPACK)**: Reduces overhead of repeated headers
- **Request prioritization**: Client assigns weights (1–256) to messages

> **Security note**: HTTP/2 binary framing makes middle-box inspection harder. HPACK header compression introduces the CRIME/BREACH attack vector against TLS-compressed HTTP.

### 3.8 HTTP/3 and QUIC

**QUIC** (Quick UDP Internet Connections) is an application-layer protocol running over **UDP** that provides:
- Multiplexed streams with per-stream reliable delivery (eliminates TCP-level HOL blocking)
- Low-latency connection establishment (combines transport + TLS handshake)
- All packets encrypted

**HTTP/3** runs over QUIC instead of TCP. Accounts for >7% of Internet traffic. Used by Google, YouTube, Chrome.

---

## 4. Application Layer — DNS

### 4.1 What DNS Does

The **Domain Name System (DNS)** is:
1. A **distributed database** implemented in a hierarchy of DNS servers
2. An **application-layer protocol** for querying that database

Primary function: translate **hostnames** (human-readable) to **IP addresses** (machine-routable). Also provides:
- **Host aliasing**: canonical name resolution (CNAME records)
- **Mail server aliasing**: MX records mapping email domains to mail server hostnames
- **Load distribution**: DNS returns a *set* of IP addresses for one hostname (round-robin rotation distributes traffic across replicated servers)

**Transport**: DNS uses **UDP**, port **53**. (TCP port 53 used for zone transfers and large responses.)

### 4.2 DNS Hierarchy

Centralized DNS would be a single point of failure and doesn't scale. Instead, DNS uses a **3-level hierarchy**:

```
Root DNS Servers (13 IP addresses, >1000 instances worldwide)
         |
TLD Servers (.com, .org, .edu, .uk, .fr, etc.)
         |
Authoritative DNS Servers (per-organization)
```

**Local DNS Server** (default name server): provided by ISP via DHCP; acts as proxy/cache for queries. Most queries never reach the root because of local DNS caching.

#### Name Resolution: Iterative vs. Recursive

**Typical pattern** — host → local DNS (recursive) → rest of hierarchy (iterative):

```
1. cse.nyu.edu         →  dns.nyu.edu:  "What's gaia.cs.umass.edu?"
2. dns.nyu.edu         →  root DNS:      same query
3. root DNS            →  dns.nyu.edu:  "Try the .edu TLD server: [IP]"
4. dns.nyu.edu         →  .edu TLD:      same query
5. .edu TLD            →  dns.nyu.edu:  "Try dns.umass.edu: [IP]"
6. dns.nyu.edu         →  dns.umass.edu: same query
7. dns.umass.edu       →  dns.nyu.edu:  "It's 128.119.245.12"
8. dns.nyu.edu         →  cse.nyu.edu:  "It's 128.119.245.12"
```

**DNS caching**: Local DNS servers cache replies. Default TTL typically **2 days**. Caching bypasses root servers for most queries — root servers handle only a small fraction of total DNS traffic.

### 4.3 DNS Resource Records (RRs)

All DNS servers store **Resource Records** in the format:

```
(Name, Value, Type, TTL)
```

| Type | Name | Value | Purpose |
|------|------|-------|---------|
| **A** | hostname | IPv4 address | `(relay1.bar.foo.com, 145.37.93.126, A)` — standard hostname-to-IP |
| **AAAA** | hostname | IPv6 address | Same as A but for 128-bit IPv6 addresses |
| **NS** | domain | hostname of authoritative DNS server | `(foo.com, dns.foo.com, NS)` — routes queries to authoritative server |
| **CNAME** | alias | canonical hostname | `(foo.com, relay1.bar.foo.com, CNAME)` — alias resolution |
| **MX** | domain | canonical mail server hostname | `(foo.com, mail.bar.foo.com, MX)` — email routing |
| **TXT** | domain | arbitrary text | Used for SPF, DKIM, domain verification; can hold any text data |
| **PTR** | IP (reverse) | hostname | Reverse DNS lookup (in-addr.arpa zone) |
| **SOA** | zone | zone authority info | Start of Authority — zone metadata |

**How records fit together for a non-authoritative server:** An edu TLD server for `gaia.cs.umass.edu` stores:
- `(umass.edu, dns.umass.edu, NS)` — points to authoritative server
- `(dns.umass.edu, 128.119.40.111, A)` — IP of that authoritative server (glue record)

### 4.4 DNS Message Format

Both queries and replies use the **same format** (Figure 2.21):

```
[Header 12 bytes]
[Question section]
[Answer section]
[Authority section]
[Additional section]
```

**Header flags (critical ones):**
| Flag | Meaning |
|------|---------|
| **QR** (1 bit) | 0 = query, 1 = reply |
| **Opcode** (4 bits) | 0 = standard query |
| **AA** (1 bit) | Authoritative Answer — set when responding server is authoritative |
| **TC** (1 bit) | Truncated — response too large for UDP, use TCP |
| **RD** (1 bit) | Recursion Desired — client wants recursive resolution |
| **RA** (1 bit) | Recursion Available — server supports recursion |
| **RCODE** (4 bits) | Response code: 0=OK, 1=format error, 2=server fail, 3=NXDOMAIN, 5=REFUSED |

**Identification field (16 bits)**: matches replies to queries — client uses this to correlate.

### 4.5 DNS Security Vulnerabilities

| Attack | Mechanism | Impact | Mitigation |
|--------|-----------|--------|------------|
| **DDoS on Root Servers** | Botnet sends ICMP/UDP flood to root server IPs | DNS resolution globally fails | Anycast root servers; ICMP blocking; caching bypasses root |
| **DDoS on TLD Servers** | Same but targeting TLD (harder to bypass with cache) | Entire TLD unreachable | Oct 2016 Dyn attack: Mirai botnet (~100K IoT devices) took down Twitter, Netflix, GitHub for ~1 day |
| **Cache Poisoning** | Attacker sends forged DNS replies with bad IP addresses to a resolver | Resolver caches bogus record → users redirected to attacker's server | **DNSSEC** (RFC 4033); randomized source port + transaction ID |
| **Man-in-the-Middle on DNS** | Intercept DNS queries, return attacker-controlled IPs | Users redirected to fake sites | DNSSEC; DNS-over-TLS (DoT); DNS-over-HTTPS (DoH) |
| **DNS Amplification DDoS** | Spoof victim IP as source → send small DNS queries to open resolvers → large responses flood victim | Victim's bandwidth exhausted | Response Rate Limiting (RRL); blocking open resolvers |
| **NXDOMAIN attack** | Query for non-existent domains → exhaust resolver CPU | Resolver DoS | Rate limiting |
| **Subdomain takeover** | CNAME points to unclaimed cloud resource | Attacker serves content under legitimate domain | Regular auditing of DNS records |

**DNSSEC** (DNS Security Extensions, RFC 4033):
- Adds **digital signatures** to DNS records
- Resolvers can verify records are authentic and unmodified
- Does NOT encrypt DNS traffic (only signs it)
- Requires chain of trust from root zone → TLD → domain

---

## 5. Application Layer — SMTP & Email

### 5.1 Email Architecture

Three components:
1. **User agents** (mail clients) — Outlook, Gmail, Apple Mail
2. **Mail servers** — store mailboxes; manage message queues
3. **SMTP (Simple Mail Transfer Protocol)** — transfers messages between mail servers

**Message flow:** Alice's UA → Alice's mail server → (SMTP, TCP port **25**) → Bob's mail server → Bob's UA (via IMAP or HTTP)

### 5.2 SMTP Protocol

**RFC 5321.** ASCII text protocol. **Port 25.**

**Key constraints:** Message body (and headers) must be **7-bit ASCII** only — binary attachments must be base64-encoded (MIME).

**SMTP commands and transcript:**
```
S: 220 hamburger.edu
C: HELO crepes.fr
S: 250 Hello crepes.fr, pleased to meet you
C: MAIL FROM: <alice@crepes.fr>
S: 250 alice@crepes.fr ... Sender ok
C: RCPT TO: <bob@hamburger.edu>
S: 250 bob@hamburger.edu ... Recipient ok
C: DATA
S: 354 Enter mail, end with "." on a line by itself
C: [message body]
C: .
S: 250 Message accepted for delivery
C: QUIT
S: 221 hamburger.edu closing connection
```

End of message: **CRLF.CRLF** (carriage return, line feed, period, carriage return, line feed).

### 5.3 Email Retrieval

SMTP is a **push** protocol. Retrieval requires a separate **pull** protocol:
- **IMAP (RFC 3501)**: Manages server-side folders; preferred for multi-device access
- **HTTP**: Gmail and other webmail use HTTP between browser and mail server

### 5.4 Email Security Issues

| Issue | Description |
|-------|-------------|
| **Cleartext transmission** | Basic SMTP sends headers AND body in plaintext — sniffable on any hop |
| **No source authentication** | `MAIL FROM:` and `From:` headers are trivially forgeable → email spoofing / phishing |
| **Open relay** | SMTP server that forwards email for any sender — exploited for spam |
| **SMTP Auth** | Extension requiring username/password authentication before sending (SASL mechanisms) |
| **STARTTLS** | Upgrades plain SMTP connection to TLS-encrypted connection |
| **SPF (Sender Policy Framework)** | DNS TXT record listing authorized IPs for a domain's email → rejects forged sender |
| **DKIM (DomainKeys Identified Mail)** | Server signs outgoing email with private key; receivers verify via public key in DNS TXT record |
| **DMARC** | Policy layer on top of SPF+DKIM — specifies what to do when checks fail (reject/quarantine/none) |
| **PGP / S/MIME** | End-to-end encrypted email using public key cryptography (see Section 16) |

---

## 6. Transport Layer — UDP

### 6.1 Overview

**User Datagram Protocol (UDP)** is defined in **RFC 768**. It adds the bare minimum on top of IP: multiplexing/demultiplexing (port numbers) + lightweight error detection (checksum). Everything else — reliability, ordering, flow control, congestion control — is absent.

**Why use UDP?**
1. **No connection setup delay** — DNS uses UDP because TCP's 3-way handshake would double latency per query
2. **No connection state** — a UDP server can support far more active clients than TCP (no per-connection buffers/variables)
3. **Smaller header overhead** — UDP: 8 bytes; TCP: 20 bytes
4. **Application-controlled rate** — no congestion control means application sends at chosen rate (critical for real-time audio/video)
5. **No head-of-line blocking** — each UDP datagram is independent

**Applications using UDP:** DNS (port 53), SNMP (ports 161/162), QUIC (runs over UDP), VoIP, streaming video, online gaming, NTP (port 123), DHCP (ports 67/68)

### 6.2 UDP Segment Structure

Total header = **8 bytes (64 bits)** — four fields, each 16 bits:

```
 0                  15 16                  31
 +-------------------+---------------------+
 |   Source Port     |   Destination Port  |   16 bits each
 +-------------------+---------------------+
 |      Length       |      Checksum       |   16 bits each
 +-------------------+---------------------+
 |                                         |
 |         Application Data               |
 |                                         |
 +-----------------------------------------+
```

| Field | Bits | Purpose |
|-------|------|---------|
| Source Port | 16 | Sender's port (used for reply; optional, can be 0) |
| Destination Port | 16 | Demultiplexing — identifies receiving process |
| Length | 16 | Total length in bytes (header + data); min = 8 |
| Checksum | 16 | Error detection via 1s complement sum |

**Maximum UDP payload:** 65,527 bytes (65,535 − 8 header bytes)

### 6.3 UDP Checksum Calculation

**Algorithm (1s complement):**
1. Treat entire UDP segment (plus a pseudo-header) as 16-bit words
2. Sum all 16-bit words using 1s complement arithmetic (overflow wrapped around)
3. Flip all bits (1s complement) → checksum value
4. Place result in Checksum field

**Receiver verification:**
- Sum all 16-bit words INCLUDING the checksum field
- If no errors: result = `1111111111111111` (all 1s)
- Any 0-bit = error detected

**Important caveat:** UDP detects errors but **does NOT correct them** — damaged segments are either discarded or passed to the application with a warning.

**Why have a checksum at all?** The **end-to-end principle** — not all link-layer protocols perform error checking, and bits can be flipped in router memory. Error detection must be end-to-end.

### 6.4 UDP Security Implications

| Attack | Mechanism | Why UDP Enables It |
|--------|-----------|-------------------|
| **UDP Spoofing** | Forge source IP in UDP datagram | No handshake → no challenge-response to verify source |
| **Amplification DDoS** | Spoof victim's IP as source → small UDP request to server with large response → floods victim | DNS (small query → large response), NTP, SSDP, memcached all amplify |
| **Port Scanning** | Send UDP to each port; closed ports return ICMP unreachable | Closed ports produce ICMP 3/3; open ports produce no response or app response |
| **Starvation of TCP** | UDP has no congestion control; sends at constant high rate | TCP backs off; UDP crowds out TCP flows |
| **Slammer Worm** | Exploited buffer overflow in MS SQL Server on UDP port 1434 | Small UDP packet triggered massive worm propagation |

**nmap UDP scan:** Sends UDP probe to each port. Open port: no response or application response. Closed port: `ICMP Type 3, Code 3` (port unreachable).

---

## 7. Transport Layer — TCP

### 7.1 Overview

**Transmission Control Protocol (TCP)** provides reliable, in-order, byte-stream delivery between two endpoints. Defined in **RFC 793, RFC 1122, RFC 5681**. Key properties:
- **Connection-oriented**: 3-way handshake before data transfer
- **Full-duplex**: data flows in both directions simultaneously
- **Point-to-point**: exactly one sender, one receiver (no multicast)
- **Reliable, ordered delivery**: segments arrive intact and in sequence
- **Flow control**: sender doesn't overflow receiver's buffer
- **Congestion control**: sender adjusts rate to avoid overloading the network
- **MSS (Maximum Segment Size)**: max APPLICATION DATA per segment; typically **1,460 bytes** (Ethernet MTU 1,500 − 40 bytes IP+TCP headers)

**The "connection" is logical** — all state lives at the two end systems. Routers are completely oblivious to TCP connections; they see IP datagrams.

### 7.2 TCP Segment Structure

Total fixed header = **20 bytes (160 bits)**; variable with Options field:

```
 0         15 16        31
 +----------+-----------+
 | Src Port (16)        | Dst Port (16)         |
 +-----------------------------+--+-------------+
 |      Sequence Number (32 bits)               |
 +----------------------------------------------+
 |    Acknowledgment Number (32 bits)            |
 +------+------+--------+----------------------+
 | HLen | Rsvd | Flags  | Receive Window (16)  |
 | (4)  | (4)  |  (8)   |                      |
 +------+------+--------+----------------------+
 | Internet Checksum (16)  | Urgent Ptr (16)    |
 +--------------------------------------------------+
 |           Options (variable, 0–40 bytes)         |
 +--------------------------------------------------+
 |                    Data                          |
 +--------------------------------------------------+
```

#### Every TCP Header Field

| Field | Bits | Purpose |
|-------|------|---------|
| Source Port | 16 | Sender's application port |
| Destination Port | 16 | Receiver's application port (demultiplexing) |
| Sequence Number | 32 | Byte-stream number of first byte of data in this segment |
| Acknowledgment Number | 32 | Next byte expected from other side (cumulative ACK) |
| Header Length (HLEN) | 4 | Header length in 32-bit words; typical = 5 (= 20 bytes) |
| Reserved | 4 | Unused (includes CWR, ECE for ECN) |
| CWR | 1 | Congestion Window Reduced (ECN) |
| ECE | 1 | ECN-Echo: receiver saw CE-marked packet |
| URG | 1 | Urgent data present; Urgent Pointer valid |
| **ACK** | 1 | Acknowledgment field is valid (set on all segments after handshake) |
| PSH | 1 | Push: deliver data to app immediately |
| **RST** | 1 | Reset: abort connection immediately |
| **SYN** | 1 | Synchronize sequence numbers (connection setup) |
| **FIN** | 1 | Finished: sender has no more data |
| Receive Window | 16 | Bytes receiver is willing to accept right now (flow control) |
| Checksum | 16 | Error detection (same 1s complement mechanism as UDP) |
| Urgent Pointer | 16 | End of urgent data (valid only when URG=1) |
| Options | 0–320 | MSS negotiation, window scaling, timestamps, SACK |

### 7.3 Sequence Numbers and Acknowledgments

**TCP views data as an unstructured ordered byte stream.** Sequence numbers are over bytes, not segments:
- Seq# of a segment = byte-stream number of the **first byte** in that segment
- Example: 500,000-byte file, MSS=1,000 → Segment 1: seq=0; Segment 2: seq=1000; ... Segment 500: seq=499000

**ACK numbers:** Host A's ACK number = next byte Host A is expecting from Host B. ACKs are **cumulative** — only ACKs up to the first missing byte.

**Initial Sequence Numbers (ISNs):** Chosen randomly to minimize risk of old segments from prior connections being mistaken for valid current-connection segments, and to prevent sequence number prediction attacks.

### 7.4 TCP Three-Way Handshake

```
Client                                      Server
  |                                            |
  |─── SYN (seq=client_isn, SYN=1) ──────────►|  Step 1
  |                                            |  [Server allocates buffers HERE — SYN flood danger]
  |◄── SYNACK (seq=server_isn, ack=client_isn+1, SYN=1, ACK=1) ──|  Step 2
  |                                            |
  |─── ACK (seq=client_isn+1, ack=server_isn+1, SYN=0, ACK=1) ──►|  Step 3
  |                                            |  [Client allocates buffers]
  |═══ DATA TRANSFER ════════════════════════|
```

**Flag sequences:**
| Segment | SYN | ACK | Data |
|---------|-----|-----|------|
| Step 1 (SYN) | 1 | 0 | None |
| Step 2 (SYNACK) | 1 | 1 | None |
| Step 3 (ACK) | 0 | 1 | May include first data |

> **Why random ISNs?** Prevents sequence number prediction attacks (RFC 4987). With predictable ISNs, an off-path attacker could inject data into an existing connection.

### 7.5 TCP Four-Way Teardown (Connection Close)

Either side can initiate close. Each direction is closed independently:

```
Client                                     Server
  |─── FIN (FIN=1) ──────────────────────►|   Step 1
  |◄── ACK ──────────────────────────────|   Step 2
  |◄── FIN (FIN=1) ──────────────────────|   Step 3 (server closes its direction)
  |─── ACK ──────────────────────────────►|   Step 4
  |                                        |
  | [Client enters TIME_WAIT — 30s/1min/2min]
  |                                        |
  |════ CLOSED ══════════════════════════|
```

**TIME_WAIT state**: Client waits before fully closing to ensure server received the final ACK. If server's FIN is lost, client can retransmit the ACK.

### 7.6 TCP Connection State Machine

#### Client States
| State | Meaning |
|-------|---------|
| CLOSED | No connection |
| SYN_SENT | SYN sent; awaiting SYNACK |
| **ESTABLISHED** | Connection active; data flows |
| FIN_WAIT_1 | FIN sent; awaiting ACK |
| FIN_WAIT_2 | Awaiting server's FIN |
| TIME_WAIT | Awaiting 2×MSL timeout before closing |

#### Server States
| State | Meaning |
|-------|---------|
| CLOSED | No socket open |
| **LISTEN** | Waiting for incoming SYN |
| SYN_RCVD | Received SYN; sent SYNACK; awaiting ACK |
| **ESTABLISHED** | Connection active |
| CLOSE_WAIT | Received client FIN; server can still send |
| LAST_ACK | Server's FIN sent; awaiting final ACK |

### 7.7 TCP Flow Control

**Purpose**: Prevent the sender from overflowing the receiver's buffer.

**Mechanism — Receive Window (rwnd):**
- Receiver advertises available buffer space in the **Receive Window** field: `rwnd = RcvBuffer − [LastByteRcvd − LastByteRead]`
- Sender enforces: `LastByteSent − LastByteAcked ≤ rwnd`

**Zero-window deadlock**: If receiver's buffer fills, `rwnd = 0`. Sender is blocked but has no mechanism to learn when the buffer frees up. **Solution**: sender continues sending 1-byte segments when `rwnd = 0`; ACKs on these segments reveal when the buffer has freed.

### 7.8 TCP Congestion Control

TCP infers network congestion from **loss events**: timeout OR 3 duplicate ACKs.

**Three-component algorithm (RFC 5681 — TCP Reno):**

#### Slow Start
- Start: `cwnd = 1 MSS`
- On each ACK: `cwnd += 1 MSS` → exponential growth (doubles per RTT)
- End condition: timeout → set `ssthresh = cwnd/2`, `cwnd = 1`; OR `cwnd ≥ ssthresh` → switch to CA; OR 3 dup ACKs → ssthresh = cwnd/2, fast recovery

#### Congestion Avoidance (CA)
- Linear/additive increase: `cwnd += MSS × (MSS/cwnd)` per ACK ≈ +1 MSS per RTT
- **AIMD**: Additive Increase (CA) + Multiplicative Decrease (cut cwnd in half on loss)
- On triple dup ACK: `ssthresh = cwnd/2`, `cwnd = ssthresh + 3 MSS` → Fast Recovery
- On timeout: `ssthresh = cwnd/2`, `cwnd = 1 MSS` → Slow Start

#### Fast Recovery
- Triggered by 3 duplicate ACKs (not timeout)
- Retransmit lost segment immediately (fast retransmit)
- Each additional dup ACK: `cwnd += 1 MSS`
- On new ACK: `cwnd = ssthresh` → Congestion Avoidance

| Variant | Key Difference |
|---------|---------------|
| **TCP Tahoe** | No Fast Recovery — goes to cwnd=1 on triple dup ACK |
| **TCP Reno** | Fast Recovery on triple dup ACK (standard) |
| **TCP CUBIC** | Cubic growth function; default in Linux; ~50% of web servers |
| **TCP BBR** | Delay-based; used by Google (YouTube, B4 network) |
| **DCTCP** | ECN-based; for data centers |

**Fast Retransmit Rule**: If sender receives **3 duplicate ACKs** (not timeout), retransmit the missing segment immediately.

**Why 3?** A single duplicate ACK can be caused by out-of-order delivery, not loss. Three is a stronger signal.

### 7.9 TCP Security Attacks

#### SYN Flood Attack
**Mechanism:**
1. Attacker sends a flood of SYN segments without completing step 3 (no ACK)
2. Server allocates buffers + state for each half-open connection after step 2 (SYNACK)
3. Server fills up with half-open connections → legitimate connections refused → DoS

**Defense — SYN Cookies (RFC 4987):**
- Server computes a **cryptographic cookie** = HMAC(source IP, dest IP, source port, dest port, server secret, timestamp)
- Server uses this cookie as the SYNACK's ISN (server_isn = cookie)
- **Server does NOT allocate any state** at this point
- If legitimate client sends ACK: ACK value = cookie + 1
- Server recomputes hash → if `hash + 1 == ACK`, legitimate → allocate socket
- Attacker's fake ACKs fail the hash verification → no state allocated → DoS mitigated
- **Effectiveness**: server only allocates resources after verifying the 3-way handshake completed (proving client IP is real)

#### TCP RST Attack
- Attacker sends a segment with `RST=1` to an established connection
- If sequence number is within the receive window → connection torn down abruptly
- Used by: firewalls to kill blocked connections; nation-state censorship systems; session hijackers
- **Mitigation**: randomized ISNs make window prediction harder

#### Sequence Number Prediction / Session Hijacking
- If ISNs are predictable, attacker can forge segments with valid sequence numbers
- Can inject malicious data, hijack sessions, impersonate one side
- **Mitigation**: cryptographically random ISNs; mutual authentication (TLS)

#### Port Scanning with TCP (nmap)
| nmap Finding | Received Response | Interpretation |
|-------------|------------------|----------------|
| Open port | SYN→SYNACK | Application listening; can be connected |
| Closed port | SYN→RST | Port reachable but no application |
| Filtered port | SYN→ (no response) | Firewall blocking the SYN |

---

## 8. Network Layer — IPv4

### 8.1 IPv4 Datagram Format

Minimum header = **20 bytes**. Each row is 32 bits wide:

```
 0       3 4     7 8            15 16           31
 +--------+---------+--------------+---------------+
 |Version |  IHL   | Type of Svc  | Total Length  |
 +--------+---------+--------------+---------------+
 |    Identification (16)   |Flags|Fragment Offset|
 +---------------------------+-----+---------------+
 |  TTL (8)  |  Protocol (8) |  Header Checksum   |
 +-----------+---------------+--------------------+
 |           Source IP Address (32)               |
 +------------------------------------------------+
 |         Destination IP Address (32)            |
 +------------------------------------------------+
 |            Options (variable)                  |
 +------------------------------------------------+
 |               Data (payload)                   |
 +------------------------------------------------+
```

#### Every IPv4 Header Field

| Field | Bits | Purpose & Security Relevance |
|-------|------|------------------------------|
| **Version** | 4 | IP version = 4 for IPv4. Value 6 for IPv6. |
| **IHL (Header Length)** | 4 | Header length in 32-bit words. Min = 5 (20 bytes). Malformed tiny IHL → parser confusion attacks. |
| **Type of Service (TOS/DSCP)** | 8 | Differentiated services / QoS marking. Two bits used for **ECN** (Explicit Congestion Notification). |
| **Total Length** | 16 | Datagram size (header + data) in bytes. Max = 65,535. |
| **Identification** | 16 | Groups fragments of the same original datagram. Same ID on all fragments. Used in **IP ID scanning** for OS fingerprinting. |
| **Flags** | 3 | **DF (Don't Fragment)**: router must drop and send ICMP if datagram is too large. **MF (More Fragments)**: more fragments follow (0 on last fragment). |
| **Fragment Offset** | 13 | Position of this fragment's data in original datagram, in 8-byte units. Used in **overlapping fragment attacks (Teardrop)**. |
| **TTL** | 8 | Decremented by 1 at each router. At 0, router drops and sends **ICMP Type 11** (TTL Exceeded). Prevents infinite loops. Used by **traceroute**. |
| **Protocol** | 8 | Upper-layer protocol: **1** = ICMP, **6** = TCP, **17** = UDP, **41** = IPv6-in-IPv4 (tunneling), **89** = OSPF. "Glue" between layers 3 and 4. |
| **Header Checksum** | 16 | 1s complement sum of header only (not data). **Recomputed at every router** (because TTL changes). Does NOT protect payload. |
| **Source IP** | 32 | Origin address. **Not authenticated** — trivially spoofed. |
| **Destination IP** | 32 | Destination address. Basis for all routing decisions. |
| **Options** | Variable | Rarely used; causes variable header length → parser attacks. NOT in IPv6. |

### 8.2 IP Fragmentation

**When**: Datagram arrives at router but is larger than the next link's MTU (Maximum Transmission Unit).

**How:**
1. Router breaks datagram into fragments, each with its own IP header
2. Fragments forwarded independently (may take different paths)
3. **Only the destination host reassembles** fragments (IPv4 — routers do NOT reassemble)

**Fragment fields:**
- **Identification**: All fragments from same datagram share the same 16-bit ID
- **MF bit**: Set to 1 on all fragments except the last
- **Fragment Offset**: Position in original datagram ÷ 8 (units of 8 bytes)

**Fragmentation attacks:**
- **Tiny Fragment Attack**: Fragment TCP header across two tiny fragments so firewall can't see port numbers in first fragment
- **Overlapping Fragments (Teardrop)**: Send fragments with offsets that overlap → crash or confuse reassembly code (historical vulnerability)
- **Fragment Flooding**: Use fragmentation to bypass IDS that only inspects first fragment

> **IPv6**: Does NOT support fragmentation at routers. Source must perform path MTU discovery. Eliminates fragmentation-based attacks at network layer.

### 8.3 IPv4 Addressing

**Format**: 32 bits, written in dotted-decimal: `a.b.c.d` (e.g., `192.168.1.1 = 11000000 10101000 00000001 00000001`)

**CIDR (Classless Interdomain Routing, RFC 4632)**: `a.b.c.d/x` where x = prefix length (subnet bits).

**Subnets**: Devices with the same network prefix — can reach each other without a router. Recipe: detach each interface → isolated "islands" = subnets.

**Special IP Address Ranges:**

| Range | Purpose | Notes |
|-------|---------|-------|
| `10.0.0.0/8` | Private (RFC 1918) | Not routed on public Internet |
| `172.16.0.0/12` | Private (RFC 1918) | Not routed on public Internet |
| `192.168.0.0/16` | Private (RFC 1918) | Most common home/small office range |
| `127.0.0.0/8` | Loopback | 127.0.0.1 = localhost |
| `169.254.0.0/16` | Link-local (APIPA) | Auto-configured when DHCP fails |
| `0.0.0.0/0` | Default route | Matches all destinations |
| `255.255.255.255` | Limited broadcast | Delivered to all hosts on subnet |
| `224.0.0.0/4` | Multicast | 224.0.0.1 = all hosts; 224.0.0.2 = all routers |
| `100.64.0.0/10` | Carrier-grade NAT (RFC 6598) | ISP shared address space |

**IP Protocol Numbers (Protocol field):**

| Value | Protocol |
|-------|---------|
| 1 | ICMP |
| 6 | TCP |
| 17 | UDP |
| 41 | IPv6-in-IPv4 (tunneling) |
| 47 | GRE (Generic Routing Encapsulation) |
| 50 | ESP (IPsec) |
| 51 | AH (IPsec) |
| 89 | OSPF |

### 8.4 DHCP — Dynamic Host Configuration Protocol

**RFC 2131.** "Plug-and-play" protocol. Automatically assigns IP address, subnet mask, default gateway, DNS server to a new host.

**DHCP four-step interaction:**
```
Client (0.0.0.0:68)     →  Broadcast (255.255.255.255:67)  : DHCP DISCOVER
DHCP Server            →  Broadcast (255.255.255.255:68)  : DHCP OFFER (proposed IP, lease time)
Client                 →  Broadcast                       : DHCP REQUEST (accept offer)
DHCP Server            →  Broadcast or unicast             : DHCP ACK (confirm)
```

**DHCP provides:** client IP, subnet mask, default gateway IP, DNS server IP(s), lease time

**DHCP security issues:**
- **Rogue DHCP server**: attacker on the LAN responds to DHCP DISCOVER with attacker-controlled gateway/DNS → MITM all traffic or redirect DNS → full MITM attack
- **DHCP starvation**: attacker exhausts DHCP pool by requesting all available IPs with spoofed MACs → legitimate clients can't get IPs → DoS
- **Mitigation**: DHCP snooping (switch-level port security) — only allows DHCP responses from trusted ports

---

## 9. Network Layer — NAT

### 9.1 How NAT Works

**Network Address Translation (NAT, RFC 2663)** allows an entire private network to share a single public (routable) IP address. The NAT router appears to the outside world as a single device.

**The trick**: use **port numbers** in addition to IP addresses to track connections.

**Step-by-step (host 10.0.0.1:3345 connecting to 128.119.40.186:80):**

1. Host sends: `Src=10.0.0.1:3345, Dst=128.119.40.186:80`
2. NAT router:
   - Replaces source: `10.0.0.1:3345` → `138.76.29.7:5001` (WAN IP + new port)
   - Records in **NAT Translation Table**: `WAN(138.76.29.7:5001) ↔ LAN(10.0.0.1:3345)`
   - Forwards: `Src=138.76.29.7:5001, Dst=128.119.40.186:80`
3. Web server responds: `Src=128.119.40.186:80, Dst=138.76.29.7:5001`
4. NAT router:
   - Looks up `138.76.29.7:5001` → finds `10.0.0.1:3345`
   - Rewrites destination: `138.76.29.7:5001` → `10.0.0.1:3345`
   - Forwards into private network

**Capacity**: Port field = 16 bits → NAT supports over **60,000 simultaneous connections** per WAN IP.

### 9.2 NAT Security Implications

**Security benefits (unintended "firewall"):**
- **Hides internal topology**: External attackers cannot directly address internal hosts
- **Implicit inbound blocking**: Unsolicited inbound packets dropped (no NAT table entry exists)
- **Reduces attack surface**: Internal hosts behind NAT are unreachable from Internet by default

**Security and architectural problems:**
- **Breaks end-to-end connectivity**: P2P, VoIP, some VPN protocols require direct inbound connections — complex NAT traversal solutions needed (RFC 5128, STUN, TURN, ICE)
- **Violates layering**: Layer-3 device (router) inspecting and modifying layer-4 port numbers
- **Breaks IPsec**: ESP encrypts the TCP/UDP port numbers NAT needs to rewrite → incompatibility; requires IPsec NAT traversal (UDP encapsulation of ESP, RFC 3948)
- **Carrier-Grade NAT (CGNAT)**: ISPs use 100.64.0.0/10 for shared address space between ISP and customer; creates second NAT level → even harder to traverse; destroys geolocation accuracy; complicates law enforcement correlation

---

## 10. Network Layer — IPv6

### 10.1 Why IPv6

**IPv4 address exhaustion**: 32-bit addresses = ~4.3 billion. IANA allocated last pool in February 2011. IPv6 provides **128-bit addresses** = 3.4 × 10^38 possible addresses.

### 10.2 IPv6 Header Format

**Fixed 40-byte header** (no variable Options field):

| Field | Bits | Purpose |
|-------|------|---------|
| Version | 4 | = 6 for IPv6 |
| Traffic Class | 8 | Like IPv4 TOS — priority and ECN |
| **Flow Label** | 20 | **New**: identifies a flow of packets requiring special handling (QoS for video/audio) |
| Payload Length | 16 | Bytes following the 40-byte header |
| **Next Header** | 8 | Replaces IPv4 Protocol field. Identifies upper-layer protocol (TCP=6, UDP=17) OR extension header type |
| **Hop Limit** | 8 | Replaces IPv4 TTL. Decremented at each router. Drop at 0. |
| Source Address | 128 | Source IPv6 address |
| Destination Address | 128 | Destination IPv6 address |

### 10.3 Key Differences from IPv4

**Fields REMOVED in IPv6:**

| Removed Field | Reason | Security Impact |
|--------------|--------|-----------------|
| Fragmentation fields | IPv6 does NOT fragment at routers; only source can fragment | Eliminates fragmentation-based attacks at network layer |
| Header Checksum | Redundant (TCP/UDP/Ethernet all check); removing avoids re-computing at every router | Minor: checksum errors in IP header undetected until upper layer |
| Options | Replaced by extension headers in Next Header chain | Simpler, faster processing; no variable-length parsing vulnerabilities |

**New feature — Anycast addresses**: Packet delivered to **any ONE** of a group of hosts (typically nearest). Used extensively for DNS root servers (13 IP addresses, 1000+ physical servers).

### 10.4 IPv6 Address Types

| Type | Description | Example |
|------|-------------|---------|
| Unicast (Global) | Standard one-to-one, globally routable | 2001:db8::/32 (documentation) |
| Unicast (Link-local) | Only valid on local link; auto-configured | fe80::/10 |
| Multicast | One-to-many; replaces IPv4 broadcast | ff02::1 (all nodes), ff02::2 (all routers) |
| Anycast | One-to-nearest-of-many | Same as unicast format; configured on multiple hosts |
| Loopback | Equivalent to IPv4 127.0.0.1 | ::1 |

**IPv6 uses link-local multicast instead of broadcast.** ARP is replaced by **NDP (Neighbor Discovery Protocol)** using ICMPv6.

### 10.5 IPv4-to-IPv6 Transition

**Tunneling (RFC 4213)** — the primary deployed method:
1. IPv6 node encapsulates entire IPv6 datagram in IPv4 datagram (IPv4 Protocol field = **41**)
2. IPv4 routers forward it normally (they see it as IPv4)
3. Receiving IPv6 node extracts the IPv6 datagram

**Dual stack**: Nodes run both IPv4 and IPv6 simultaneously.

---

## 11. Network Layer — ICMP

### 11.1 Overview

**Internet Control Message Protocol (ICMP, RFC 792)** carries network-layer control messages — primarily **error reporting** but also informational queries (ping). ICMP messages are carried as **IP payload** with Protocol field = **1**.

**ICMPv6** (RFC 4443): Reorganized ICMP for IPv6, added "Packet Too Big" (replaces fragmentation errors) and neighbor discovery messages.

### 11.2 ICMP Message Types and Codes

| Type | Code | Name | Notes |
|------|------|------|-------|
| **0** | 0 | Echo Reply | Response to ping |
| **3** | 0 | Dest Network Unreachable | No route to network |
| **3** | 1 | Dest Host Unreachable | Host not reachable |
| **3** | 2 | Dest Protocol Unreachable | Protocol not available |
| **3** | 3 | Dest Port Unreachable | Port closed (sent for UDP to closed port) |
| **3** | 6 | Dest Network Unknown | |
| **3** | 7 | Dest Host Unknown | |
| **4** | 0 | Source Quench | Deprecated congestion signal |
| **5** | 0/1 | Redirect | Tell sender to use different route (MITM abuse) |
| **8** | 0 | Echo Request | Ping probe |
| **9** | 0 | Router Advertisement | |
| **10** | 0 | Router Solicitation | |
| **11** | 0 | **TTL Exceeded** | Used by traceroute |
| **12** | 0 | IP Header Bad | Bad parameter in header |

### 11.3 How Ping Works

- Sender generates **ICMP Type 8, Code 0** (Echo Request) with payload + timestamp
- Destination responds with **ICMP Type 0, Code 0** (Echo Reply), copying payload
- RTT = receive time − send time
- Implemented directly in OS kernel (not a separate server process)
- **Firewall defense**: Block ICMP Type 8 inbound to prevent host discovery / ping sweeps

### 11.4 How Traceroute Works

Traceroute maps the path by exploiting TTL behavior + ICMP error messages:

1. Send UDP datagrams to an **invalid destination port** with increasing TTLs (1, 2, 3, …)
2. **TTL=1 probe**: First router decrements TTL to 0 → sends **ICMP Type 11, Code 0** (TTL Exceeded) back to sender (revealing router's IP and RTT)
3. **TTL=2 probe**: Second router does the same
4. … continues until the destination host is reached
5. **Destination host**: receives UDP with invalid port → sends **ICMP Type 3, Code 3** (Port Unreachable) → sender knows to stop

Standard traceroute sends **3 probes per TTL** to provide 3 RTT measurements per hop.

### 11.5 ICMP Security Issues

| Attack/Issue | Description |
|-------------|-------------|
| **Ping sweep** | Send ICMP Echo Requests to entire subnet range → identify live hosts; blocked by filtering Type 8 |
| **ICMP redirect attack** | Type 5 ICMP redirect tells host to use a different router → route traffic through attacker (MITM) |
| **ICMP tunneling** | Embed data in ICMP Echo payload → covert channel through firewalls that allow ICMP; used for data exfiltration and C2 |
| **Smurf attack** | Spoof victim's IP as source of ICMP Echo Request to a broadcast address → all hosts reply to victim → amplification DDoS; defense: drop directed broadcasts |
| **Ping of Death** | Malformed oversized ICMP datagram causes buffer overflow in target OS (historical) |
| **Host/port scanning** | ICMP Type 3 responses map what's reachable → network topology disclosure |
| **Fragmentation needed** | Type 3, Code 4 with DF set → used in Path MTU Discovery; historically abused for connection drops |

> **Firewall defense**: Block all inbound ICMP Echo Requests (Type 8) to prevent host discovery. Block ICMP redirects (Type 5) to prevent redirect attacks. Allow outbound ICMP unreachables and TTL exceeded (needed for traceroute and PMTUD).

---

## 12. Network Layer — Routing (BGP & OSPF)

### 12.1 Routing Architecture

The Internet is divided into **Autonomous Systems (ASes)** — groups of routers under the same administrative control, identified by globally unique **ASNs (AS Numbers)** assigned by ICANN.

| Type | Scope | Protocol | Goal |
|------|-------|---------|------|
| **Intra-AS (IGP)** | Within one AS | OSPF, IS-IS, RIP | Performance/shortest path |
| **Inter-AS (EGP)** | Between ASes | BGP | Policy and reachability |

### 12.2 OSPF (Intra-AS)

**Open Shortest Path First (OSPF)** — link-state routing protocol. Each router floods its link-state information to all routers in the AS, building a complete topology map. Runs Dijkstra's algorithm to find shortest paths.

**OSPF security:**
- Default: **unauthenticated** — OSPF packets could be forged to inject false routes
- **Authentication options**:
  - Simple (cleartext password in OSPF header) — weak; visible to sniffers
  - **MD5 authentication**: shared secret key + HMAC-MD5 + sequence numbers to prevent replay attacks
- Attackers injecting false LSAs (Link State Advertisements) could redirect traffic or cause black holes

### 12.3 BGP (Border Gateway Protocol)

**RFC 4271.** The inter-AS routing protocol for the **entire Internet** — all ASes run BGP. "Arguably the most important protocol after IP." Runs over TCP port **179**.

**Two types:**
- **eBGP (external BGP)**: session spanning two ASes (between gateway routers)
- **iBGP (internal BGP)**: session between routers within the same AS (full mesh)

#### BGP Path Attributes

| Attribute | Description |
|-----------|-------------|
| **AS-PATH** | List of AS numbers the advertisement has traversed. Used for **loop detection** (if own AS is in path → reject). Basis of shortest-path selection. |
| **NEXT-HOP** | IP address of router interface that begins this AS-PATH. Links inter-AS (BGP) with intra-AS (OSPF) routing. |
| **LOCAL-PREF** | Policy attribute set by admin. **Highest LOCAL-PREF wins** (trumps AS-PATH length). Used to prefer one exit point over another. Entirely local to AS. |
| **MED (Multi-Exit Discriminator)** | Used when two ASes have multiple links — tells neighbor which entry point to prefer. |
| **Community** | Tag for policy grouping; used to implement complex routing policies. |

#### BGP Route-Selection Algorithm (in order):
1. **LOCAL-PREF**: Prefer highest local preference (policy wins)
2. **AS-PATH length**: Prefer shortest AS-path (fewest AS hops)
3. **Hot potato (NEXT-HOP cost)**: Prefer route with closest NEXT-HOP router (minimum intra-AS cost)
4. **BGP identifier**: Tiebreaker

**Hot potato routing**: "Selfish" — get the packet out of the AS as quickly as possible, minimizing cost within own AS, regardless of total end-to-end cost.

### 12.4 BGP Security

| Attack | Mechanism | Impact |
|--------|-----------|--------|
| **BGP Hijacking (Prefix Hijacking)** | AS advertises IP prefixes it doesn't own → other ASes route traffic to attacker | Traffic interception, blackholing, MITM; historic example: 1997 "AS7007 incident" disconnected large portions of Internet for hours |
| **BGP Route Leak** | AS accidentally propagates routes it should not (violates routing policy) | Unintended traffic transit, DDoS amplification |
| **BGP Session Hijacking** | Attacker injects forged BGP UPDATE messages → router modifies routing table | Route injection/withdrawal |
| **BGP TCP Reset** | Send RST to BGP TCP session (port 179) → drop peering session | Routing instability |

**Mitigations:**
- **BGPsec (RFC 8205)**: Cryptographic signatures on BGP path attributes — prevents path manipulation
- **RPKI (Resource Public Key Infrastructure)**: Cryptographically binds IP prefixes to authorized origin ASes — prevents prefix hijacking
- **MD5 authentication on BGP sessions** (RFC 2385): Signs TCP segments to prevent session hijacking

---

## 13. Link Layer — ARP & MAC Addressing

### 13.1 MAC Addresses

A **MAC (Media Access Control) address** is a 48-bit (6-byte) link-layer identifier burned into the NIC hardware.

**Format**: Written as 6 pairs of hexadecimal digits separated by colons or dashes:  
`1A:2B:3C:4D:5E:6F`

**Key properties:**
- Assigned by manufacturer; first 3 bytes = **OUI (Organizationally Unique Identifier)** identifying the vendor
- Designed to be globally unique (but can be changed in software → **MAC spoofing**)
- **Broadcast MAC**: `FF:FF:FF:FF:FF:FF` — delivered to all devices on the local network segment
- **Purpose**: Used only for local delivery on one network segment — does NOT survive router hops (unlike IP addresses)
- When a datagram arrives at a router, the router strips the incoming frame's link-layer header (with old MACs) and creates a new frame with updated MACs for the next hop

**MAC vs. IP addresses:**
| Property | MAC | IP |
|----------|-----|----|
| Length | 48 bits | 32 bits (IPv4) / 128 bits (IPv6) |
| Scope | Local network segment (link-layer) | Global (network layer) |
| Assigned by | Manufacturer (NIC) | DHCP / static config |
| Survives router hops? | No — rewritten at each hop | Yes |
| Portable? | Yes (same across networks) | No (changes per subnet) |

### 13.2 ARP — Address Resolution Protocol

**Purpose**: Translate an IP address to the corresponding MAC address on the local subnet. Necessary because the link layer delivers frames using MAC addresses, but applications use IP addresses.

**ARP table (ARP cache)**: Each host/router maintains a table mapping `IP → MAC` for hosts on the same subnet, with a TTL (typically ~20 minutes).

**ARP Request/Reply:**
```
Host A wants to send to 222.222.222.220 (Host B) but doesn't know B's MAC:

1. A sends ARP QUERY (broadcast):
   "Who has 222.222.222.220? Tell 222.222.222.221 (A)"
   Frame: Src=A_MAC, Dst=FF:FF:FF:FF:FF:FF (broadcast)
   Every host on subnet receives this frame.

2. Host B with IP 222.222.222.220 responds:
   "222.222.222.220 is at BB:BB:BB:BB:BB:BB"
   Frame: Src=B_MAC, Dst=A_MAC (unicast reply)
   
3. A stores (222.222.222.220, BB:BB:BB:BB:BB:BB) in ARP cache.
```

**Cross-subnet ARP**: To reach a host on a different subnet, the sender ARPs for the **default gateway's** MAC address (not the destination's MAC). The gateway router forwards the packet.

### 13.3 ARP Security Vulnerabilities

#### ARP Spoofing / ARP Poisoning
- ARP has **no authentication** — any host can send ARP replies at any time
- **Gratuitous ARP**: A host sends an ARP reply without being queried (to announce its IP-MAC mapping)
- **Attack**: Attacker sends unsolicited ARP replies claiming its MAC maps to the gateway's IP (or any victim's IP) → all hosts update their ARP cache → traffic for gateway now goes to attacker
- **Result**: Full MITM attack on all hosts on the segment

**ARP Poisoning Attack Steps:**
1. Attacker sends to Host A: "192.168.1.1 (gateway) is at Attacker_MAC"
2. Attacker sends to Gateway: "192.168.1.100 (Host A) is at Attacker_MAC"
3. Both update ARP caches → all A↔Internet traffic flows through attacker
4. Attacker can read, modify, or drop all traffic (with IP forwarding enabled, victims don't notice)

**Mitigations:**
- **Dynamic ARP Inspection (DAI)**: Switch intercepts all ARP packets, validates against DHCP snooping binding table (IP→MAC→port), drops anomalous ARPs
- **Static ARP entries**: For critical devices (gateway); prevents poisoning of those entries
- **ARP Watch/tools**: Monitor ARP table for rapid changes

---

## 14. Link Layer — Ethernet & Switches

### 14.1 Ethernet Frame Format

Ethernet (IEEE 802.3) is the dominant wired LAN technology. Two main versions — DIX (classic Ethernet) and IEEE 802.3 — with slightly different headers; 802.3 is the standard.

```
| Preamble | Dst MAC | Src MAC | Type/Length | Data/Payload | CRC |
|  8 bytes |  6 bytes|  6 bytes|   2 bytes   | 46–1500 bytes| 4 bytes|
```

| Field | Size | Purpose |
|-------|------|---------|
| **Preamble** | 7 bytes | Synchronization: `10101010...` pattern allows receiver to sync clock |
| **Start Frame Delimiter (SFD)** | 1 byte | `10101011` — indicates frame is starting |
| **Destination MAC** | 6 bytes | Recipient's MAC address; `FF:FF:FF:FF:FF:FF` = broadcast |
| **Source MAC** | 6 bytes | Sender's MAC address |
| **EtherType / Length** | 2 bytes | ≥1536 (0x0600): indicates upper-layer protocol (0x0800=IPv4, 0x0806=ARP, 0x86DD=IPv6, 0x8100=VLAN tagged) |
| **Payload / Data** | 46–1500 bytes | IP datagram or other payload; min 46 bytes (padding added if smaller) |
| **CRC (FCS)** | 4 bytes | Cyclic Redundancy Check for error detection; frame discarded if CRC fails |

**MTU (Maximum Transmission Unit)**: 1,500 bytes for Ethernet payload. This drives IPv4's default MSS of 1,460 bytes (1,500 − 20 IP − 20 TCP headers).

### 14.2 Ethernet Switches

A **switch** is a link-layer device that selectively forwards frames based on MAC addresses. It is "smarter" than a hub (which broadcasts to all ports).

**Self-learning (MAC table construction):**
1. When frame arrives on port X with source MAC = A: switch records `A → port X` in MAC table
2. When switch needs to forward frame to MAC B:
   - If B in table: forward **only** to that port (no unnecessary flooding)
   - If B NOT in table: **flood** — forward to ALL ports except the incoming one
3. Table entries expire after a TTL (~5 minutes)

**Key properties:**
- **Store-and-forward**: switch receives entire frame, checks CRC, then forwards
- **Full-duplex**: each link is point-to-point between device and switch port; no collisions
- **Transparent**: end hosts don't know switches exist
- **Plug-and-play**: no configuration required for basic operation

**Switch vs. Router:**
| Property | Switch | Router |
|----------|--------|--------|
| Operates at | Layer 2 (link) | Layer 3 (network) |
| Addressing | MAC addresses | IP addresses |
| Forwarding table | MAC table (self-learned) | Routing table (protocols) |
| Scope | Same subnet | Between subnets |

---

## 15. Link Layer — VLANs

### 15.1 What is a VLAN?

A **VLAN (Virtual Local Area Network)** creates isolated Layer-2 broadcast domains within a single physical switch infrastructure. Hosts in different VLANs cannot communicate at Layer 2 even if connected to the same physical switch — they need a router (Layer 3) to communicate.

**Benefits:**
- Traffic isolation — VLAN 10 traffic is invisible to VLAN 20 hosts even on same switch
- Reduced broadcast domain size (broadcast storms contained per VLAN)
- Security segmentation — separate network zones (user, server, management, IoT)
- Flexibility — users can be reassigned to different VLANs via software

### 15.2 802.1Q VLAN Tagging

When a frame travels between switches, it needs to carry VLAN membership information. IEEE 802.1Q inserts a **4-byte VLAN tag** into the Ethernet frame:

```
| Dst MAC (6) | Src MAC (6) | 802.1Q Tag (4) | EtherType (2) | Payload | CRC (4) |
                              ^--- inserted here
```

**802.1Q Tag structure (4 bytes):**
- **TPID (Tag Protocol Identifier)**: 2 bytes = `0x8100` (identifies this as an 802.1Q frame)
- **TCI (Tag Control Information)**: 2 bytes:
  - **PCP (Priority Code Point)**: 3 bits — 802.1p QoS priority (0–7)
  - **DEI (Drop Eligible Indicator)**: 1 bit — indicates frame can be dropped under congestion
  - **VID (VLAN Identifier)**: 12 bits — VLAN number (1–4094; 0 and 4095 reserved)

**Switch port types:**
- **Access port**: Carries traffic for a single VLAN; frames are untagged to end devices
- **Trunk port**: Carries traffic for multiple VLANs between switches; frames are 802.1Q tagged

### 15.3 VLAN Security Attacks

#### VLAN Hopping — Switch Spoofing
- **Mechanism**: Attacker configures their NIC to negotiate a trunk link (using DTP — Dynamic Trunking Protocol) with the switch
- If switch port is misconfigured (DTP enabled on access ports), switch believes attacker is a legitimate trunk partner
- Attacker's port becomes a trunk → attacker can send and receive tagged frames for ANY VLAN
- **Mitigation**: Disable DTP on all access ports (`switchport nonegotiate`); explicitly set access ports to access mode; disable unused ports

#### VLAN Hopping — Double Tagging
- **Mechanism**:
  1. Attacker is on VLAN 1 (the native VLAN of trunk ports — untagged by default)
  2. Attacker sends frame with OUTER tag = VLAN 1, INNER tag = target VLAN (e.g., VLAN 100)
  3. First switch strips outer tag (VLAN 1 = native, untagged on trunk), forwards frame with inner tag VLAN 100
  4. Frame delivered to VLAN 100 — one-way attack (victim's responses go to VLAN 100, not back to attacker)
- **Mitigation**: Change native VLAN to an unused VLAN; tag the native VLAN explicitly; do not use VLAN 1 for any hosts

---

## 16. Security — Cryptography Fundamentals

### 16.1 Goals of Secure Communication

| Goal | Description |
|------|-------------|
| **Confidentiality** | Only sender and intended receiver can understand message content |
| **Message Integrity** | Content cannot be altered in transit (detectable if tampered) |
| **End-Point Authentication** | Parties can verify each other's identity |
| **Non-repudiation** | Sender cannot later deny sending the message |
| **Operational Security** | Firewalls, IDS protecting the network infrastructure |

### 16.2 Attack Types on Encryption

| Attack | Attacker Knows | Goal |
|--------|----------------|------|
| **Ciphertext-only** | Ciphertext only | Recover plaintext via statistical analysis |
| **Known-plaintext** | Some (plaintext, ciphertext) pairs | Derive key or decrypt other ciphertexts |
| **Chosen-plaintext** | Can choose plaintext and see ciphertext | Most powerful — can completely break cipher |

### 16.3 Symmetric Key Cryptography

**Both parties share the same secret key K_S.**

#### Block Ciphers

Process data in fixed-size blocks. Modern standards:

| Algorithm | Block Size | Key Size | Status |
|-----------|-----------|----------|--------|
| **DES** | 64 bits | 56 bits | **Broken** — brute-forceable |
| **3DES** | 64 bits | 112/168 bits | Deprecated but still used |
| **AES (Rijndael)** | 128 bits | 128/192/256 bits | **Current standard** |

**AES**: NIST standard, 2001. 128-bit blocks. Most widely deployed symmetric cipher. Used in WiFi (WPA2/WPA3), TLS, IPsec, disk encryption. Brute force of AES-128: 2^128 operations.

#### Modes of Operation — Why CBC Exists

**ECB (Electronic Codebook) — INSECURE:** Each block encrypted independently with same key. Identical plaintext blocks produce identical ciphertext blocks → reveals data patterns.

**CBC (Cipher Block Chaining) — SECURE:**
1. Generate random **Initialization Vector (IV)** c(0); send IV to receiver in cleartext
2. First block: `c(1) = K_S(m(1) XOR c(0))`
3. i-th block: `c(i) = K_S(m(i) XOR c(i-1))`  ← XOR with previous ciphertext before encrypting

**CBC properties:**
- Identical plaintext blocks produce different ciphertext (because each is XORed with different previous ciphertext)
- Only one overhead block (the IV)
- IV must be unique per session/message — reusing IV with same key is a vulnerability
- **Attacks**: CBC padding oracle attack (POODLE against SSL 3.0/TLS with CBC)

**Other modes:**
- **CTR (Counter mode)**: Turns block cipher into stream cipher; parallelizable; preferred in TLS 1.3
- **GCM (Galois/Counter Mode)**: CTR + authentication tag (AEAD — Authenticated Encryption with Associated Data); used in TLS 1.3

### 16.4 Public Key Cryptography

**Two different keys**: a **public key K+** (known to everyone) and a **private key K−** (known only to the owner). Key property: `K−(K+(m)) = K+(K−(m)) = m`.

**RSA (Rivest-Shamir-Adleman)** — named after its inventors, developed 1977–1978:

**Key generation:**
1. Choose two large primes p and q (each ~1024 bits → n = p×q ≈ 2048 bits)
2. Compute n = pq and z = (p−1)(q−1)
3. Choose e < n, gcd(e, z) = 1 (e and z are coprime)
4. Find d such that **ed mod z = 1**
5. **Public key = (n, e)**; **Private key = (n, d)**

**Encryption**: c = m^e mod n  
**Decryption**: m = c^d mod n  
**Correctness**: (m^e mod n)^d mod n = m (due to properties of modular arithmetic with prime factorization)

**Security basis**: Factoring n = pq into primes is computationally infeasible for large n. If you knew p and q, you could compute d. **Quantum threat**: Shor's algorithm factorizes in polynomial time on a quantum computer → RSA broken by quantum computers.

**Session keys**: RSA modular exponentiation is ~1000x slower than AES. In practice:
- Use RSA to encrypt/authenticate only a **symmetric session key**
- Use symmetric (AES) for bulk data encryption
- This is the hybrid approach used in TLS, PGP, IPsec

**Diffie-Hellman (DH) Key Exchange** (Diffie-Hellman, 1976):
- Allows two parties to establish a shared secret over a public channel
- Based on the hardness of the discrete logarithm problem
- **Forward secrecy**: If private key is later compromised, past sessions remain secure (because session keys are ephemeral)
- **DHE (ephemeral DH)** / **ECDHE (elliptic curve ephemeral DH)**: Preferred in TLS 1.3 for forward secrecy

---

## 17. Security — Message Integrity & Digital Signatures

### 17.1 Cryptographic Hash Functions

**Definition**: A function H(m) that maps arbitrary-length input to a fixed-length output (digest).

**Cryptographic requirements:**
- **Pre-image resistance**: Given H(m), computationally infeasible to find m
- **Second pre-image resistance**: Given m, infeasible to find m' ≠ m such that H(m') = H(m)
- **Collision resistance**: Computationally infeasible to find ANY two messages x ≠ y with H(x) = H(y)

| Algorithm | Output Size | Status |
|-----------|------------|--------|
| **MD5** (RFC 1321) | 128 bits | **Broken** for collision resistance; still used for checksums |
| **SHA-1** (FIPS) | 160 bits | **Broken** for collision resistance (2017 SHAttered attack); deprecated |
| **SHA-256** | 256 bits | **Current standard**; part of SHA-2 family |
| **SHA-3** | Variable | NIST standard 2015; alternative to SHA-2 |

> Simple checksums are NOT cryptographic hash functions. Example: "IOU100.99BOB" and "IOU900.19BOB" have the same 4-byte checksum — digits can be rearranged to preserve the sum.

### 17.2 Message Authentication Code (MAC)

**Purpose**: Verify both authenticity and integrity. Requires a **shared secret key** between sender and receiver — does NOT require encryption.

**HMAC (Hash-based MAC) Procedure:**
1. Alice and Bob share secret s
2. Alice computes: `MAC = H(m + s)` (appends secret to message, then hashes)
3. Alice sends (m, MAC)
4. Bob receives, computes `H(m + s)`, compares to received MAC — match = authentic and unmodified

**HMAC** (RFC 2104): Most widely deployed MAC standard. Runs the hash function twice internally to resist length extension attacks: `HMAC(K, m) = H((K XOR opad) || H((K XOR ipad) || m))`

Used in: TLS (record-layer integrity), IPsec, OSPF MD5 authentication, SNMP, WPA2

**MACs vs. Digital Signatures:**
- MAC: fast, symmetric key, no non-repudiation (both parties know the secret)
- Digital signature: slower, asymmetric key, provides non-repudiation

### 17.3 Digital Signatures

**Purpose**: Authenticate the sender of a message AND ensure integrity, while providing non-repudiation.

**How it works:**
1. Bob computes H(m) (hash of message)
2. Bob signs hash with his private key: `σ = K_B−(H(m))`
3. Bob sends (m, σ) — message in cleartext + signed hash
4. Alice verifies:
   - Applies Bob's public key to signature: `K_B+(σ) = K_B+(K_B−(H(m))) = H(m)`
   - Independently computes H(m) from plaintext m
   - If both match → message is from Bob and unaltered

**Why sign the hash rather than the full message?** RSA encryption of full message is computationally expensive. Signing only the hash (fixed small size) is fast while providing equivalent security.

**Non-repudiation**: Only Bob knows K_B−. Bob cannot deny sending a message bearing signature σ = K_B−(H(m)) that verifies with his public key.

### 17.4 Public Key Infrastructure (PKI) and X.509 Certificates

**Problem**: How does Alice know that a public key actually belongs to Bob and not to an attacker (Trudy) posing as Bob?

**Solution**: **Certificate Authorities (CAs)** — trusted third parties that bind public keys to identities.

**CA process:**
1. Bob proves his identity to CA (rigorous process varies by CA)
2. CA issues a **certificate** containing Bob's public key + Bob's identity + CA's digital signature
3. Alice uses CA's (known, trusted) public key to verify the certificate
4. If signature valid → public key in certificate genuinely belongs to Bob

**X.509 Certificate Fields (ITU-T X.509):**

| Field | Description |
|-------|-------------|
| Version | X.509 version (typically v3) |
| Serial Number | CA-assigned unique identifier for this certificate |
| Signature Algorithm | Algorithm CA used to sign (e.g., SHA256WithRSAEncryption) |
| Issuer Name | CA's Distinguished Name (DN) |
| Validity Period | Not Before + Not After dates |
| Subject Name | Entity's DN (e.g., `CN=www.google.com, O=Google LLC, C=US`) |
| Subject Public Key | Public key + algorithm identifier |
| Extensions | Subject Alternative Names (SANs), Key Usage, EKU, CRL/OCSP URLs, etc. |
| Signature | CA's digital signature over all the above fields |

**Certificate Revocation:**
- **CRL (Certificate Revocation List)**: CA publishes list of revoked certificates; clients download periodically — can be stale
- **OCSP (Online Certificate Status Protocol)**: Real-time query to CA for certificate status — introduces latency
- **OCSP Stapling**: Server fetches its own OCSP response, staples it to TLS handshake — efficient

**Certificate chain (trust hierarchy):** Root CA → Intermediate CA → End-entity certificate. Browsers/OSes ship with pre-trusted root CA certificates.

**PGP web of trust**: Alternative to hierarchical PKI. Users sign each other's keys at "key-signing parties." Trust is distributed rather than centralized. Each user decides which keys to trust based on transitive trust chains.

---

## 18. Security — End-Point Authentication

**Goal**: One entity proves its identity to another over a network using only exchanged messages. Runs before data transfer begins.

### 18.1 Authentication Protocol Evolution

| Protocol | Mechanism | Vulnerability |
|----------|-----------|---------------|
| **ap1.0** | "I am Alice" (just a claim) | Trivial impersonation — anyone can claim to be Alice |
| **ap2.0** | Use Alice's known IP address | IP spoofing — attacker can put Alice's IP in any packet |
| **ap3.0** | Alice sends secret password | Eavesdropping — password captured in plaintext (Telnet, FTP) |
| **ap3.1** | Alice sends encrypted password | **Replay attack** — Trudy records encrypted password, replays it later; doesn't need to know the plaintext |
| **ap4.0** | Nonce-based (correct) | No known practical attack |

### 18.2 Nonce-Based Authentication (ap4.0)

A **nonce** is a number used **exactly once** in a protocol run — provides liveness (proves the other party is responding in real-time).

**Protocol:**
```
Alice → Bob:    "I am Alice"
Bob   → Alice:  Nonce R  (freshly generated random value)
Alice → Bob:    K_AB(R)  (Alice encrypts nonce with shared key)
```

**Why it works:**
- **Proves identity**: Only someone knowing K_AB can produce K_AB(R)
- **Proves liveness**: R was just generated by Bob — a recorded replay would use a different R and fail
- **Replay-proof**: Old recorded message K_AB(R_old) will not match current K_AB(R_new)

**Nonces in protocols:**
- **TLS**: Client nonce + server nonce protect against connection replay attacks
- **WPA2 four-way handshake**: Two nonces for mutual authentication
- **IPsec IKE**: DH nonces in Phase 1
- **4G AKA**: Authentication token proves network knows shared secret; response proves device knows it

---

## 19. Security — TLS (Transport Layer Security)

### 19.1 Overview

**TLS (Transport Layer Security)** enhances TCP with: confidentiality, message integrity, server authentication, and client authentication. Originally SSL (Secure Sockets Layer, Netscape). Standardized as TLS 1.0 (RFC 2246), TLS 1.2 (RFC 5246), TLS 1.3 (RFC 8446).

Used by: all HTTPS traffic, Gmail, e-commerce, banking. Identified by `https://` and the padlock icon.

**TLS sits as a sublayer between the application and TCP.** From the developer's perspective, it's a transport protocol providing secure TCP-like services via a nearly identical socket API.

### 19.2 TLS Keys Derived from Handshake

Four keys are derived from the Master Secret (MS) for each session:

| Key | Direction | Use |
|-----|-----------|-----|
| E_c | Client → Server | Session encryption key |
| M_c | Client → Server | HMAC (integrity) key |
| E_s | Server → Client | Session encryption key |
| M_s | Server → Client | HMAC (integrity) key |

Using separate keys for each direction and for encryption vs. integrity provides defense-in-depth.

### 19.3 TLS 1.2 Handshake (Detailed)

```
Client                                         Server
  |                                              |
  |──── ClientHello ─────────────────────────►  |
  |  [TLS version, client nonce, cipher suites, |
  |   compression methods]                      |
  |                                              |
  |◄─── ServerHello ─────────────────────────── |
  |  [TLS version, server nonce, chosen cipher  |
  |   suite, server certificate]                |
  |                                              |
  | [Client verifies certificate:               |
  |  - Checks CA signature                      |
  |  - Checks hostname matches                  |
  |  - Checks not expired/revoked]              |
  |                                              |
  |──── ClientKeyExchange ───────────────────►  |
  |  [Pre-Master Secret (PMS), encrypted with   |
  |   server's public key from certificate]     |
  |                                              |
  | [Both derive Master Secret:                 |
  |  MS = PRF(PMS, client_nonce, server_nonce)  |
  |  Both derive 4 keys from MS]               |
  |                                              |
  |──── ChangeCipherSpec + Finished ──────────► |
  |  [HMAC over all handshake messages so far]  |
  |                                              |
  |◄─── ChangeCipherSpec + Finished ─────────── |
  |  [Server's HMAC over all handshake messages]|
  |                                              |
  |══════ Encrypted Application Data ══════════|
```

**Step 1 (ClientHello):** Client sends list of supported cipher suites + client nonce
**Step 2 (ServerHello):** Server selects cipher suite + sends certificate + server nonce
**Step 3 (Certificate Verify):** Client verifies certificate chain against trusted root CAs
**Step 4 (Key Exchange):** Client generates Pre-Master Secret (PMS), encrypts with server's public key
**Step 5 (Derivation):** Both derive MS from PMS + both nonces. Slice MS → 4 session keys + 2 IVs
**Step 6 (Finished):** Client sends HMAC over all handshake messages — **prevents downgrade attacks**
**Step 7:** Server sends its own HMAC over all handshake messages it has seen

**Why nonces?** Without nonces, Trudy could record an entire TLS session and replay it later (connection replay attack). With nonces, encryption keys change each session → old replays fail integrity checks.

**Why Finished message (HMAC of handshake)?** In Step 1, the cipher suite list is sent in cleartext. Trudy could delete strong cipher suites, forcing weak encryption. The Finished message's HMAC detects any tampering with the negotiation — if client and server compute different HMACs, inconsistency is detected and connection is aborted.

### 19.4 TLS 1.3 Improvements

TLS 1.3 (RFC 8446, 2018) makes significant security improvements:

| Feature | TLS 1.2 | TLS 1.3 |
|---------|---------|---------|
| **Handshake RTTs** | 2 RTTs | 1 RTT (or 0-RTT for resumption) |
| **Key exchange** | RSA or DHE/ECDHE | Only ECDHE (forward secrecy mandatory) |
| **Cipher suites** | Many (including weak ones) | Only 5 strong AEAD suites (AES-GCM, ChaCha20-Poly1305) |
| **Forward secrecy** | Optional | **Required** |
| **Downgrade protection** | Finished message | Signed handshake, synthetic random values |
| **RSA key transport** | Allowed | **Removed** |
| **Export cipher suites** | Possible (legacy) | **Removed** |
| **CBC mode** | Allowed | **Removed** |
| **Handshake encryption** | Starts after Finished | Starts after ServerHello (certificate encrypted) |

### 19.5 TLS Record Protocol

After handshake, data is sent as **TLS records**:

```
| Type (1 byte) | Version (2 bytes) | Length (2 bytes) | Encrypted Data + HMAC |
```

- **Type**: `20` = ChangeCipherSpec, `21` = Alert, `22` = Handshake, `23` = Application Data
- **Length field**: used to extract individual TLS records from TCP byte stream
- **Data + HMAC are encrypted** with session key E_c or E_s
- **Sequence numbers** are included in HMAC calculation to prevent record reordering/replay

**Truncation attack defense**: If Alice receives a TCP FIN before receiving a TLS closure alert (type 21), she knows the connection was abnormally terminated — a potential attack.

### 19.6 Certificate Validation Attacks

| Attack | Description |
|--------|-------------|
| **Man-in-the-Middle** | Attacker presents their own certificate for the server; only works if victim ignores certificate warnings |
| **CA compromise** | Attacker compromises a CA → issues fake certificates for any domain (e.g., DigiNotar 2011 — issued fake *.google.com certs to Iran) |
| **Certificate pinning bypass** | App pins certificate but update introduces new cert without proper validation |
| **HSTS bypass** | Victim visits HTTP before HTTPS on first visit; SSLstrip downgrades to HTTP |
| **SNI leakage** | TLS 1.2 sends server hostname (SNI) in cleartext during handshake → reveals destination to network observer; TLS 1.3 has Encrypted Client Hello (ECH) to fix this |

---

## 20. Security — IPsec & VPNs

### 20.1 Overview

**IPsec** provides security at the **network layer** — all datagrams between two network entities are authenticated, encrypted, and integrity-checked. Provides "blanket coverage" — all traffic is protected regardless of application.

**Services provided:**
- **Confidentiality**: payload encrypted
- **Source authentication**: verifies packet origin
- **Data integrity**: detects any modification
- **Replay attack prevention**: sequence numbers prevent old packets being replayed

**Use case**: Site-to-site VPNs, remote access VPNs, host-to-host secure communication.

### 20.2 Two IPsec Protocols

| Protocol | Authentication | Encryption | Use Case |
|----------|---------------|-----------|---------|
| **AH (Authentication Header)** | Yes | No | Authentication/integrity only; rarely used |
| **ESP (Encapsulation Security Payload)** | Yes | Yes | Confidentiality + authentication; predominant choice |

**Protocol numbers**: AH = **51**, ESP = **50** (in the IP Protocol field).

### 20.3 Security Associations (SAs)

Before sending IPsec data, the two endpoints create a **Security Association (SA)** — a unidirectional logical connection.

**SA state (stored in Security Association Database, SAD):**
- **SPI (Security Parameter Index)**: 32-bit identifier for the SA
- Source and destination interface IP addresses
- Encryption algorithm (e.g., 3DES-CBC, AES-CBC)
- Encryption key
- Integrity algorithm (e.g., HMAC-MD5, HMAC-SHA1)
- Authentication key

**Two SAs** needed for bidirectional communication (one per direction).

**Security Policy Database (SPD)**: Determines *which* traffic should be IPsec-processed and which SA to use. SAD tells *how*; SPD tells *what*.

### 20.4 IPsec Tunnel Mode Datagram Format

In **tunnel mode** (used for VPNs), the entire original IP datagram is encapsulated:

```
[New IP Header][ESP Header][Original IP Header][Original Payload][ESP Trailer][ESP MAC]
                |___________________________________ Encrypted __________________|
                |______________ Authenticated (MAC covers) ______________________|
```

**New IP header**: Source = tunnel entry point (R1), Destination = tunnel exit point (R2). Protocol = **50** (ESP).

**ESP Header** (8 bytes):
- SPI (32 bits): identifies which SA to use for decryption
- Sequence Number (32 bits): for replay attack prevention

**ESP Trailer**: Padding + Pad Length + Next Header (protocol of original payload: 6=TCP, 17=UDP)

**What IPsec hides from an eavesdropper between R1 and R2:**
- Original payload (TCP/UDP/ICMP) — encrypted
- Original IP source (172.16.1.17) — encrypted inside
- Original IP destination (172.16.2.48) — encrypted inside
- Transport protocol type — encrypted in Next Header
- Only visible: R1's IP (200.168.1.100), R2's IP (193.68.2.23), and that ESP (protocol 50) is used

**R2 processing on receiving IPsec datagram:**
1. See Protocol=50 → apply ESP processing
2. Use SPI to look up SA in SAD
3. Verify MAC over the "enchilada"
4. Verify sequence number (replay check)
5. Decrypt using SA's keys and algorithm
6. Strip padding → recover original IP datagram
7. Forward to destination

### 20.5 IKE — Internet Key Exchange

**RFC 5996.** Automated key management for IPsec — establishes SAs dynamically, negotiates algorithms, distributes keys. Uses certificates (public key crypto) for authentication.

**IKE Phase 1** (establishes a secure IKE channel):
- First 2 messages: Diffie-Hellman exchange → create bi-directional **IKE SA** (encrypted+authenticated channel between R1 and R2)
- **Note**: RSA private keys are NOT used yet — identities not yet revealed
- Also derives **master secret** from which Phase 2 keys will be derived
- Second 2 messages (sent over encrypted IKE SA): Sides reveal identities (sign messages with RSA private keys), negotiate IPsec algorithms

**IKE Phase 2** (creates IPsec SAs):
- Creates one SA per direction
- Establishes encryption + authentication keys for each SA
- Uses symmetric crypto only (no public key) → fast; can generate many SAs cheaply

**Why two phases?** Computational efficiency: Phase 2 avoids expensive public-key operations.

### 20.6 VPN Architecture

**Site-to-site VPN (Figure 8.27):**
- Gateway routers at each office have IPsec configured
- Internal traffic (within a site) = vanilla IPv4 — no IPsec
- Inter-site traffic (through Internet) = IPsec tunnel mode
- External traffic (to public Internet) = vanilla IPv4 — no IPsec
- Traveling employees: laptop configured with IPsec software → creates SA to HQ gateway

---

## 21. Security — Wireless & Cellular Security

### 21.1 Why Wireless Security Is Critical

Wireless is inherently sniffable — any device within range can receive all transmitted frames. Authentication AND encryption are both required.

### 21.2 WEP — Broken

**WEP (Wired Equivalent Privacy)**: Original 802.11 security. Completely broken:
- RC4 stream cipher with static keys — key can be recovered from ~5,000 packets
- Flawed IV (Initialization Vector) reuse → key inference attacks [Fluhrer 2001]
- No mutual authentication — only the AP authenticates clients, not vice versa
- Public exploit tools available; do not use WEP

### 21.3 WPA2 — Current Standard

**WPA2** (IEEE 802.11i): Replaced WEP. Mandates **AES** encryption. Based on four-way handshake.

**Components:**
- **Mobile device (M)** — the WiFi client
- **Access Point (AP)** — the wireless access point
- **Authentication Server (AS)** — RADIUS server verifying credentials

**WPA2 Four-Way Handshake (simplified):**
```
M ←────── Nonce_AS ──────── AS       Step a: AS sends nonce to M
M ──── HMAC_signed(Nonce_M, K_{AS-M}) ──► AS  Step b: M sends its nonce + HMAC proving it knows shared secret
                                              [Both now derive K_{M-AP} from Nonce_AS, Nonce_M, K_{AS-M}, MACs]
M ←─── AS informs AP of K_{M-AP} ─── AS      Step 3: AS distributes session key to AP
[Frames between M and AP encrypted with K_{M-AP} using AES]
```

**Key exchange protocols:**
- **EAP (Extensible Authentication Protocol, RFC 3748)**: Message format between M and AS
- **EAPoL (EAP over LAN)**: Encapsulates EAP over 802.11 link (M ↔ AP)
- **RADIUS**: Re-encapsulates EAP over UDP/IP (AP → AS)

**WPA3** (2018): Addresses KRACK attack [Vanhoef 2017] — nonce reuse vulnerability in WPA2 four-way handshake. Uses **SAE (Simultaneous Authentication of Equals)** instead of PSK handshake for personal mode. Longer key lengths.

### 21.4 4G/5G Authentication and Key Agreement (AKA)

**Components:**
- **Mobile device (M)** — the phone/device
- **Base Station (BS)** — cell tower
- **MME (Mobility Management Entity)** — core network authentication node
- **HSS (Home Subscriber Service)** — home network database with subscriber credentials

**4G AKA Protocol:**
1. M sends IMSI to MME → MME sends IMSI to HSS
2. HSS computes authentication token (encrypted using shared secret K_{HSS-M}) + expected response (xres_HSS)
3. M receives auth_token → verifies it (proves HSS knows the shared secret → **network authentication**)
4. M computes res_M using K_{HSS-M} → sends to MME
5. MME compares res_M with xres_HSS → if match → **device authentication complete**
6. Keys derived for data plane and control plane encryption using AES

**5G improvements over 4G:**
- Authentication decision moves toward home network (reduces visited network's power)
- IMSI encrypted with home network's public key (never transmitted in cleartext → prevents IMSI catchers / IMSI grabbers / stingrays)
- Supports multiple new auth protocols for IoT

---

## 22. Security — Firewalls

### 22.1 Firewall Goals

A **firewall** sits between the organization's internal network and the Internet, controlling what traffic passes:
1. **All traffic in/out passes through the firewall** (single chokepoint)
2. **Only authorized traffic (per security policy) is allowed** through
3. **The firewall itself is immune to penetration** (otherwise it provides false security)

### 22.2 Type 1: Traditional (Stateless) Packet Filter

Examines each packet **in isolation** based on header fields. Per-packet decision, no memory of previous packets.

**Can filter on:**
- Source/destination IP address
- IP protocol type (TCP=6, UDP=17, ICMP=1)
- TCP/UDP source and destination port
- TCP flag bits (SYN, ACK, etc.)
- ICMP message type/code
- Ingress/egress interface

**Example ACL (organization 222.22/16):**

| Action | Src IP | Dst IP | Protocol | Src Port | Dst Port | TCP Flags |
|--------|--------|--------|----------|---------|---------|-----------|
| allow | 222.22/16 | outside | TCP | >1023 | 80 | any |
| allow | outside | 222.22/16 | TCP | 80 | >1023 | ACK |
| allow | 222.22/16 | outside | UDP | >1023 | 53 | — |
| allow | outside | 222.22/16 | UDP | 53 | >1023 | — |
| deny | all | all | all | all | all | all |

**ACK bit filtering**: First TCP segment (SYN) has ACK=0; all subsequent segments have ACK=1. Rule to block inbound connections: **drop all incoming segments with ACK=0**. This blocks external parties from initiating connections while allowing responses to internally-initiated connections.

**Weakness**: Stateless filter cannot distinguish a valid ACK in an ongoing connection from an attacker's crafted ACK packet with source port 80. Both match rule 2. A stateful filter closes this gap.

### 22.3 Type 2: Stateful Packet Filter

Tracks **all ongoing TCP connections** in a **connection table**. Only allows returning traffic if a matching outbound connection exists.

**Connection table tracks:** {Source IP, Dest IP, Source Port, Dest Port} for each established TCP connection.

**Enhanced ACL adds "Check Connection" column:**
| Action | Src | Dst | Protocol | Src Port | Dst Port | Flags | Check Connection |
|--------|-----|-----|----------|---------|---------|-------|-----------------|
| allow | outside | 222.22/16 | TCP | 80 | >1023 | ACK | ✓ |
| allow | outside | 222.22/16 | UDP | 53 | >1023 | — | ✓ |

**Example**: Attacker sends packet with Src Port=80, ACK=1. Firewall checks connection table — no matching entry found → **packet rejected**. A stateless filter would have allowed it.

### 22.4 Type 3: Application Gateway (Proxy Firewall)

Makes filtering decisions based on **application-layer data** — the only way to enforce user-level policies (e.g., "only user Alice can Telnet out").

**How it works (Telnet example):**
1. Router's packet filter blocks all Telnet connections EXCEPT those from the application gateway's IP
2. Internal user wanting to Telnet outside must first connect to the gateway
3. Gateway authenticates user (prompts for username/password)
4. If authorized: gateway opens its own Telnet connection to external host
5. Gateway relays data in both directions — acts as Telnet server (to internal user) AND Telnet client (to external host)

**Common application gateways:** HTTP proxy (web filtering), mail gateway (spam/AV filtering), DNS proxy

**Disadvantages:**
- Different gateway process required for each application
- Performance overhead (all data relayed through gateway process)
- More complex configuration

### 22.5 Firewall Limitations

- **Insider attacks**: Firewall only inspects traffic crossing the perimeter — internal threats bypass it
- **Encrypted traffic**: Firewalls cannot inspect encrypted (TLS) payloads without TLS interception/decryption (man-in-the-middle with trusted certificate)
- **IP tunneling**: Attackers can tunnel non-HTTP protocols through HTTP on port 80 to bypass port-based filtering
- **Application-layer attacks**: Traditional packet filters cannot detect SQL injection, XSS, or other application-layer attacks in HTTP traffic
- **Zero-day exploits**: New attack patterns not yet in rules

### 22.6 DMZ (Demilitarized Zone)

A common architecture places public-facing servers (Web, DNS, email) in a **DMZ** — a network segment between two firewalls:

```
Internet → [Outer Firewall] → DMZ (Web/DNS/Email servers) → [Inner Firewall] → Internal Network
```

- Outer firewall: allows inbound HTTP(S)/DNS/SMTP to DMZ servers; blocks all else
- Inner firewall: prevents compromised DMZ servers from reaching internal network

---

## 23. Security — Intrusion Detection Systems (IDS)

### 23.1 IDS vs. IPS vs. Firewalls

| System | What It Does | Action on Detection |
|--------|-------------|---------------------|
| **Firewall** | Filters based on header fields (IP, TCP, UDP) | Drop/allow per rule |
| **IDS** | Deep packet inspection — examines payload too | **Alert only** (generate notification) |
| **IPS** | Same as IDS but can act | **Block/drop** suspicious traffic |

**Why IDS in addition to firewalls?** Firewalls operate on headers only. Many attacks (e.g., SQL injection, XSS, buffer overflows) are in the application payload — invisible to packet filters. IDS performs **deep packet inspection (DPI)**.

### 23.2 Types of IDS

#### Signature-Based IDS
- Maintains a **database of attack signatures** — each signature = rules describing known attack patterns
- Compares each packet (or packet sequence) against all signatures
- **Match found** → generate alert
- Signature examples:
  - "ICMP Echo Request (Type 8) with dsize=0" → nmap ping sweep
  - "TCP SYN to port 1433 with payload containing 'xp_cmdshell'" → SQL injection
  - "HTTP GET /etc/passwd" → directory traversal

**Limitations:**
- **Blind to new/zero-day attacks** — no signature = no detection
- **False positives** — benign traffic may match signatures
- **Evasion techniques**: attackers fragment packets to split signature across fragments, encode payloads to bypass string matching, use polymorphic malware

#### Anomaly-Based IDS
- Builds **baseline statistical model** of normal traffic during a learning period
- Detects deviations from baseline: sudden ICMP flood, exponential growth in port scan activity, unusual data volumes, unexpected protocols
- **Advantages**: Can detect new attacks with no prior signature
- **Challenges**: Extremely difficult to define "normal" → high false positive rate; attackers can "train" the baseline during learning period (slow attack during baseline)

**Most deployed IDS systems** are primarily signature-based with some anomaly features.

### 23.3 Snort — Open Source IDS

**Snort** [snort.org]: Most widely deployed IDS. Open source. Runs on Linux/UNIX/Windows. Uses libpcap.

**Snort signature syntax:**
```
alert icmp $EXTERNAL_NET any -> $HOME_NET any
(msg:"ICMP PING NMAP"; dsize: 0; itype: 8;)
```
Breakdown:
- `alert`: Generate an alert when matched
- `icmp`: Protocol to match
- `$EXTERNAL_NET any -> $HOME_NET any`: Source network:port → Destination network:port
- `msg:"ICMP PING NMAP"`: Alert message
- `dsize: 0`: Payload size = 0 bytes
- `itype: 8`: ICMP type = 8 (Echo Request)

**How this detects nmap**: nmap's ping sweep uses ICMP Echo Requests with empty payloads (dsize=0). Normal pings have a payload.

**Community advantage**: Snort has a large community. New attack signatures typically available within hours of a new attack being documented.

### 23.4 IDS Deployment Architecture

```
                    IDS Sensor 1
Internet ──────────────────────────────► Internal Network
         |         IDS Sensor 2        |
[Perimeter       (off mirrored port)   |
 Firewall]   [IDS Central Processor]   [Inner Firewall]
                       |               DMZ
                [Alert Database]     (IDS Sensor 3)
                [Admin Console]
```

**Deployment considerations:**
- **Traffic volume**: IDS must compare each packet against thousands of signatures — computationally expensive; high-speed networks may need multiple sensors
- **Placement**: Monitor at network perimeter, inside DMZ, on critical internal segments
- **SPAN/mirror ports**: Switch port mirroring copies all traffic to IDS sensor without affecting the forwarded traffic
- **Encryption challenge**: IDS cannot inspect TLS-encrypted payloads without TLS interception (same limitation as firewalls)

---

## 24. Quick Reference: Ports & Protocol Numbers

### Well-Known TCP/UDP Ports

| Port | Protocol | Transport | Security Notes |
|------|----------|-----------|----------------|
| 20/21 | FTP (data/control) | TCP | Cleartext; use SFTP or FTPS instead |
| 22 | SSH | TCP | Encrypted remote access |
| 23 | Telnet | TCP | Cleartext; completely replace with SSH |
| 25 | SMTP | TCP | Email transmission; use STARTTLS |
| 53 | DNS | UDP (TCP for zone transfers) | DNS amplification DDoS; cache poisoning |
| 67/68 | DHCP (server/client) | UDP | Rogue DHCP attacks |
| 80 | HTTP | TCP | Cleartext; redirect to HTTPS |
| 110 | POP3 | TCP | Cleartext email retrieval |
| 123 | NTP | UDP | NTP amplification DDoS |
| 143 | IMAP | TCP | Email retrieval |
| 161/162 | SNMP (agent/manager) | UDP | Community string attacks; use SNMPv3 |
| 179 | BGP | TCP | BGP hijacking; use MD5 auth or BGPsec |
| 389 | LDAP | TCP | Directory access; use LDAPS (636) |
| 443 | HTTPS | TCP | HTTP over TLS |
| 445 | SMB | TCP | EternalBlue exploit; ransomware propagation |
| 500 | IKE (IPsec) | UDP | VPN key exchange |
| 514 | Syslog | UDP | Cleartext log shipping |
| 636 | LDAPS | TCP | LDAP over TLS |
| 993 | IMAPS | TCP | IMAP over TLS |
| 995 | POP3S | TCP | POP3 over TLS |
| 1194 | OpenVPN | UDP/TCP | VPN |
| 1433/1434 | MSSQL | TCP/UDP | Slammer worm (UDP 1434); SQL injection |
| 3306 | MySQL | TCP | Database attacks |
| 3389 | RDP | TCP | BlueKeep exploit; brute force |
| 4500 | IPsec NAT-T | UDP | IPsec through NAT |
| 8080/8443 | HTTP/HTTPS alt | TCP | Alternative web ports; filter if not needed |

### IP Protocol Field Values

| Value | Protocol | Security Relevance |
|-------|---------|-------------------|
| 1 | ICMP | Ping sweeps, traceroute, ICMP tunneling |
| 6 | TCP | Most application protocols |
| 17 | UDP | Amplification DDoS, spoofing |
| 41 | IPv6-in-IPv4 | Tunneling; can bypass some IPv4-only filters |
| 47 | GRE | Tunneling; can encapsulate arbitrary protocols |
| 50 | ESP (IPsec) | VPN traffic; breaks NAT without NAT-T |
| 51 | AH (IPsec) | IPsec authentication only |
| 89 | OSPF | Interior gateway protocol |

### ICMP Quick Reference

| Type | Code | Name | Security Use |
|------|------|------|-------------|
| 0 | 0 | Echo Reply | Ping response; covert channel |
| 3 | 0–7 | Destination Unreachable | Port/host scanning; block outbound to prevent mapping |
| 5 | 0/1 | Redirect | Block inbound — MITM redirect attack vector |
| 8 | 0 | Echo Request | Ping sweep; ICMP tunneling; block inbound |
| 11 | 0 | TTL Exceeded | Traceroute; allow outbound for PMTUD |
| 13 | 0 | Timestamp Request | Block — enables remote time-based fingerprinting |

---

*Notes compiled from Kurose & Ross, Computer Networking: A Top-Down Approach, 8th Edition*  
*Focused on topics relevant to cybersecurity engineering: protocol internals, attack surfaces, and defense mechanisms*
