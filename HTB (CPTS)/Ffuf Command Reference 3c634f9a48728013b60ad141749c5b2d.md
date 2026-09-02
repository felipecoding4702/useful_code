# Ffuf Command Reference

---

## 1. Directory Fuzzing

**Use when:** you want to discover hidden directories on a target web server.

```bash
ffuf -w /opt/useful/seclists/Discovery/Web-Content/directory-list-2.3-small.txt:FUZZ \
     -u http://exmaple.com/FUZZ
     # w -> For worlist
     # u -> Url
```

---

## 2. Extension Fuzzing

**Use when:** you've found a directory but don't know what file extension the site uses (`.php`, `.aspx`, `.html`, etc.).

```bash
ffuf -w /opt/useful/seclists/Discovery/Web-Content/web-extensions.txt:FUZZ \
     -u http://example.com/blog/indexFUZZ 
     # A valid way to check what kinf of service is running on the backend
     # Although it may be enought to check the server. If it is apache or something else
```

---

## 3. Page Fuzzing

**Use when:** you know the extension and want to discover specific files/pages inside a directory.

```bash
ffuf -w /opt/useful/seclists/Discovery/Web-Content/directory-list-2.3-small.txt:FUZZ \
     -u http://example.com/blog/FUZZ.php
     
     #Once we know the extension the server type, we may fuzz for file names
    
```

---

## 4. Recursive Fuzzing

**Use when:** the site has multiple nested directories and you want to automate directory → file discovery in one pass instead of running fuzzing manually at every level.

```bash
ffuf -w /opt/useful/seclists/Discovery/Web-Content/directory-list-2.3-small.txt:FUZZ \
     -u http://SERVER_IP:PORT/FUZZ \
     -recursion -recursion-depth 1 -e .php -v
     
     # -recursion and recursion-depth do the trick
     # -e does the trick for us, to set and extension for the page we look for
```

---

## 5. Sub-domain Fuzzing

**Use when:** you want to discover public sub-domains of a domain (e.g. `*.example.com`) that have public DNS records.

```bash
ffuf -w /opt/useful/seclists/Discovery/DNS/subdomains-top1million-5000.txt:FUZZ \
     -u https://FUZZ.example.com/
     #Just check the position of FUZZ
```

---

## 6. Vhost Fuzzing

Different from a subdomain, Vhost mean that one Server may contain different domains running on it. That may the case of subdomains with different IPs or completely different websites. 

Where the VHOSTs get differentiated by the Header Host.

```bash
ffuf -w /opt/useful/seclists/Discovery/DNS/subdomains-top1million-5000.txt:FUZZ \
     -u http://academy.htb:PORT/ \
     -H 'Host: FUZZ.academy.htb'
     
     # We Iterate possible Hosts that may be behind the server
     # Sometimes non public ones may appear
     
```

---

## 7. Filtering Results

**Use when:** default status-code matching isn't enough to separate real hits from noise (e.g. everything returns `200`).

```bash
ffuf -w wordlist.txt:FUZZ \
     -u http://academy.htb:PORT/ \
     -H 'Host: FUZZ.academy.htb' \
     -fs 900
     
     # Most important ones are -mc, mf, fs, fc, ac
     # F* (Filter out) M* (Match)
```

| Flag | Purpose |
| --- | --- |
| `-mc` | Match specific HTTP status codes (or `all`) |
| `-ms` | Match a specific response size |
| `-mw` | Match a specific word count |
| `-ml` | Match a specific line count |
| `-mr` | Match a regex pattern in the response |
| `-fc` | Filter OUT specific status codes |
| `-fs` | Filter OUT a specific response size |
| `-fw` | Filter OUT a specific word count |
| `-fl` | Filter OUT a specific line count |
| `-fr` | Filter OUT responses matching a regex |

---

## 8. Parameter Fuzzing (Different Methods)

### 8.1 GET Parameter Discovery

**Use when:** finding unknown parameter names in the query string.

```bash
ffuf -w /opt/useful/seclists/Discovery/Web-Content/burp-parameter-names.txt:FUZZ \
     -u http://SERVER_IP:PORT/admin/admin.php?FUZZ=key \
     -fs 2287
```

- `FUZZ` replaces the parameter *name*; filter out the baseline "invalid parameter" response size with `fs`.

### 8.2 GET Parameter Value Fuzzing

**Use when:** you know the parameter name and want to fuzz its *value* (e.g. IDs, flags).

```bash
ffuf -w /opt/useful/seclists/Fuzzing/4-digit-year-dates.txt:FUZZ \
     -u http://SERVER_IP:PORT/admin/admin.php?id=FUZZ \
     -fs 2287
```

### 8.3 POST Data / Body Parameter Fuzzing

**Use when:** the parameter is submitted via POST body instead of the URL (e.g. login forms, JSON APIs).

```bash
ffuf -w /opt/useful/seclists/Discovery/Web-Content/burp-parameter-names.txt:FUZZ \
     -u http://SERVER_IP:PORT/admin/admin.php \
     -X POST \
     -d 'FUZZ=key' \
     -H 'Content-Type: application/x-www-form-urlencoded' \
     -fs 2287
```

- `X POST` — sets the HTTP method.
- `d` — sets the POST body; place `FUZZ` inside it for the param name or value.

**JSON body example:**

```bash
ffuf -w wordlist.txt:FUZZ \
     -u http://SERVER_IP:PORT/api/login \
     -X POST \
     -d '{"username":"admin","password":"FUZZ"}' \
     -H 'Content-Type: application/json' \
     -fc 401
```

### 8.4 Header Fuzzing

**Use when:** fuzzing values injected via HTTP headers — auth tokens, custom headers, or vhost-style headers (see Section 6).

```bash
ffuf -w wordlist.txt:FUZZ \
     -u http://SERVER_IP:PORT/ \
     -H 'X-API-Key: FUZZ' \
     -fc 403
```

- `H` can be repeated for multiple headers; put `FUZZ` in whichever header value you're testing (e.g. `Authorization`, `X-Forwarded-For`, custom API headers).

### Quick Reference: Core HTTP Option Flags

| Flag | Purpose |
| --- | --- |
| `-X` | HTTP method (default: `GET`) |
| `-d` | POST/body data |
| `-H` | Add a header (`"Name: Value"`); repeatable |
| `-b` | Cookie data (`"NAME1=VALUE1; NAME2=VALUE2"`) |
| `-recursion` / `-recursion-depth` | Enable and cap recursive scanning |

---