# Information Gathering

## Overview

Web Reconnaissance is the process of systematically collecting information about a target website or web application before any deeper analysis or exploitation.

Goals:

- **Assets** — web pages, subdomains, IPs, technologies
- **Discover hidden info** — backup files, config files, internal docs
- **Analyse attack surface** — technologies, misconfigs, entry points
- More

---

[CS176A_Network_Security_Notes.md](Information%20Gathering/CS176A_Network_Security_Notes.md)

## Problem

The Noise! It alerts the system that an reccoinanse is taking place.

| Technique | Tools | Detection Risk |
| --- | --- | --- |
| Port Scanning | Nmap | High |
| Vulnerability Scanning | Nessus | High |
| Network Mapping | Nmap | Medium-High |
| Banner Grabbing | Netcat | Low |
| OS Fingerprinting | Nmap `-O` | Low |
| Service Enumeration | Nmap `-sV` | Low |
| Web Spidering | Burp Suite Spider, OWASP ZAP | Low-Medium |

---

## Passive Reconnaissance

No direct interaction — uses publicly available information. **Very low detection risk**.

| Technique | Tools |
| --- | --- |
| Search Engine Queries | Google, Shodan, DuckDuckGo |
| WHOIS Lookups | `whois`, online services |
| DNS Analysis | `dig`, `dnsenum`, `fierce`, `dnsrecon` |
| Web Archive Analysis | Wayback Machine |
| Social Media Analysis | LinkedIn, Twitter, OSINT tools |
| Code Repositories | GitHub, GitLab |

---

## WHOIS

Info about a Domain, such as domian main IP details, who manages it…

```bash
whois www.inlanefreight.com
```

Where it may help in cases like:

- Phishing Investigation
- Malware Analysis
- Threat Intelligence

WHOIS can reveal:

- **Registrar** — who manages the domain registration
- **Creation/Expiry date** — how old the domain
- **Registrant** — owner name, org, email, address (often hidden by privacy services)
- **Name servers** — who handles DNS for the domain
- **Domain status** — transfer/delete protections

Combine with other tools( Shodan, logs…)  to build a full picture!

## Subdomains

Responsible for organizing, segmenting the Domain in functionalities of a website.

Subdomain might mean new filters or updates sections before real changes to the production website, Sensitive information and more.

#### Active Enum

Brute-Force

FFUF

```bash
#FFUF 
ffuf -w /opt/useful/seclists/Discovery/DNS/subdomains-top1million-110000.txt -u http://${TARGET} -H "Host: FUZZ.${DOMAIN}"
```

```bash
#subfinder
subfinder -d ${DOMAIN}
```

```bash
#dnsenum 
dnsenum --enum inlanefreight.com -f  /usr/share/seclists/Discovery/DNS/subdomains-top1million-20000.txt 
```

DNS Records

```bash
dig ns domain.com
dig axfr domain.com 
```

#### Passive Enum

SSL/TLS records

```bash
#website that may contain vlauble info
https://crt.sh
```

Google Dork

```bash
# find subdomains
site:*.facebook.com
# find login pages
site:facebook.com inurl:login
...
```

## Virtual Hosts

Similar in syntax to subdomains, but different.

Subdomain → completly different Site (Server/IP)

VHosts → Same server, different folders, looks like different sites but it's all on the same machine under different paths like /var/www/admin/

```bash
gobuster vhost -u http://inlanefreight.htb:41578 -w wordlist.txt --append-domain
# Asks: "does the web server respond differently to Host: web.inlanefreight.htb?"
```

## Certificate Transparency Logs

SSL/TLS are the core of secure communication over the internet, but they can be flawed

Certificate Log: When a CA issues a new Certificate, it must be issued to a CTL so that applications can verify it (Global registry).

At the same time, an attacker can passively enumerate subdomains as they are often under the wing of the same certificate.

### Tools (Websites)

```bash
crt.sh
Censys
```

## Fingerprinting

Extracting details about technologies used on a website.

So you can better target a website

- Misconfigs
- Old versions
- Headers
- …

### Tools

```bash
Wappalyzer # Browser extension for website technologies.
WhatWeb    # Command-line tool for website fingerprinting.
Nmap       # Software versions
wafw00f    # Identifying Web Application Firewalls (WAFs). 

```

```bash
curl -I inlanefreight.com #Headers (check for redirects)
curl -s https://inlanefreight.com | grep '<meta name="generator"'

```

### Nikto

Useful information about a webpage

```bash
nikto -h http://dev.inlanefreight.local -Tuning b. 
# Only run the Software Identification modules.
```

Remember:

CMS lets non technical users manage and publish a website (Dashboard) In comparison to manually writting and coding html, js, etc.

Most CMS websites are Wordpress.

# Web Crawling & Reconnaissance

Automated process of systematically browsing a website by following links — starts at a seed URL and recursively follows all links found. 

Checking the URL linked in the HTML

What crawlers extract:

- Internal/external links, comments, metadata, sensitive files (`.bak`, `.env`, `config.php`, logs)

---

Process

```bash
Try standard files:
      robots.txt # Which area search engines and bots shouldnt access. "Etiquete"
      sitemap.xml # List of all URLs the website owner wants search engines to know about
      /.well-known/ # Metadata and configuration files that the website owner exposes for apps
                
Crawl the HTML
      follow every link found
      extract emails, subdomains, JS files

```

## robots.txt

```bash
# Always check this first
curl http://${TARGET}/robots.txt
```

**Disallowed paths often reveal the most interesting directories**.

```
User-agent: *
Disallow: /admin/
Disallow: /private/
Allow: /public/

Sitemap: https://www.example.com/sitemap.xml
```

From a recon perspective:

- `Disallow` paths → hidden admin panels, backup dirs, sensitive content
- `Sitemap` → full map of indexed pages
- `Crawl-delay` → hints at server sensitivity to traffic

---

## .well-known

```bash
# Check common well-known endpoints
curl https://${TARGET}/.well-known/security.txt
curl https://${TARGET}/.well-known/openid-configuration
```

Standardized directory (`/.well-known/`) that exposes metadata about a site's services and security config.

Useful endpoints:

| URI | What it reveals |
| --- | --- |
| `security.txt` | Security contact info |
| `openid-configuration` | OAuth2/OIDC endpoints, token URLs, supported auth methods |
| `mta-sts.txt` | Email security policy |

`openid-configuration` is the most valuable — exposes authorization endpoints.
Token endpoints, JWKS (crypto keys), supported scopes.

---

## Crawling Tools

After the previous files

```bash
# Most used tool 
python3 ReconSpider.py http://${TARGET}
```

Contains: emails, links, external files JS files, form fields, images, HTML comments.

## Search Engine Discovery

Search Engine Optional Arguments that can filter info a lot better

Operators

```bash
site:example.com                          # limit to domain
inurl:login                               # term in URL
intitle:"confidential"                    # term in page title
filetype:pdf                              # specific file type
ext:conf OR ext:env OR ext:sql            # file extensions
intext:"password reset"                   # term in body text
cache:example.com                         # cached version
```

Example

```bash
example_company inurl:login
```

### Web Archives:

Old verisons of websites(Wayback Machine)

```bash
web.archives.org
```

Lab:

The thought process behind it

```bash
1. Asking for IANA ID

Something the Fingerprinting may(Technologies the website have),
specially ./wellknown/ it returned nothing.
WHOIS in the other hand may bring something useful

2. Softare power the website
curl -I website

3. Directory about Admin
Vhost mention directory inside the same server lets try using the gobuster command

4. After ceawling the system what email did you find
Web crawler

5. also web crawler

```