# Disclaimer

This repository documents a passive OSINT investigation conducted entirely using publicly available data sources. No active scanning, penetration testing, or unauthorized access was performed against any system.

## Data Sources

Every piece of data in this investigation came from public sources:

- **RIPE RIS** (Routing Information Service) -- publicly available BGP routing data collected by route collectors at Internet Exchange Points worldwide
- **PeeringDB** -- public database of network interconnection data
- **ip-api.com** -- public IP geolocation service
- **Meta's official statements** -- publicly posted on Threads and other platforms
- **Cloudflare route leak data** -- inadvertently made public during a BGP misconfiguration on January 22, 2026, captured by RIPE RIS collectors

## No Active Scanning

At no point during this investigation did we:

- Send traffic to Meta's infrastructure
- Attempt to access internal systems or APIs
- Perform port scanning, vulnerability scanning, or active reconnaissance
- Exploit any vulnerability
- Access non-public data

BGP data is inherently public -- it's how the internet's routing system works. Analyzing it is equivalent to reading a publicly posted bulletin board.

## Responsible Disclosure

The infrastructure vulnerabilities identified in this report (unauthenticated password reset API, uneven load distribution) were already public knowledge following Meta's own acknowledgment of the incident on January 11, 2026.

## Purpose

This research was conducted for educational and defensive security purposes. Understanding how application-layer attacks manifest in routing data helps network operators and security teams detect and respond to similar incidents.

## No Liability

The author accepts no responsibility for misuse of the techniques or findings described here. This material is provided as-is for educational purposes only.
