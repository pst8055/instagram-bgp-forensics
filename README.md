# **BGP Forensics: Instagram Password Reset Flood (January 2026)**

**Reconstructing a live cyberattack timeline using nothing but publicly available routing data.**

---

> On January 9, 2026, someone flooded Instagram's password reset API hard enough to light up BGP route collectors on four continents. This repo documents how I traced the attack from first packet to last email delivery -- entirely through passive OSINT. No active scanning. No special access. Just BGP data and math.

---

## At a Glance

| | |
|---|---|
| **Target ASN** | AS32934 (Meta Platforms) |
| **Incident Date** | January 9, 2026 |
| **Attack Window** | 08:00 - 08:57 UTC (57 minutes) |
| **Peak Z-Score** | **5.43** (extreme statistical anomaly) |
| **BGP Updates at Peak** | **10,228/hr** vs 2,500 baseline (4x) |
| **Updates at Minute Peak** | **1,473/min** at 08:25 UTC |
| **Meta Prefixes Mapped** | **498** across 68 cities, 34 countries |
| **Estimated Emails Triggered** | **~66,000** password reset messages |
| **Methodology** | 100% passive, 100% public sources |

---

## Key Findings

### The Attack Told a Story in BGP Data

**1. Geographic Origin Indicator**
Indonesia's Indosat (AS4761) spiked at 08:23 UTC -- two full minutes before Meta's global peak. That's not a coincidence. The APAC region lit up first, with India following at 08:28 UTC. BGP doesn't tell you who pressed the button, but it tells you where the internet felt it first.

**2. Infrastructure Under Stress**
Madrid's edge node responded at 08:00:19 UTC -- the very first sign of anomalous routing. Los Angeles bore the heaviest load with 6,606 BGP updates, a 33x spike over its baseline. Meta's edge infrastructure was actively redistributing traffic to absorb the flood.

**3. The Cloudflare Route Leak Bonus**
A separate Cloudflare route leak event exposed 498 Meta IPv6 prefixes. I geolocated them to 68 cities across 34 countries, effectively mapping Meta's global edge infrastructure from a single BGP observation window. Dublin leads with 18 prefixes. Singapore, Dallas, London, and Frankfurt round out the top five.

**4. Partner ISP Cascade**
The attack didn't stay in Meta's network. Downstream ISPs showed correlated BGP spikes that tell us exactly where traffic was flowing:

| ISP | ASN | Region | Spike vs Baseline |
|-----|-----|--------|-------------------|
| Bharti Airtel | AS9498 | India | **+581%** |
| Zoho (email) | -- | India | **+419%** |
| Indosat | AS4761 | Indonesia | **+397%** |
| Reliance Jio | AS55836 | India | **+361%** |
| Google Cloud | AS15169 | Global | **+216%** |
| iCloud (email) | -- | Global | **+199%** |
| Telkom Indonesia | AS7713 | Indonesia | **+185%** |
| Claro Brazil | AS28573 | Brazil | **+139%** |

**5. Email Delivery Path Exposed**
Password reset emails flowed through Gmail (+216%), iCloud (+199%), and Zoho (+419%). There's a 32-minute delay between the attack peak and the email delivery peak -- that's Meta's mail queue draining. DE-CIX Mumbai showed a +961.5% traffic increase, making it the most impacted exchange point.

---

## Attack Timeline

```
08:00:19 UTC  Madrid edge node responds first (earliest anomalous update)
    |
08:23 UTC     Indosat (Indonesia) spikes -- FIRST external indicator
    |
08:25 UTC     >>> META GLOBAL PEAK: 1,473 updates/minute <<<
    |
08:27 UTC     Claro Brazil responds (South America propagation)
    |
08:28 UTC     Indian ISPs respond (Bharti +581%, Jio +361%)
    |
08:57 UTC     Google Cloud peaks -- email queue processing complete
    |
~09:00 UTC    BGP activity returns to baseline
```

**Total duration: 57 minutes from first anomalous routing change to stabilization.**

---

## Methodology

All analysis follows a six-phase pipeline. Every phase uses only public data sources and passive observation.

```
+---------------------+     +-------------------------+     +----------------------+
|  PHASE 1            |     |  PHASE 2                |     |  PHASE 3             |
|  Incident Detection |---->|  Timeline               |---->|  Geographic          |
|                     |     |  Reconstruction         |     |  Attribution         |
|  - ASN identification     |  - Hourly drill-down    |     |  - RRC collector     |
|  - Baseline (Jan 1-4)    |  - Minute granularity   |     |    mapping (26 sites)|
|  - Z-score anomaly  |     |  - Event sequencing     |     |  - Partner ASN       |
|    detection         |     |                         |     |    correlation       |
+---------------------+     +-------------------------+     +----------------------+
         |                                                            |
         v                                                            v
+---------------------+     +-------------------------+     +----------------------+
|  PHASE 6            |     |  PHASE 5                |     |  PHASE 4             |
|  Verification       |<----|  Correlation            |<----|  Infrastructure      |
|                     |     |  Analysis               |     |  Mapping             |
|  - Cross-reference  |     |  - Traffic-to-facility  |     |  - IPv6 prefix       |
|    multiple sources |     |    mapping              |     |    geolocation       |
|  - Negative testing |     |  - Statistical          |     |  - PeeringDB facility|
|  - Confidence       |     |    validation           |     |    lookup            |
|    levels           |     |  - Attack flow          |     |  - Cloudflare leak   |
|                     |     |    reconstruction       |     |    analysis          |
+---------------------+     +-------------------------+     +----------------------+
```

**Statistical Approach:**
- Z-score anomaly detection (`|Z| > 2` = significant, `|Z| > 3` = severe)
- Pearson correlation between Meta and partner ASN spikes
- Baseline period: January 1-4 (pre-incident)
- Incident period: January 5-11
- Post-incident: January 12+

---

## Repository Structure

```
instagram-bgp-forensics/
|
+-- BGP_OSINT_Analysis_Report.md       Full 25-page investigation report with
|                                      evidence chains, statistical analysis,
|                                      and verified conclusions
|
+-- scripts/
|   +-- bgp_analysis.py               Core data collection from RIPE RIS API.
|   |                                  Queries AS32934 BGP updates across
|   |                                  configurable time windows, calculates
|   |                                  Z-scores, identifies anomalous periods.
|   |
|   +-- passive_osint_ipv6.py         Geolocates Meta's IPv6 prefixes using
|   |                                  free APIs. Handles the 498 prefixes
|   |                                  exposed in the Cloudflare route leak.
|   |                                  Rate-limited with checkpoint saving.
|   |
|   +-- edge_node_correlation.py      Maps BGP update patterns to Meta's
|   |                                  physical edge infrastructure. Correlates
|   |                                  timing data across route collectors.
|   |
|   +-- edge_node_attack_analysis.py  Reconstructs attack flow by matching
|   |                                  BGP spikes to specific edge nodes.
|   |                                  Produces the minute-level timeline.
|   |
|   +-- geographic_analysis.py        Regional distribution analysis using
|                                      26 RIPE RIS Route Collectors. Maps
|                                      updates to six global regions.
|
+-- data/                             Raw JSON from RIPE RIS API queries.
|                                      Hourly and daily BGP update counts,
|                                      geographic analysis output, partner
|                                      ASN correlation datasets.
|
+-- evidence/                         Extracted key evidence: anomaly
|                                      detection results, partner ASN
|                                      baselines, facility correlations.
|
+-- visualizations/                   Charts and dashboards generated
|                                      from the analysis pipeline.
|
+-- DISCLAIMER.md
+-- LICENSE
+-- .gitignore
```

---

## Data Sources

Everything here comes from public, freely accessible sources. No authentication required, no special access, no active probing of any target infrastructure.

| Source | What It Provides | How It's Used |
|--------|-----------------|---------------|
| **RIPE RIS** (`stat.ripe.net`) | BGP updates, routing history, path analysis | Primary dataset -- all anomaly detection and timeline work |
| **PeeringDB** (`peeringdb.com`) | Facility presence, IXP membership, peering data | Infrastructure mapping -- ties ASNs to physical locations |
| **ip-api.com** | IP geolocation (free tier, rate-limited) | Prefix-to-city mapping for the 498 Meta prefixes |
| **WHOIS / RADB** | ASN registration, ownership records | Verification of network ownership |
| **Hurricane Electric BGP Toolkit** | AS path visualization, prefix lists | Cross-referencing and validation |
| **SEC EDGAR** | Corporate filings (10-K, property disclosures) | Verifying Meta-owned data center locations |
| **Certificate Transparency** (`crt.sh`) | SSL certificate issuance logs | Phishing domain detection around incident |

---

## Skills Demonstrated

| Domain | Specifics |
|--------|-----------|
| **BGP Analysis** | Route collector interpretation, AS path analysis, prefix aggregation, anomaly detection across 26 global RRCs, MOAS detection |
| **OSINT Methodology** | Structured intelligence collection, source triangulation, evidence chain documentation, negative verification (documenting what *can't* be concluded) |
| **Statistical Analysis** | Z-score anomaly detection, Pearson correlation, baseline-vs-incident comparison, p-value significance testing (p < 0.0001) |
| **Python Tooling** | API integration (RIPE RIS, PeeringDB, ip-api), JSON pipeline processing, checkpoint/resume patterns, rate-limit handling |
| **Infrastructure Intelligence** | IPv6 prefix geolocation, IXP-to-facility correlation, edge node mapping, ISP dependency analysis |
| **Network Forensics** | Incident timeline reconstruction at minute-level granularity, cascading failure analysis, traffic flow modeling |
| **Technical Writing** | 25-page investigation report, methodology documentation suitable for replication, executive summary for non-technical stakeholders |

---

## Running the Analysis

```bash
# Clone and set up
git clone https://github.com/YOUR_USERNAME/instagram-bgp-forensics.git
cd instagram-bgp-forensics

# Create virtual environment
python3 -m venv venv
source venv/bin/activate
pip install requests

# Core BGP data collection (queries RIPE RIS -- no API key needed)
python3 scripts/bgp_analysis.py

# Geolocate Meta's IPv6 prefixes (rate-limited, takes ~20 minutes)
python3 scripts/passive_osint_ipv6.py

# Map attack flow to edge infrastructure
python3 scripts/edge_node_correlation.py
python3 scripts/edge_node_attack_analysis.py

# Regional distribution across route collectors
python3 scripts/geographic_analysis.py
```

All scripts query public APIs and respect rate limits. No targets are contacted directly.

---

## Verifying the Data Yourself

Don't take my word for it. The core finding is independently verifiable with a single curl command:

```bash
# Query RIPE RIS for Meta's BGP updates during the attack window
curl -s "https://stat.ripe.net/data/bgp-updates/data.json?\
resource=AS32934&\
starttime=2026-01-09T08:00:00&\
endtime=2026-01-09T09:00:00" | python3 -m json.tool | head -20
```

Compare that against a baseline hour:

```bash
# Same hour, three days earlier (normal operations)
curl -s "https://stat.ripe.net/data/bgp-updates/data.json?\
resource=AS32934&\
starttime=2026-01-06T08:00:00&\
endtime=2026-01-06T09:00:00" | python3 -m json.tool | head -20
```

The difference isn't subtle.

---

## What This Analysis Cannot Do

I want to be upfront about the limits. BGP forensics is powerful, but it's not omniscient.

| Claim | Supported? | Why |
|-------|-----------|-----|
| An attack occurred | **Yes** | BGP anomaly data is authoritative (Z = 5.43) |
| Geographic indicators exist | **Partial** | First-responder timing is suggestive, not definitive |
| Who did it | **No** | BGP shows traffic patterns, not actors |
| Data was exfiltrated | **No** | Would require netflow or packet capture |
| Exact email count | **Estimated** | ~66K derived from BGP volume ratios |

This is a fundamental property of the methodology: BGP data shows how infrastructure *responded* to the incident, not the incident itself. Every conclusion is caveated accordingly in the full report.

---

## Disclaimer

This research was conducted using exclusively public, freely available data sources. No systems were scanned, probed, or accessed without authorization. No vulnerabilities were exploited. No private data was collected.

The analysis documents *infrastructure behavior observable from public routing data* and should be treated as open-source intelligence research for educational and defensive security purposes.

All findings represent the analyst's interpretation of public BGP data and should be independently verified before being used for any operational purpose.

See [DISCLAIMER.md](DISCLAIMER.md) for full terms.

---

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE) for details.

---

**Questions or feedback?** Open an issue. If you're replicating this methodology against a different incident, I'd genuinely like to hear what you find.
