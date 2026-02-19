#!/usr/bin/env python3
"""
Meta IPv6 Passive OSINT Collector
================================
Performs PASSIVE reconnaissance on leaked IPv6 prefixes.

NO ACTIVE SCANNING - Only queries public databases:
- Geolocation APIs (ip-api.com)
- Reverse DNS (PTR records via DNS)
- RIPE STAT API (WHOIS, BGP visibility, routing)
- Certificate Transparency logs (crt.sh)

Author: Network Forensics Investigation
Date: January 2026
"""

import requests
import socket
import json
import time
import sys
from datetime import datetime
from pathlib import Path

# Rate limiting settings (be respectful to APIs)
# ip-api.com free tier: 45 requests/minute = 1.33s minimum delay
RATE_LIMIT_DELAY = 2.0  # seconds between requests (safer margin)
REQUEST_TIMEOUT = 30    # seconds

# Output directory
OUTPUT_DIR = Path(__file__).parent.parent / "data" / "osint_results"
OUTPUT_DIR.mkdir(exist_ok=True)


def log(message):
    """Print timestamped log message"""
    timestamp = datetime.now().strftime("%H:%M:%S")
    print(f"[{timestamp}] {message}")


def safe_request(url, timeout=REQUEST_TIMEOUT, retries=3):
    """Make a safe HTTP request with error handling and retry logic"""
    for attempt in range(retries):
        try:
            response = requests.get(url, timeout=timeout)
            if response.status_code == 200:
                return response.json()
            elif response.status_code == 429:  # Rate limited
                wait_time = (attempt + 1) * 30  # Exponential backoff
                print(f"    [Rate limited, waiting {wait_time}s...]")
                time.sleep(wait_time)
                continue
            else:
                return {"error": f"HTTP {response.status_code}"}
        except requests.exceptions.Timeout:
            if attempt < retries - 1:
                time.sleep(5)
                continue
            return {"error": "Request timeout"}
        except requests.exceptions.RequestException as e:
            return {"error": str(e)}
        except json.JSONDecodeError:
            return {"error": "Invalid JSON response"}
    return {"error": "Max retries exceeded"}


def get_geolocation(ip):
    """
    Get geolocation data from ip-api.com
    PASSIVE: Queries geolocation database, not the target
    """
    url = f"http://ip-api.com/json/{ip}?fields=status,message,country,countryCode,region,regionName,city,zip,lat,lon,timezone,isp,org,as,asname"
    return safe_request(url)


def get_reverse_dns(ip):
    """
    Get PTR record (reverse DNS)
    PASSIVE: Standard DNS query
    """
    try:
        result = socket.gethostbyaddr(ip)
        return {
            "hostname": result[0],
            "aliases": result[1],
            "addresses": result[2]
        }
    except socket.herror as e:
        return {"error": f"No PTR record: {e}"}
    except socket.gaierror as e:
        return {"error": f"DNS lookup failed: {e}"}
    except Exception as e:
        return {"error": str(e)}


def get_ripe_whois(prefix):
    """
    Get WHOIS data from RIPE STAT
    PASSIVE: Queries RIPE's public database
    """
    url = f"https://stat.ripe.net/data/whois/data.json?resource={prefix}"
    data = safe_request(url)

    if "data" in data:
        # Extract relevant WHOIS records
        records = data.get("data", {}).get("records", [])
        parsed = {}
        for record_group in records:
            for record in record_group:
                key = record.get("key", "")
                value = record.get("value", "")
                if key in ["netname", "descr", "country", "org", "admin-c", "tech-c", "abuse-c", "mnt-by"]:
                    if key in parsed:
                        if isinstance(parsed[key], list):
                            parsed[key].append(value)
                        else:
                            parsed[key] = [parsed[key], value]
                    else:
                        parsed[key] = value
        return parsed
    return data


def get_ripe_visibility(prefix):
    """
    Get BGP visibility from RIPE RIS
    PASSIVE: Queries RIPE's route collector data
    """
    url = f"https://stat.ripe.net/data/visibility/data.json?resource={prefix}"
    data = safe_request(url)

    if "data" in data:
        visibilities = data.get("data", {}).get("visibilities", [])
        return {
            "total_probes": len(visibilities),
            "visible_probes": sum(1 for v in visibilities if v.get("ris_peers", 0) > 0)
        }
    return data


def get_ripe_routing_status(prefix):
    """
    Get routing status from RIPE STAT
    PASSIVE: Queries RIPE's routing database
    """
    url = f"https://stat.ripe.net/data/routing-status/data.json?resource={prefix}"
    data = safe_request(url)

    if "data" in data:
        return {
            "first_seen": data.get("data", {}).get("first_seen", {}).get("time"),
            "last_seen": data.get("data", {}).get("last_seen", {}).get("time"),
            "visibility": data.get("data", {}).get("visibility", {}).get("v4", {}).get("ris_peers_seeing", 0)
        }
    return data


def get_ripe_prefix_overview(prefix):
    """
    Get prefix overview from RIPE STAT
    PASSIVE: Queries RIPE's database
    """
    url = f"https://stat.ripe.net/data/prefix-overview/data.json?resource={prefix}"
    data = safe_request(url)

    if "data" in data:
        return {
            "asns": data.get("data", {}).get("asns", []),
            "block": data.get("data", {}).get("block", {}),
            "is_less_specific": data.get("data", {}).get("is_less_specific", False),
            "announced": data.get("data", {}).get("announced", False)
        }
    return data


def get_certificate_transparency(ip):
    """
    Query Certificate Transparency logs via crt.sh
    PASSIVE: Queries CT log aggregator, not the target
    Note: crt.sh may not have direct IP lookups, so we skip if no results
    """
    # crt.sh doesn't directly support IP lookups well
    # This is a placeholder - in practice you'd search by domain
    return {"note": "CT lookup requires domain, not IP - skipped"}


def prefix_to_ip(prefix):
    """Convert /48 prefix to usable IP address"""
    return prefix.replace("::/48", "::1").replace("::/47", "::1").replace("::/32", "::1")


def perform_osint_single(prefix):
    """Perform full passive OSINT on a single prefix"""
    ip = prefix_to_ip(prefix)

    result = {
        "prefix": prefix,
        "ip": ip,
        "scan_time": datetime.now().isoformat(),
        "osint_data": {}
    }

    # 1. Geolocation
    log(f"  [1/5] Geolocation lookup...")
    result["osint_data"]["geolocation"] = get_geolocation(ip)
    time.sleep(RATE_LIMIT_DELAY)

    # 2. Reverse DNS
    log(f"  [2/5] Reverse DNS lookup...")
    result["osint_data"]["reverse_dns"] = get_reverse_dns(ip)
    time.sleep(0.5)  # DNS is fast, shorter delay

    # 3. RIPE WHOIS
    log(f"  [3/5] RIPE WHOIS lookup...")
    result["osint_data"]["whois"] = get_ripe_whois(prefix)
    time.sleep(RATE_LIMIT_DELAY)

    # 4. RIPE BGP Visibility
    log(f"  [4/5] BGP visibility lookup...")
    result["osint_data"]["bgp_visibility"] = get_ripe_visibility(prefix)
    time.sleep(RATE_LIMIT_DELAY)

    # 5. RIPE Prefix Overview
    log(f"  [5/5] Prefix overview lookup...")
    result["osint_data"]["prefix_overview"] = get_ripe_prefix_overview(prefix)
    time.sleep(RATE_LIMIT_DELAY)

    return result


def load_leaked_prefixes():
    """Load IPv6 prefixes from Cloudflare leak data"""
    leak_file = Path(__file__).parent.parent / "data" / "cloudflare_leak_jan22_prefixes.json"

    if not leak_file.exists():
        log(f"ERROR: Leak file not found at {leak_file}")
        sys.exit(1)

    with open(leak_file, 'r') as f:
        data = json.load(f)

    # Get all IPv6 prefixes (combine top prefixes and all prefixes)
    prefixes = set()

    if "ipv6_prefixes" in data:
        prefixes.update(data["ipv6_prefixes"].keys())

    if "all_ipv6_prefixes" in data:
        prefixes.update(data["all_ipv6_prefixes"].keys())

    return sorted(list(prefixes))


def analyze_results(results):
    """Analyze OSINT results and generate summary"""
    summary = {
        "total_prefixes": len(results),
        "successful_lookups": 0,
        "locations": {},
        "hostnames": [],
        "countries": {},
        "isps": {},
        "reverse_dns_patterns": []
    }

    for result in results:
        osint = result.get("osint_data", {})

        # Count successful geolocations
        geo = osint.get("geolocation", {})
        if geo.get("status") == "success":
            summary["successful_lookups"] += 1

            # Aggregate by city
            city = geo.get("city", "Unknown")
            country = geo.get("country", "Unknown")
            location_key = f"{city}, {country}"

            if location_key not in summary["locations"]:
                summary["locations"][location_key] = {
                    "count": 0,
                    "lat": geo.get("lat"),
                    "lon": geo.get("lon"),
                    "prefixes": []
                }
            summary["locations"][location_key]["count"] += 1
            summary["locations"][location_key]["prefixes"].append(result["prefix"])

            # Aggregate by country
            if country not in summary["countries"]:
                summary["countries"][country] = 0
            summary["countries"][country] += 1

            # Aggregate by ISP
            isp = geo.get("isp", "Unknown")
            if isp not in summary["isps"]:
                summary["isps"][isp] = 0
            summary["isps"][isp] += 1

        # Collect hostnames
        rdns = osint.get("reverse_dns", {})
        if "hostname" in rdns and rdns["hostname"]:
            summary["hostnames"].append({
                "prefix": result["prefix"],
                "hostname": rdns["hostname"]
            })

    # Sort locations by count
    summary["locations"] = dict(
        sorted(summary["locations"].items(), key=lambda x: x[1]["count"], reverse=True)
    )

    # Sort countries by count
    summary["countries"] = dict(
        sorted(summary["countries"].items(), key=lambda x: x[1], reverse=True)
    )

    return summary


def main():
    """Main execution"""
    print("=" * 70)
    print("META IPv6 PASSIVE OSINT COLLECTOR")
    print("=" * 70)
    print()
    print("PASSIVE ONLY - No active scanning, no direct connections to Meta")
    print("Data sources: ip-api.com, DNS PTR, RIPE STAT API")
    print()
    print("=" * 70)

    # Load prefixes
    log("Loading leaked IPv6 prefixes...")
    prefixes = load_leaked_prefixes()
    log(f"Found {len(prefixes)} unique IPv6 prefixes")

    # Limit for testing (remove or increase for full scan)
    MAX_PREFIXES = None  # Set to None for all prefixes
    if MAX_PREFIXES and len(prefixes) > MAX_PREFIXES:
        log(f"Limiting to first {MAX_PREFIXES} prefixes (set MAX_PREFIXES=None for full scan)")
        prefixes = prefixes[:MAX_PREFIXES]

    print()
    log(f"Starting OSINT collection on {len(prefixes)} prefixes...")
    print("-" * 70)

    results = []

    # Load existing results to resume from where we left off
    checkpoint_file = OUTPUT_DIR / "meta_osint_checkpoint.json"
    processed_prefixes = set()
    if checkpoint_file.exists():
        with open(checkpoint_file, 'r') as f:
            existing = json.load(f)
            results = existing
            processed_prefixes = {r["prefix"] for r in existing}
            log(f"Resuming from checkpoint: {len(processed_prefixes)} prefixes already processed")

    for i, prefix in enumerate(prefixes, 1):
        if prefix in processed_prefixes:
            continue

        log(f"[{i}/{len(prefixes)}] Processing {prefix}")

        try:
            result = perform_osint_single(prefix)
            results.append(result)

            # Show quick summary
            geo = result["osint_data"].get("geolocation", {})
            if geo.get("status") == "success":
                log(f"  → Location: {geo.get('city')}, {geo.get('country')}")

            rdns = result["osint_data"].get("reverse_dns", {})
            if "hostname" in rdns:
                log(f"  → Hostname: {rdns['hostname']}")

        except Exception as e:
            log(f"  ERROR: {e}")
            results.append({
                "prefix": prefix,
                "ip": prefix_to_ip(prefix),
                "scan_time": datetime.now().isoformat(),
                "error": str(e)
            })

        # Save checkpoint every 10 prefixes
        if len(results) % 10 == 0:
            with open(checkpoint_file, 'w') as f:
                json.dump(results, f)
            log(f"  [Checkpoint saved: {len(results)} results]")

        print()

    print("-" * 70)
    log("OSINT collection complete!")
    print()

    # Analyze results
    log("Analyzing results...")
    summary = analyze_results(results)

    # Save results
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    results_file = OUTPUT_DIR / f"meta_osint_results_{timestamp}.json"
    summary_file = OUTPUT_DIR / f"meta_osint_summary_{timestamp}.json"

    with open(results_file, 'w') as f:
        json.dump(results, f, indent=2)
    log(f"Full results saved to: {results_file}")

    with open(summary_file, 'w') as f:
        json.dump(summary, f, indent=2)
    log(f"Summary saved to: {summary_file}")

    # Print summary
    print()
    print("=" * 70)
    print("OSINT SUMMARY")
    print("=" * 70)
    print(f"Total prefixes scanned:    {summary['total_prefixes']}")
    print(f"Successful geolocations:   {summary['successful_lookups']}")
    print(f"Unique locations found:    {len(summary['locations'])}")
    print(f"Countries identified:      {len(summary['countries'])}")
    print(f"Hostnames resolved:        {len(summary['hostnames'])}")
    print()

    print("TOP 10 DATA CENTER LOCATIONS:")
    print("-" * 50)
    for i, (location, data) in enumerate(list(summary['locations'].items())[:10], 1):
        print(f"  {i:2}. {location}: {data['count']} prefixes")
    print()

    print("COUNTRIES:")
    print("-" * 50)
    for country, count in list(summary['countries'].items())[:10]:
        print(f"  {country}: {count} prefixes")
    print()

    if summary['hostnames']:
        print("SAMPLE HOSTNAMES (Reverse DNS):")
        print("-" * 50)
        for item in summary['hostnames'][:10]:
            print(f"  {item['prefix']}")
            print(f"    → {item['hostname']}")
        print()

    print("=" * 70)
    print("OSINT COMPLETE")
    print("=" * 70)

    return results, summary


if __name__ == "__main__":
    main()
