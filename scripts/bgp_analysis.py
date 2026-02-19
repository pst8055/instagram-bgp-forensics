#!/usr/bin/env python3
"""
BGP Routing Analysis Script
Queries multiple BGP data sources to investigate routing anomalies

Target: Meta/Instagram AS32934
Date Range: January 2026 (configurable)
"""

import requests
import json
from datetime import datetime, timedelta
from typing import Optional

# Meta/Facebook ASN and key prefixes
META_ASN = "AS32934"
META_PREFIXES = [
    "157.240.0.0/17",   # Primary Meta block
    "31.13.64.0/18",    # Facebook services
    "173.252.64.0/19",  # Meta infrastructure
    "69.171.224.0/19",  # Facebook CDN
    "66.220.144.0/20",  # Instagram/WhatsApp
    "2a03:2880::/32",   # Primary IPv6
]

RIPE_STAT_BASE = "https://stat.ripe.net/data"


def get_routing_history(resource: str, start: str, end: str) -> dict:
    """Query RIPE RIS for routing history"""
    url = f"{RIPE_STAT_BASE}/routing-history/data.json"
    params = {
        "resource": resource,
        "starttime": start,
        "endtime": end,
    }
    try:
        resp = requests.get(url, params=params, timeout=30)
        resp.raise_for_status()
        return resp.json()
    except Exception as e:
        return {"error": str(e)}


def get_bgp_state(resource: str, timestamp: Optional[str] = None) -> dict:
    """Get BGP state at a specific time"""
    url = f"{RIPE_STAT_BASE}/bgp-state/data.json"
    params = {"resource": resource}
    if timestamp:
        params["timestamp"] = timestamp
    try:
        resp = requests.get(url, params=params, timeout=30)
        resp.raise_for_status()
        return resp.json()
    except Exception as e:
        return {"error": str(e)}


def get_announced_prefixes(asn: str) -> dict:
    """Get all prefixes announced by an ASN"""
    url = f"{RIPE_STAT_BASE}/announced-prefixes/data.json"
    params = {"resource": asn}
    try:
        resp = requests.get(url, params=params, timeout=30)
        resp.raise_for_status()
        return resp.json()
    except Exception as e:
        return {"error": str(e)}


def get_visibility(prefix: str) -> dict:
    """Check prefix visibility across RIS collectors"""
    url = f"{RIPE_STAT_BASE}/visibility/data.json"
    params = {"resource": prefix}
    try:
        resp = requests.get(url, params=params, timeout=30)
        resp.raise_for_status()
        return resp.json()
    except Exception as e:
        return {"error": str(e)}


def get_bgp_updates(resource: str, start: str, end: str) -> dict:
    """Get BGP update messages for a resource"""
    url = f"{RIPE_STAT_BASE}/bgp-updates/data.json"
    params = {
        "resource": resource,
        "starttime": start,
        "endtime": end,
    }
    try:
        resp = requests.get(url, params=params, timeout=60)
        resp.raise_for_status()
        return resp.json()
    except Exception as e:
        return {"error": str(e)}


def analyze_incident(start_date: str, end_date: str, asn: str = META_ASN):
    """
    Comprehensive BGP analysis for an incident timeframe

    Args:
        start_date: ISO format start (e.g., "2026-01-07T12:00:00")
        end_date: ISO format end (e.g., "2026-01-07T23:59:59")
        asn: Target ASN to analyze
    """
    print(f"\n{'='*60}")
    print(f"BGP ROUTING ANALYSIS REPORT")
    print(f"Target: {asn}")
    print(f"Period: {start_date} to {end_date}")
    print(f"{'='*60}\n")

    # 1. Get routing history
    print("[1/4] Fetching routing history...")
    history = get_routing_history(asn, start_date, end_date)
    if "error" not in history:
        data = history.get("data", {})
        prefixes = data.get("by_origin", [])
        print(f"  Found {len(prefixes)} prefix entries")

        # Look for withdrawals
        withdrawals = []
        for origin in prefixes:
            for prefix_data in origin.get("prefixes", []):
                timelines = prefix_data.get("timelines", [])
                for tl in timelines:
                    if tl.get("endtime"):
                        withdrawals.append({
                            "prefix": prefix_data.get("prefix"),
                            "endtime": tl.get("endtime")
                        })

        if withdrawals:
            print(f"\n  ⚠️  WITHDRAWALS DETECTED: {len(withdrawals)}")
            for w in withdrawals[:10]:  # Show first 10
                print(f"    - {w['prefix']} withdrawn at {w['endtime']}")
        else:
            print("  ✓ No route withdrawals detected")
    else:
        print(f"  Error: {history['error']}")

    # 2. Get BGP updates count
    print("\n[2/4] Fetching BGP updates...")
    updates = get_bgp_updates(asn, start_date, end_date)
    if "error" not in updates:
        data = updates.get("data", {})
        update_list = data.get("updates", [])

        announcements = sum(1 for u in update_list if u.get("type") == "A")
        withdrawals_count = sum(1 for u in update_list if u.get("type") == "W")

        print(f"  Total updates: {len(update_list)}")
        print(f"  Announcements: {announcements}")
        print(f"  Withdrawals: {withdrawals_count}")

        if withdrawals_count > 100:
            print(f"\n  ⚠️  HIGH WITHDRAWAL COUNT - Possible instability!")
    else:
        print(f"  Error: {updates['error']}")

    # 3. Check visibility for key prefixes
    print("\n[3/4] Checking prefix visibility...")
    for prefix in META_PREFIXES[:3]:  # Check first 3
        vis = get_visibility(prefix)
        if "error" not in vis:
            data = vis.get("data", {})
            visibilities = data.get("visibilities", [])
            if visibilities:
                seen_by = len([v for v in visibilities if v.get("ris_peers", 0) > 0])
                print(f"  {prefix}: visible at {seen_by} RIS probes")
        else:
            print(f"  {prefix}: {vis['error']}")

    # 4. Get current BGP state for comparison
    print("\n[4/4] Current BGP state...")
    state = get_bgp_state(asn)
    if "error" not in state:
        data = state.get("data", {})
        nr_routes = data.get("nr_routes", 0)
        print(f"  Active routes: {nr_routes}")
    else:
        print(f"  Error: {state['error']}")

    print(f"\n{'='*60}")
    print("ANALYSIS COMPLETE")
    print(f"{'='*60}\n")


def check_hijack_indicators(prefix: str) -> dict:
    """
    Check for BGP hijack indicators on a specific prefix

    Returns indicators like:
    - Multiple origin ASNs (MOAS)
    - Unusual AS paths
    - Low visibility
    """
    results = {
        "prefix": prefix,
        "hijack_indicators": [],
        "risk_level": "LOW"
    }

    # Check for MOAS (Multiple Origin AS)
    url = f"{RIPE_STAT_BASE}/ris-prefixes/data.json"
    params = {"resource": prefix, "list_prefixes": "true"}

    try:
        resp = requests.get(url, params=params, timeout=30)
        data = resp.json().get("data", {})

        origins = set()
        for prefix_info in data.get("prefixes", {}).get("v4", {}).get("originating", []):
            origins.add(prefix_info.get("asn"))
        for prefix_info in data.get("prefixes", {}).get("v6", {}).get("originating", []):
            origins.add(prefix_info.get("asn"))

        if len(origins) > 1:
            results["hijack_indicators"].append(f"MOAS: {len(origins)} origin ASNs detected")
            results["risk_level"] = "HIGH"

    except Exception as e:
        results["error"] = str(e)

    return results


if __name__ == "__main__":
    # Analyze the January 7, 2026 Meta outage
    print("\nAnalyzing Meta (AS32934) - January 7, 2026 incident\n")

    analyze_incident(
        start_date="2026-01-07T12:00:00",
        end_date="2026-01-07T23:59:59",
        asn=META_ASN
    )

    # Also check for hijack indicators
    print("\nChecking for hijack indicators on key prefixes...")
    for prefix in META_PREFIXES[:3]:
        result = check_hijack_indicators(prefix)
        risk = result.get("risk_level", "UNKNOWN")
        indicators = result.get("hijack_indicators", [])
        print(f"  {prefix}: Risk={risk}")
        for ind in indicators:
            print(f"    - {ind}")
