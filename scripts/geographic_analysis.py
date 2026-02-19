#!/usr/bin/env python3
"""
Geographic Analysis of BGP Updates for AS32934 (Meta)
Analyzes which regions showed the most BGP activity during the Instagram breach
"""

import requests
import json
from collections import defaultdict
from datetime import datetime, timedelta
import time

# RIPE RIS Route Collector Locations
RRC_LOCATIONS = {
    "00": {"name": "RIPE NCC", "city": "Amsterdam", "country": "Netherlands", "region": "Europe"},
    "01": {"name": "LINX", "city": "London", "country": "UK", "region": "Europe"},
    "03": {"name": "AMS-IX", "city": "Amsterdam", "country": "Netherlands", "region": "Europe"},
    "04": {"name": "CIXP", "city": "Geneva", "country": "Switzerland", "region": "Europe"},
    "05": {"name": "VIX", "city": "Vienna", "country": "Austria", "region": "Europe"},
    "06": {"name": "DIX-IE", "city": "Tokyo", "country": "Japan", "region": "Asia-Pacific"},
    "07": {"name": "Netnod", "city": "Stockholm", "country": "Sweden", "region": "Europe"},
    "10": {"name": "MIX", "city": "Milan", "country": "Italy", "region": "Europe"},
    "11": {"name": "NYIIX", "city": "New York", "country": "USA", "region": "North America"},
    "12": {"name": "DE-CIX", "city": "Frankfurt", "country": "Germany", "region": "Europe"},
    "13": {"name": "MSK-IX", "city": "Moscow", "country": "Russia", "region": "Europe"},
    "14": {"name": "PAIX", "city": "Palo Alto", "country": "USA", "region": "North America"},
    "15": {"name": "PTTMetro", "city": "Sao Paulo", "country": "Brazil", "region": "South America"},
    "16": {"name": "NOTA", "city": "Miami", "country": "USA", "region": "North America"},
    "18": {"name": "CATNIX", "city": "Barcelona", "country": "Spain", "region": "Europe"},
    "19": {"name": "NAP Africa", "city": "Johannesburg", "country": "South Africa", "region": "Africa"},
    "20": {"name": "SWISSIX", "city": "Zurich", "country": "Switzerland", "region": "Europe"},
    "21": {"name": "FranceIX", "city": "Paris", "country": "France", "region": "Europe"},
    "22": {"name": "InterLAN", "city": "Bucharest", "country": "Romania", "region": "Europe"},
    "23": {"name": "SG-IX", "city": "Singapore", "country": "Singapore", "region": "Asia-Pacific"},
    "24": {"name": "LACNIC", "city": "Montevideo", "country": "Uruguay", "region": "South America"},
    "25": {"name": "MGIX", "city": "Mumbai", "country": "India", "region": "Asia-Pacific"},
    "26": {"name": "UAE-IX", "city": "Dubai", "country": "UAE", "region": "Middle East"},
}

def extract_rrc(source_id):
    """Extract RRC number from source_id like '15-2001:12f8::222:107'"""
    if source_id and '-' in source_id:
        return source_id.split('-')[0]
    return None

def fetch_bgp_updates_with_details(start_time, end_time, resource="AS32934"):
    """Fetch BGP updates with full details including source_id"""
    url = "https://stat.ripe.net/data/bgp-updates/data.json"
    params = {
        "resource": resource,
        "starttime": start_time,
        "endtime": end_time
    }

    try:
        response = requests.get(url, params=params, timeout=60)
        if response.status_code == 200:
            return response.json()
    except Exception as e:
        print(f"Error fetching {start_time}: {e}")
    return None

def analyze_geographic_distribution():
    """Analyze geographic distribution of BGP updates during key periods"""

    results = {
        "baseline": defaultdict(lambda: {"count": 0, "by_rrc": defaultdict(int)}),
        "attack": defaultdict(lambda: {"count": 0, "by_rrc": defaultdict(int)}),
        "peak": defaultdict(lambda: {"count": 0, "by_rrc": defaultdict(int)}),
    }

    # Key time periods to analyze
    periods = {
        "baseline": [
            ("2026-01-02T12:00:00", "2026-01-02T13:00:00"),
            ("2026-01-03T12:00:00", "2026-01-03T13:00:00"),
        ],
        "attack": [
            ("2026-01-07T12:00:00", "2026-01-07T13:00:00"),
            ("2026-01-08T12:00:00", "2026-01-08T13:00:00"),
        ],
        "peak": [
            ("2026-01-09T08:00:00", "2026-01-09T09:00:00"),  # Highest anomaly
            ("2026-01-11T00:00:00", "2026-01-11T01:00:00"),  # Patch deployment spike
        ],
    }

    all_updates = []

    for period_name, time_ranges in periods.items():
        print(f"\n{'='*60}")
        print(f"Fetching {period_name.upper()} period data...")
        print(f"{'='*60}")

        for start, end in time_ranges:
            print(f"  Fetching {start} to {end}...")
            data = fetch_bgp_updates_with_details(start, end)

            if data and "data" in data and "updates" in data["data"]:
                updates = data["data"]["updates"]
                print(f"    Retrieved {len(updates)} updates")

                for update in updates:
                    source_id = update.get("attrs", {}).get("source_id", "")
                    rrc = extract_rrc(source_id)

                    if rrc and rrc in RRC_LOCATIONS:
                        region = RRC_LOCATIONS[rrc]["region"]
                        results[period_name][region]["count"] += 1
                        results[period_name][region]["by_rrc"][rrc] += 1

                        all_updates.append({
                            "period": period_name,
                            "timestamp": update.get("timestamp"),
                            "rrc": rrc,
                            "region": region,
                            "type": update.get("type"),
                            "prefix": update.get("attrs", {}).get("target_prefix", "")
                        })

            time.sleep(1)  # Rate limiting

    return results, all_updates

def print_results(results):
    """Print geographic analysis results"""
    print("\n" + "="*80)
    print("GEOGRAPHIC DISTRIBUTION OF BGP UPDATES FOR AS32934 (META)")
    print("="*80)

    for period_name, regions in results.items():
        print(f"\n{'─'*40}")
        print(f"{period_name.upper()} PERIOD")
        print(f"{'─'*40}")

        total = sum(r["count"] for r in regions.values())

        # Sort by count descending
        sorted_regions = sorted(regions.items(), key=lambda x: x[1]["count"], reverse=True)

        for region, data in sorted_regions:
            pct = (data["count"] / total * 100) if total > 0 else 0
            print(f"\n  {region}: {data['count']:,} updates ({pct:.1f}%)")

            # Show top RRCs for this region
            top_rrcs = sorted(data["by_rrc"].items(), key=lambda x: x[1], reverse=True)[:3]
            for rrc, count in top_rrcs:
                loc = RRC_LOCATIONS.get(rrc, {})
                print(f"    └─ RRC{rrc} ({loc.get('city', 'Unknown')}, {loc.get('country', '')}): {count:,}")

        print(f"\n  TOTAL: {total:,} updates")

def save_results(results, all_updates):
    """Save results to JSON for visualization"""
    output = {
        "analysis_timestamp": datetime.now().isoformat(),
        "target_asn": "AS32934",
        "target_org": "Meta Platforms",
        "rrc_locations": RRC_LOCATIONS,
        "period_summary": {},
        "regional_comparison": {},
        "all_updates_sample": all_updates[:1000]  # Sample for detailed analysis
    }

    # Process period summary
    for period_name, regions in results.items():
        total = sum(r["count"] for r in regions.values())
        output["period_summary"][period_name] = {
            "total_updates": total,
            "by_region": {
                region: {
                    "count": data["count"],
                    "percentage": round(data["count"] / total * 100, 2) if total > 0 else 0,
                    "top_rrcs": [
                        {
                            "rrc": rrc,
                            "count": count,
                            "location": RRC_LOCATIONS.get(rrc, {})
                        }
                        for rrc, count in sorted(data["by_rrc"].items(), key=lambda x: x[1], reverse=True)[:5]
                    ]
                }
                for region, data in regions.items()
            }
        }

    # Calculate regional changes between periods
    if "baseline" in results and "attack" in results:
        for region in set(list(results["baseline"].keys()) + list(results["attack"].keys())):
            baseline_count = results["baseline"].get(region, {}).get("count", 0)
            attack_count = results["attack"].get(region, {}).get("count", 0)
            peak_count = results["peak"].get(region, {}).get("count", 0)

            output["regional_comparison"][region] = {
                "baseline": baseline_count,
                "attack": attack_count,
                "peak": peak_count,
                "attack_change_pct": round((attack_count - baseline_count) / baseline_count * 100, 2) if baseline_count > 0 else 0,
                "peak_change_pct": round((peak_count - baseline_count) / baseline_count * 100, 2) if baseline_count > 0 else 0
            }

    # Save to file
    output_path = "/home/Luna/temp/ASN_traffic_analysis/data/geographic_analysis.json"
    with open(output_path, 'w') as f:
        json.dump(output, f, indent=2)

    print(f"\nResults saved to: {output_path}")
    return output

if __name__ == "__main__":
    print("="*80)
    print("BGP GEOGRAPHIC ANALYSIS FOR INSTAGRAM BREACH INVESTIGATION")
    print("Target: AS32934 (Meta Platforms)")
    print("="*80)

    results, all_updates = analyze_geographic_distribution()
    print_results(results)
    output = save_results(results, all_updates)

    print("\n" + "="*80)
    print("ANALYSIS COMPLETE")
    print("="*80)
