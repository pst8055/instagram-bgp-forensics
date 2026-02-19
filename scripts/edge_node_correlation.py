#!/usr/bin/env python3
"""
Edge Node Attack Correlation Analysis
======================================
Correlates BGP updates during the attack with Meta's edge node locations.

This script:
1. Fetches BGP updates for AS32934 during attack window
2. Cross-references prefixes with known edge locations from Cloudflare leak
3. Identifies which edge nodes responded first and had highest load
4. Generates attack flow timeline

Author: BGP Forensics Investigation
Date: January 2026
"""

import requests
import json
import os
from datetime import datetime
from collections import defaultdict

# Configuration
RIPE_API_BASE = "https://stat.ripe.net/data/bgp-updates/data.json"
DATA_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__))) + "/data"
RESULTS_FILE = f"{DATA_DIR}/edge_node_attack_correlation.json"

# Analysis windows
WINDOWS = {
    'attack_peak': {
        'start': '2026-01-09T08:00:00',
        'end': '2026-01-09T09:00:00'
    },
    'baseline': {
        'start': '2026-01-02T08:00:00',
        'end': '2026-01-02T09:00:00'
    },
    'jan11_spike': {
        'start': '2026-01-11T00:00:00',
        'end': '2026-01-11T01:00:00'
    }
}


def load_prefix_locations():
    """Load prefix -> location mapping from Cloudflare leak data"""

    # Load both IPv6 and IPv4 prefix locations
    summary_file = f"{DATA_DIR}/osint_results/meta_osint_summary_20260131_135820.json"
    cloudflare_file = f"{DATA_DIR}/cloudflare_leak_jan22_prefixes.json"

    prefix_locations = {}

    # Load from OSINT summary (IPv6)
    if os.path.exists(summary_file):
        with open(summary_file, 'r') as f:
            data = json.load(f)
        for location, info in data.get('locations', {}).items():
            for prefix in info.get('prefixes', []):
                prefix_locations[prefix] = {
                    'city': location,
                    'lat': info.get('lat'),
                    'lon': info.get('lon'),
                    'type': 'ipv6'
                }

    # Load IPv4 prefixes from Cloudflare leak
    if os.path.exists(cloudflare_file):
        with open(cloudflare_file, 'r') as f:
            cf_data = json.load(f)

        # We need to geolocate IPv4 - use known mappings
        ipv4_city_hints = {
            '157.240.': 'Meta Infrastructure',
            '31.13.': 'Meta Services',
            '57.141.': 'Meta New Allocation',
            '57.144.': 'Meta New Allocation',
            '129.134.': 'Meta Core',
            '185.89.': 'Meta Europe',
            '185.60.': 'Meta Europe',
            '69.171.': 'Meta CDN',
            '66.220.': 'Meta Legacy',
            '173.252.': 'Meta US',
        }

        for prefix in cf_data.get('all_ipv4_prefixes', {}):
            if prefix not in prefix_locations:
                city = 'Unknown'
                for hint, loc in ipv4_city_hints.items():
                    if prefix.startswith(hint):
                        city = loc
                        break
                prefix_locations[prefix] = {
                    'city': city,
                    'type': 'ipv4'
                }

    print(f"Loaded {len(prefix_locations)} prefix locations")
    return prefix_locations


def fetch_bgp_updates(resource, start_time, end_time):
    """Fetch BGP updates from RIPE RIS"""

    params = {
        'resource': resource,
        'starttime': start_time,
        'endtime': end_time
    }

    try:
        response = requests.get(RIPE_API_BASE, params=params, timeout=120)
        response.raise_for_status()
        return response.json().get('data', {}).get('updates', [])
    except Exception as e:
        print(f"Error fetching data: {e}")
        return []


def analyze_updates(updates, prefix_locations):
    """Analyze BGP updates and correlate with locations"""

    # Track per-prefix stats
    prefix_stats = defaultdict(lambda: {
        'count': 0,
        'first_time': None,
        'last_time': None,
        'by_minute': defaultdict(int),
        'types': defaultdict(int)
    })

    # Track per-city stats
    city_stats = defaultdict(lambda: {
        'count': 0,
        'prefixes': set(),
        'first_time': None,
        'by_minute': defaultdict(int)
    })

    # Track per-minute timeline
    minute_timeline = defaultdict(lambda: {
        'total': 0,
        'by_city': defaultdict(int),
        'by_prefix': defaultdict(int)
    })

    for update in updates:
        prefix = update.get('attrs', {}).get('target_prefix', '')
        ts = update.get('timestamp', '')
        update_type = update.get('type', 'A')

        if not prefix or not ts:
            continue

        # Extract minute for timeline
        minute = ts[11:16] if len(ts) > 16 else 'unknown'

        # Update prefix stats
        prefix_stats[prefix]['count'] += 1
        prefix_stats[prefix]['types'][update_type] += 1
        prefix_stats[prefix]['by_minute'][minute] += 1

        if prefix_stats[prefix]['first_time'] is None:
            prefix_stats[prefix]['first_time'] = ts
        prefix_stats[prefix]['last_time'] = ts

        # Get location for this prefix
        location = prefix_locations.get(prefix, {})
        city = location.get('city', 'Unknown')

        # Update city stats
        city_stats[city]['count'] += 1
        city_stats[city]['prefixes'].add(prefix)
        city_stats[city]['by_minute'][minute] += 1

        if city_stats[city]['first_time'] is None or ts < city_stats[city]['first_time']:
            city_stats[city]['first_time'] = ts

        # Update timeline
        minute_timeline[minute]['total'] += 1
        minute_timeline[minute]['by_city'][city] += 1
        minute_timeline[minute]['by_prefix'][prefix] += 1

    # Convert sets to lists for JSON serialization
    for city in city_stats:
        city_stats[city]['prefixes'] = list(city_stats[city]['prefixes'])
        city_stats[city]['by_minute'] = dict(city_stats[city]['by_minute'])

    for prefix in prefix_stats:
        prefix_stats[prefix]['by_minute'] = dict(prefix_stats[prefix]['by_minute'])
        prefix_stats[prefix]['types'] = dict(prefix_stats[prefix]['types'])

    for minute in minute_timeline:
        minute_timeline[minute]['by_city'] = dict(minute_timeline[minute]['by_city'])
        minute_timeline[minute]['by_prefix'] = dict(minute_timeline[minute]['by_prefix'])

    return {
        'prefix_stats': dict(prefix_stats),
        'city_stats': dict(city_stats),
        'minute_timeline': dict(sorted(minute_timeline.items()))
    }


def identify_first_responders(city_stats, top_n=15):
    """Identify cities that responded first"""

    cities_with_time = []
    for city, stats in city_stats.items():
        if stats.get('first_time'):
            cities_with_time.append({
                'city': city,
                'first_time': stats['first_time'],
                'count': stats['count'],
                'prefix_count': len(stats['prefixes'])
            })

    return sorted(cities_with_time, key=lambda x: x['first_time'])[:top_n]


def identify_highest_load(city_stats, top_n=15):
    """Identify cities with highest update count"""

    cities = [{
        'city': city,
        'count': stats['count'],
        'prefix_count': len(stats['prefixes']),
        'first_time': stats.get('first_time')
    } for city, stats in city_stats.items()]

    return sorted(cities, key=lambda x: x['count'], reverse=True)[:top_n]


def compare_baseline(attack_stats, baseline_stats):
    """Compare attack period to baseline"""

    comparison = {}

    for city in attack_stats['city_stats']:
        attack_count = attack_stats['city_stats'][city]['count']
        baseline_count = baseline_stats['city_stats'].get(city, {}).get('count', 0)

        if baseline_count > 0:
            change_pct = ((attack_count - baseline_count) / baseline_count) * 100
        else:
            change_pct = float('inf') if attack_count > 0 else 0

        comparison[city] = {
            'attack_count': attack_count,
            'baseline_count': baseline_count,
            'change_pct': change_pct,
            'first_time': attack_stats['city_stats'][city].get('first_time')
        }

    # Sort by change percentage
    return dict(sorted(
        comparison.items(),
        key=lambda x: x[1]['change_pct'] if x[1]['change_pct'] != float('inf') else 999999,
        reverse=True
    ))


def print_analysis(analysis, baseline_comparison):
    """Print analysis results"""

    print("\n" + "=" * 80)
    print("EDGE NODE ATTACK BEHAVIOR ANALYSIS")
    print("Attack Window: January 9, 2026 08:00-09:00 UTC")
    print("=" * 80)

    # First responders
    print("\n🚨 FIRST RESPONDING EDGE NODES (Attack Origin Indicators)")
    print("-" * 60)
    first_responders = identify_first_responders(analysis['city_stats'])
    for i, city in enumerate(first_responders[:10], 1):
        time_part = city['first_time'][11:19] if city['first_time'] else 'N/A'
        print(f"  {i:2}. {time_part} UTC - {city['city']}")
        print(f"      Updates: {city['count']}, Prefixes: {city['prefix_count']}")

    # Highest load
    print("\n🔥 HIGHEST LOAD EDGE NODES (Most Stressed)")
    print("-" * 60)
    highest_load = identify_highest_load(analysis['city_stats'])
    for i, city in enumerate(highest_load[:10], 1):
        pct = baseline_comparison.get(city['city'], {}).get('change_pct', 0)
        if pct == float('inf'):
            pct_str = "∞"
        else:
            pct_str = f"{pct:+.1f}%"
        print(f"  {i:2}. {city['city']}: {city['count']} updates ({pct_str} vs baseline)")

    # Biggest changers vs baseline
    print("\n📈 BIGGEST INCREASE VS BASELINE")
    print("-" * 60)
    sorted_comparison = sorted(
        [(k, v) for k, v in baseline_comparison.items() if v['baseline_count'] > 0],
        key=lambda x: x[1]['change_pct'],
        reverse=True
    )
    for city, stats in sorted_comparison[:10]:
        print(f"  {city}: {stats['baseline_count']} → {stats['attack_count']} ({stats['change_pct']:+.1f}%)")

    # Minute-by-minute peak analysis
    print("\n⏱️  MINUTE-BY-MINUTE PEAK ACTIVITY")
    print("-" * 60)
    timeline = analysis['minute_timeline']
    peak_minutes = sorted(timeline.items(), key=lambda x: x[1]['total'], reverse=True)[:5]
    for minute, data in peak_minutes:
        top_cities = sorted(data['by_city'].items(), key=lambda x: x[1], reverse=True)[:3]
        cities_str = ', '.join([f"{c}({n})" for c, n in top_cities])
        print(f"  {minute} UTC: {data['total']} updates - Top: {cities_str}")


def main():
    """Main execution"""

    print("=" * 80)
    print("META EDGE NODE ATTACK CORRELATION ANALYSIS")
    print("=" * 80)

    # Load prefix locations
    print("\n[1/4] Loading prefix locations...")
    prefix_locations = load_prefix_locations()

    # Fetch attack period data
    print("\n[2/4] Fetching attack period BGP updates (Jan 9, 08:00-09:00)...")
    attack_updates = fetch_bgp_updates('AS32934', WINDOWS['attack_peak']['start'], WINDOWS['attack_peak']['end'])
    print(f"       Retrieved {len(attack_updates)} updates")

    # Fetch baseline data
    print("\n[3/4] Fetching baseline period BGP updates (Jan 2, 08:00-09:00)...")
    baseline_updates = fetch_bgp_updates('AS32934', WINDOWS['baseline']['start'], WINDOWS['baseline']['end'])
    print(f"       Retrieved {len(baseline_updates)} updates")

    # Analyze both periods
    print("\n[4/4] Analyzing and correlating data...")
    attack_analysis = analyze_updates(attack_updates, prefix_locations)
    baseline_analysis = analyze_updates(baseline_updates, prefix_locations)

    # Compare to baseline
    baseline_comparison = compare_baseline(attack_analysis, baseline_analysis)

    # Print results
    print_analysis(attack_analysis, baseline_comparison)

    # Save results
    results = {
        'analysis_timestamp': datetime.now().isoformat(),
        'attack_window': WINDOWS['attack_peak'],
        'baseline_window': WINDOWS['baseline'],
        'summary': {
            'attack_total_updates': len(attack_updates),
            'baseline_total_updates': len(baseline_updates),
            'cities_affected': len(attack_analysis['city_stats']),
            'prefixes_affected': len(attack_analysis['prefix_stats'])
        },
        'first_responders': identify_first_responders(attack_analysis['city_stats']),
        'highest_load': identify_highest_load(attack_analysis['city_stats']),
        'baseline_comparison': baseline_comparison,
        'attack_analysis': attack_analysis,
        'baseline_analysis': baseline_analysis
    }

    with open(RESULTS_FILE, 'w') as f:
        json.dump(results, f, indent=2, default=str)

    print(f"\n✅ Results saved to: {RESULTS_FILE}")

    return results


if __name__ == "__main__":
    main()
