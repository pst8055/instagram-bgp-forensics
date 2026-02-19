#!/usr/bin/env python3
"""
Edge Node Attack Analysis
=========================
Analyzes how each Meta edge node (prefix) behaved during the Jan 9 attack.

Methodology:
1. Load edge prefixes from Cloudflare leak data
2. Query RIPE RIS for each prefix during attack window
3. Compare to baseline period
4. Aggregate by city/location
5. Identify attack origin indicators

Author: BGP Forensics Investigation
Date: January 2026
"""

import requests
import json
import time
import os
from datetime import datetime
from collections import defaultdict

# Configuration
RIPE_API_BASE = "https://stat.ripe.net/data/bgp-updates/data.json"
RATE_LIMIT_DELAY = 1.5  # seconds between API calls (respect rate limits)

# Time windows
ATTACK_WINDOW = {
    "start": "2026-01-09T08:00:00",
    "end": "2026-01-09T09:00:00",
    "label": "attack_peak"
}

BASELINE_WINDOW = {
    "start": "2026-01-02T08:00:00",
    "end": "2026-01-02T09:00:00",
    "label": "baseline"
}

# Paths
DATA_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__))) + "/data"
CHECKPOINT_FILE = f"{DATA_DIR}/edge_attack_checkpoint.json"
RESULTS_FILE = f"{DATA_DIR}/edge_node_attack_behavior.json"


def load_edge_prefixes():
    """Load edge prefixes and their locations from Cloudflare leak data"""

    # Load the OSINT summary which has prefixes mapped to locations
    summary_file = f"{DATA_DIR}/osint_results/meta_osint_summary_20260131_135820.json"

    with open(summary_file, 'r') as f:
        data = json.load(f)

    # Build prefix -> location mapping
    prefix_locations = {}
    for location, info in data.get('locations', {}).items():
        for prefix in info.get('prefixes', []):
            prefix_locations[prefix] = {
                'city': location,
                'lat': info.get('lat'),
                'lon': info.get('lon')
            }

    print(f"Loaded {len(prefix_locations)} prefixes from {len(data.get('locations', {}))} cities")
    return prefix_locations


def query_prefix_updates(prefix, start_time, end_time):
    """Query RIPE RIS for BGP updates for a specific prefix"""

    params = {
        "resource": prefix,
        "starttime": start_time,
        "endtime": end_time
    }

    try:
        response = requests.get(RIPE_API_BASE, params=params, timeout=30)
        response.raise_for_status()
        data = response.json()

        updates = data.get('data', {}).get('updates', [])

        # Parse updates
        result = {
            'total': len(updates),
            'announcements': sum(1 for u in updates if u.get('type') == 'A'),
            'withdrawals': sum(1 for u in updates if u.get('type') == 'W'),
            'timestamps': [],
            'by_minute': defaultdict(int)
        }

        # Extract timing information
        for update in updates:
            ts = update.get('timestamp', '')
            if ts:
                result['timestamps'].append(ts)
                # Extract minute
                if 'T' in ts:
                    minute = ts.split('T')[1][:5]  # HH:MM
                    result['by_minute'][minute] += 1

        result['by_minute'] = dict(result['by_minute'])

        return result

    except Exception as e:
        return {'error': str(e), 'total': 0}


def load_checkpoint():
    """Load checkpoint if exists"""
    if os.path.exists(CHECKPOINT_FILE):
        with open(CHECKPOINT_FILE, 'r') as f:
            return json.load(f)
    return {'completed': [], 'results': {}}


def save_checkpoint(checkpoint):
    """Save checkpoint"""
    with open(CHECKPOINT_FILE, 'w') as f:
        json.dump(checkpoint, f, indent=2)


def analyze_edge_nodes(prefix_locations, sample_size=None):
    """
    Main analysis: Query each edge prefix for attack and baseline periods

    Args:
        prefix_locations: dict mapping prefix -> location info
        sample_size: if set, only analyze this many prefixes (for testing)
    """

    checkpoint = load_checkpoint()
    completed = set(checkpoint.get('completed', []))
    results = checkpoint.get('results', {})

    prefixes = list(prefix_locations.keys())
    if sample_size:
        prefixes = prefixes[:sample_size]

    total = len(prefixes)
    print(f"\nAnalyzing {total} prefixes...")
    print(f"Already completed: {len(completed)}")
    print(f"Remaining: {total - len(completed)}")
    print("-" * 60)

    for i, prefix in enumerate(prefixes):
        if prefix in completed:
            continue

        location = prefix_locations[prefix]
        city = location['city']

        print(f"[{i+1}/{total}] {prefix} ({city})...", end=" ", flush=True)

        # Query attack period
        attack_data = query_prefix_updates(
            prefix,
            ATTACK_WINDOW['start'],
            ATTACK_WINDOW['end']
        )
        time.sleep(RATE_LIMIT_DELAY)

        # Query baseline period
        baseline_data = query_prefix_updates(
            prefix,
            BASELINE_WINDOW['start'],
            BASELINE_WINDOW['end']
        )
        time.sleep(RATE_LIMIT_DELAY)

        # Calculate change
        baseline_total = baseline_data.get('total', 0)
        attack_total = attack_data.get('total', 0)

        if baseline_total > 0:
            change_pct = ((attack_total - baseline_total) / baseline_total) * 100
        else:
            change_pct = float('inf') if attack_total > 0 else 0

        # Find first response time during attack
        first_response = None
        if attack_data.get('timestamps'):
            first_response = min(attack_data['timestamps'])

        results[prefix] = {
            'city': city,
            'lat': location.get('lat'),
            'lon': location.get('lon'),
            'baseline': {
                'total': baseline_total,
                'announcements': baseline_data.get('announcements', 0),
                'withdrawals': baseline_data.get('withdrawals', 0)
            },
            'attack': {
                'total': attack_total,
                'announcements': attack_data.get('announcements', 0),
                'withdrawals': attack_data.get('withdrawals', 0),
                'by_minute': attack_data.get('by_minute', {}),
                'first_response': first_response
            },
            'change_pct': change_pct
        }

        completed.add(prefix)

        # Save checkpoint every 10 prefixes
        if len(completed) % 10 == 0:
            save_checkpoint({'completed': list(completed), 'results': results})
            print(f"✓ (checkpoint saved)")
        else:
            print(f"✓ attack={attack_total}, baseline={baseline_total}")

    # Final save
    save_checkpoint({'completed': list(completed), 'results': results})

    return results


def aggregate_by_city(results):
    """Aggregate results by city"""

    city_stats = defaultdict(lambda: {
        'prefixes': [],
        'baseline_total': 0,
        'attack_total': 0,
        'first_response': None,
        'lat': None,
        'lon': None
    })

    for prefix, data in results.items():
        city = data['city']
        city_stats[city]['prefixes'].append(prefix)
        city_stats[city]['baseline_total'] += data['baseline']['total']
        city_stats[city]['attack_total'] += data['attack']['total']
        city_stats[city]['lat'] = data.get('lat')
        city_stats[city]['lon'] = data.get('lon')

        # Track earliest response
        first = data['attack'].get('first_response')
        if first:
            if city_stats[city]['first_response'] is None:
                city_stats[city]['first_response'] = first
            elif first < city_stats[city]['first_response']:
                city_stats[city]['first_response'] = first

    # Calculate changes and sort
    for city in city_stats:
        baseline = city_stats[city]['baseline_total']
        attack = city_stats[city]['attack_total']
        if baseline > 0:
            city_stats[city]['change_pct'] = ((attack - baseline) / baseline) * 100
        else:
            city_stats[city]['change_pct'] = float('inf') if attack > 0 else 0

    return dict(city_stats)


def find_attack_origin(city_stats):
    """Analyze timing to identify likely attack origin/target"""

    # Sort by first response time
    cities_by_time = []
    for city, stats in city_stats.items():
        if stats.get('first_response'):
            cities_by_time.append({
                'city': city,
                'first_response': stats['first_response'],
                'attack_total': stats['attack_total'],
                'change_pct': stats['change_pct']
            })

    cities_by_time.sort(key=lambda x: x['first_response'])

    # Sort by traffic increase
    cities_by_load = sorted(
        [{'city': c, **s} for c, s in city_stats.items()],
        key=lambda x: x.get('attack_total', 0),
        reverse=True
    )

    return {
        'first_responders': cities_by_time[:10],
        'highest_load': cities_by_load[:10]
    }


def generate_minute_timeline(results):
    """Generate minute-by-minute timeline across all edge nodes"""

    timeline = defaultdict(lambda: defaultdict(int))

    for prefix, data in results.items():
        city = data['city']
        by_minute = data['attack'].get('by_minute', {})
        for minute, count in by_minute.items():
            timeline[minute][city] += count
            timeline[minute]['_total'] += count

    # Sort by time
    sorted_timeline = {}
    for minute in sorted(timeline.keys()):
        sorted_timeline[minute] = dict(timeline[minute])

    return sorted_timeline


def save_results(results, city_stats, origin_analysis, timeline):
    """Save all results to file"""

    output = {
        'analysis_timestamp': datetime.now().isoformat(),
        'attack_window': ATTACK_WINDOW,
        'baseline_window': BASELINE_WINDOW,
        'summary': {
            'total_prefixes_analyzed': len(results),
            'total_cities': len(city_stats),
            'attack_total_updates': sum(r['attack']['total'] for r in results.values()),
            'baseline_total_updates': sum(r['baseline']['total'] for r in results.values())
        },
        'origin_analysis': origin_analysis,
        'city_aggregation': city_stats,
        'minute_timeline': timeline,
        'prefix_details': results
    }

    with open(RESULTS_FILE, 'w') as f:
        json.dump(output, f, indent=2)

    print(f"\nResults saved to: {RESULTS_FILE}")
    return output


def print_summary(city_stats, origin_analysis):
    """Print summary to console"""

    print("\n" + "=" * 70)
    print("EDGE NODE ATTACK BEHAVIOR ANALYSIS")
    print("=" * 70)

    print("\n📍 FIRST RESPONDERS (Attack Origin Indicators):")
    print("-" * 50)
    for i, city in enumerate(origin_analysis['first_responders'][:5], 1):
        print(f"  {i}. {city['city']}")
        print(f"     First response: {city['first_response']}")
        print(f"     Updates: {city['attack_total']} ({city['change_pct']:+.1f}% vs baseline)")

    print("\n🔥 HIGHEST LOAD (Most Stressed Edge Nodes):")
    print("-" * 50)
    for i, city in enumerate(origin_analysis['highest_load'][:10], 1):
        change = city.get('change_pct', 0)
        if change == float('inf'):
            change_str = "∞"
        else:
            change_str = f"{change:+.1f}%"
        print(f"  {i}. {city['city']}: {city['attack_total']} updates ({change_str})")

    print("\n" + "=" * 70)


def main():
    """Main execution"""

    print("=" * 70)
    print("META EDGE NODE ATTACK BEHAVIOR ANALYSIS")
    print("Attack Window: Jan 9, 2026 08:00-09:00 UTC")
    print("=" * 70)

    # Load edge prefixes
    print("\n[1/5] Loading edge prefixes from Cloudflare leak data...")
    prefix_locations = load_edge_prefixes()

    # Check for existing results
    if os.path.exists(RESULTS_FILE):
        print(f"\n⚠️  Results file exists: {RESULTS_FILE}")
        print("    Loading existing results...")
        with open(RESULTS_FILE, 'r') as f:
            existing = json.load(f)

        results = existing.get('prefix_details', {})
        print(f"    Found {len(results)} analyzed prefixes")

        # Check if complete
        if len(results) >= len(prefix_locations):
            print("    Analysis already complete!")
            city_stats = aggregate_by_city(results)
            origin_analysis = find_attack_origin(city_stats)
            print_summary(city_stats, origin_analysis)
            return existing

    # Analyze edge nodes
    print("\n[2/5] Querying RIPE RIS for each prefix...")
    print("       (This will take time due to rate limiting)")
    results = analyze_edge_nodes(prefix_locations)

    # Aggregate by city
    print("\n[3/5] Aggregating results by city...")
    city_stats = aggregate_by_city(results)

    # Analyze attack origin
    print("\n[4/5] Analyzing attack timing...")
    origin_analysis = find_attack_origin(city_stats)

    # Generate timeline
    print("\n[5/5] Generating minute-by-minute timeline...")
    timeline = generate_minute_timeline(results)

    # Save and print results
    output = save_results(results, city_stats, origin_analysis, timeline)
    print_summary(city_stats, origin_analysis)

    return output


if __name__ == "__main__":
    main()
