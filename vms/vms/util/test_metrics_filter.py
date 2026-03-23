#!/usr/bin/env python3
"""
Test script for metrics* wildcard feature

Demonstrates how metrics* shows only the newest CVSS version
"""

import sys
from pprint import pprint
from .runLinuxTriage import LinuxTriageSession
from ..db import set_project_db

# Set to Test1 database
set_project_db('testdb')
test1_path = "/home/gerry/vms/projects/Test1/"

print("=" * 80)
print("Testing metrics* Wildcard Feature")
print("=" * 80)

# Create session
session = LinuxTriageSession(project_path=test1_path, config={
    "show_detail": None,
    "display_width": 100,
})

# Find a CVE with multiple metric versions
test_cves = ["CVE-2020-12656", "CVE-2019-20794", "CVE-1999-0656"]

for cve_id in test_cves:
    cve_data = session.find_cve_in_nvd(cve_id)
    if not cve_data:
        continue

    metrics = cve_data.get('cve', {}).get('metrics', {})
    if not metrics:
        continue

    print(f"\n{'=' * 80}")
    print(f"Testing CVE: {cve_id}")
    print(f"{'=' * 80}")

    # Show available metric versions
    metric_keys = list(metrics.keys())
    print(f"\nAvailable metric versions: {metric_keys}")

    # Test 1: Full metrics (without wildcard)
    print(f"\n{'─' * 80}")
    print("TEST 1: Using 'metrics' (shows all versions)")
    print(f"{'─' * 80}")
    config_full_metrics = {
        "show_detail": ['id', 'metrics'],
        "display_width": 100,
    }
    session_full = LinuxTriageSession(project_path=test1_path, config=config_full_metrics)
    filtered_full = session_full.filter_cve_data(cve_data)
    full_metrics = filtered_full.get('cve', {}).get('metrics', {})
    print(f"Metric keys returned: {list(full_metrics.keys())}")
    print(f"Number of versions: {len(full_metrics)}")

    # Test 2: Filtered metrics (with wildcard)
    print(f"\n{'─' * 80}")
    print("TEST 2: Using 'metrics*' (shows newest version only)")
    print(f"{'─' * 80}")
    config_filtered_metrics = {
        "show_detail": ['id', 'metrics*'],
        "display_width": 100,
    }
    session_filtered = LinuxTriageSession(project_path=test1_path, config=config_filtered_metrics)
    filtered_newest = session_filtered.filter_cve_data(cve_data)
    newest_metrics = filtered_newest.get('cve', {}).get('metrics', {})
    print(f"Metric keys returned: {list(newest_metrics.keys())}")
    print(f"Number of versions: {len(newest_metrics)}")

    # Show the filtered result
    print(f"\nFiltered metrics (newest only):")
    pprint(newest_metrics, width=100, sort_dicts=False)

    # Determine which version was selected
    if newest_metrics:
        newest_key = list(newest_metrics.keys())[0]
        print(f"\n✓ Selected newest version: {newest_key}")

        # Show CVSS score from the newest version
        if newest_metrics[newest_key]:
            metric_data = newest_metrics[newest_key][0]
            cvss_data = metric_data.get('cvssData', {})
            base_score = cvss_data.get('baseScore', 'N/A')
            base_severity = cvss_data.get('baseSeverity', 'N/A')
            print(f"  Base Score: {base_score}")
            print(f"  Severity: {base_severity}")

    # Only test first CVE that has metrics
    break

print("\n" + "=" * 80)
print("Comparison Summary")
print("=" * 80)
print("\nWithout wildcard ('metrics'):")
print("  - Shows ALL metric versions (cvssMetricV2, cvssMetricV31, etc.)")
print("  - Can result in 50+ lines of metric data")
print("  - Useful for complete analysis")

print("\nWith wildcard ('metrics*'):")
print("  - Shows ONLY the newest metric version")
print("  - Typically 20-30 lines")
print("  - Cleaner, faster to review")
print("  - Recommended for daily triage")

print("\nVersion priority (newest to oldest):")
print("  1. cvssMetricV40 / cvssMetricV4_0  (CVSS 4.0)")
print("  2. cvssMetricV31 / cvssMetricV3_1  (CVSS 3.1)")
print("  3. cvssMetricV30 / cvssMetricV3_0 / cvssMetricV3  (CVSS 3.0)")
print("  4. cvssMetricV2  (CVSS 2.0)")

print("\n" + "=" * 80)
print("Testing Complete!")
print("=" * 80)
print("\nTo use metrics* in your config:")
print("  config = {")
print("      'show_detail': ['id', 'descriptions', 'metrics*']")
print("  }")
print("\nOr use a profile with metrics*:")
print("  active_profile = 'clean'  # Uses metrics*")
print("  active_profile = 'summary'  # Uses metrics*")
