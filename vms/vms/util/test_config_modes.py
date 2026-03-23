#!/usr/bin/env python3
"""
Test script to demonstrate different display configuration modes

This shows how the triage_config.py file controls CVE display.
"""

import sys
from .runLinuxTriage import LinuxTriageSession
from ..db import set_project_db

# Set to Test1 database
set_project_db('testdb')
test1_path = "/home/gerry/vms/projects/Test1/"

print("=" * 80)
print("Testing Different Display Configurations")
print("=" * 80)

# Test 1: Full display (default)
print("\n" + "=" * 80)
print("TEST 1: Full Display (all fields)")
print("=" * 80)

config_full = {
    "show_detail": None,
    "display_width": 100,
    "display_depth": None,
}

session = LinuxTriageSession(project_path=test1_path, config=config_full)
print("\nDisplaying CVE-2020-12656 with FULL details:")
cve_data = session.find_cve_in_nvd("CVE-2020-12656")
if cve_data:
    filtered = session.filter_cve_data(cve_data)
    print(f"Number of fields: {len(filtered.get('cve', {}))}")
    print(f"Fields: {list(filtered.get('cve', {}).keys())}")

# Test 2: Summary mode
print("\n" + "=" * 80)
print("TEST 2: Summary Display (id, published, lastModified, vulnStatus, descriptions, metrics)")
print("=" * 80)

config_summary = {
    "show_detail": ['id', 'published', 'lastModified', 'vulnStatus', 'descriptions', 'metrics'],
    "display_width": 100,
    "display_depth": None,
}

session2 = LinuxTriageSession(project_path=test1_path, config=config_summary)
print("\nDisplaying CVE-2020-12656 with SUMMARY details:")
cve_data2 = session2.find_cve_in_nvd("CVE-2020-12656")
if cve_data2:
    filtered2 = session2.filter_cve_data(cve_data2)
    print(f"Number of fields: {len(filtered2.get('cve', {}))}")
    print(f"Fields: {list(filtered2.get('cve', {}).keys())}")
    print("\nFiltered CVE data:")
    from pprint import pprint
    pprint(filtered2, width=100, sort_dicts=False)

# Test 3: Minimal mode
print("\n" + "=" * 80)
print("TEST 3: Minimal Display (id, vulnStatus, descriptions)")
print("=" * 80)

config_minimal = {
    "show_detail": ['id', 'vulnStatus', 'descriptions'],
    "display_width": 100,
    "display_depth": None,
}

session3 = LinuxTriageSession(project_path=test1_path, config=config_minimal)
print("\nDisplaying CVE-2020-12656 with MINIMAL details:")
cve_data3 = session3.find_cve_in_nvd("CVE-2020-12656")
if cve_data3:
    filtered3 = session3.filter_cve_data(cve_data3)
    print(f"Number of fields: {len(filtered3.get('cve', {}))}")
    print(f"Fields: {list(filtered3.get('cve', {}).keys())}")
    print("\nFiltered CVE data:")
    pprint(filtered3, width=100, sort_dicts=False)

# Test 4: Metrics only
print("\n" + "=" * 80)
print("TEST 4: Metrics Focus (id, descriptions, metrics)")
print("=" * 80)

config_metrics = {
    "show_detail": ['id', 'descriptions', 'metrics'],
    "display_width": 100,
    "display_depth": None,
}

session4 = LinuxTriageSession(project_path=test1_path, config=config_metrics)
print("\nDisplaying CVE-2020-12656 with METRICS focus:")
cve_data4 = session4.find_cve_in_nvd("CVE-2020-12656")
if cve_data4:
    filtered4 = session4.filter_cve_data(cve_data4)
    print(f"Number of fields: {len(filtered4.get('cve', {}))}")
    print(f"Fields: {list(filtered4.get('cve', {}).keys())}")
    print("\nFiltered CVE data:")
    pprint(filtered4, width=100, sort_dicts=False)

print("\n" + "=" * 80)
print("Configuration Testing Complete!")
print("=" * 80)
print("\nTo change display mode, edit vms/util/triage_config.py")
print("Set 'active_profile' to: 'full', 'summary', 'metrics_only', 'minimal', or 'references'")
print("Or customize 'show_detail' in the config dictionary.")
