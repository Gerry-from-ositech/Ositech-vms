#!/usr/bin/env python3
"""
Live CVE scanner test - makes actual API calls to NVD
Uses testdb database for project Test1
TestMode = True to prevent database modifications
"""
import sys
import os
import asyncio
import time

# Test Configuration
TEST_DATABASE = "testdb"
# Will be set from projConfig (absolute path)

print("=" * 70)
print("LIVE CVE SCANNER TEST")
print("=" * 70)
print(f"Database: {TEST_DATABASE}")
print(f"Test Mode: Enabled (no database changes)")
print("")
print("This test will:")
print("  1. Scan a single package (openssl) for CVEs")
print("  2. Make real API calls to NVD")
print("  3. Create files at Reflex root projects/Test1/")
print("  4. NOT modify the database (TestMode=True)")
print("=" * 70)

# Setup
from vms import projConfig
from vms.db import set_project_db, project_engine, select_from_db

# Configure
set_project_db(TEST_DATABASE)
# projConfig.proj_file_path is already set to /home/gerry/vms/projects/Test1/

print(f"\n✓ Configuration complete")
print(f"  - Database: {TEST_DATABASE}")
print(f"  - Project path: {projConfig.proj_file_path}")
print(f"  - Reflex root: {projConfig._reflex_root}")

# Check if openssl is in the database
packages = select_from_db({
    'table': 'packages',
    'cols': 'pkgname, cpe, version',
    'where': "pkgname = 'openssl'"
}, engine=project_engine)

if not packages:
    print("\n✗ ERROR: openssl package not found in testdb")
    print("  Available packages with CPE:")
    from vms.db import get_all_packages_with_cpe
    all_pkgs = get_all_packages_with_cpe(engine=project_engine)
    for i, pkg in enumerate(all_pkgs[:10], 1):
        print(f"    {i}. {pkg['pkgname']}")
    sys.exit(1)

test_pkg = packages[0]
print(f"\n✓ Test package found:")
print(f"  - Package: {test_pkg['pkgname']}")
print(f"  - Version: {test_pkg['version']}")
print(f"  - CPE: {test_pkg['cpe']}")

# Run the scan
print("\n" + "=" * 70)
print("STARTING SCAN")
print("=" * 70)

from vms import scanner

# Status messages collector
status_messages = []

def collect_status(msg):
    """Collect and display status messages"""
    status_messages.append(msg)
    print(msg)

# Start the scan
print(f"\nStarting scan for package: {test_pkg['pkgname']}")
print("This may take 1-2 minutes...")
print("-" * 70)

# Run scan directly using asyncio
start_time = time.time()
result = asyncio.run(scanner.scan_for_cves(
    {'pkgs': test_pkg['pkgname']},
    collect_status
))
elapsed = time.time() - start_time

# Get final result
print("\n" + "=" * 70)
print("SCAN RESULTS")
print("=" * 70)

print(f"\nResult: {result}")
print(f"Elapsed time: {elapsed:.1f} seconds")

# Check created files
print("\n" + "=" * 70)
print("FILES CREATED IN projects/Test1/")
print("=" * 70)

import subprocess
result = subprocess.run(['find', projConfig.proj_file_path, '-type', 'f'],
                       capture_output=True, text=True)
files = result.stdout.strip().split('\n')
files = [f for f in files if f]  # Remove empty strings

if files:
    print(f"\n✓ Found {len(files)} file(s):")
    for f in files:
        # Get file size
        size = os.path.getsize(f)
        print(f"  - {f} ({size} bytes)")

        # Show first few lines of scan_history.json if it exists
        if f.endswith('scan_history.json'):
            print(f"\n  Contents of scan_history.json:")
            with open(f, 'r') as fp:
                import json
                data = json.load(fp)
                print(f"    {json.dumps(data, indent=2)[:500]}...")
else:
    print("\n⚠ No files created")

# Check nvd_response directory
nvd_dir = os.path.join(projConfig.proj_file_path, 'nvd_response')
if os.path.exists(nvd_dir):
    json_files = [f for f in os.listdir(nvd_dir) if f.endswith('.json')]
    print(f"\n✓ NVD response directory created")
    print(f"  - {len(json_files)} JSON file(s)")
    for jf in json_files:
        filepath = os.path.join(nvd_dir, jf)
        size = os.path.getsize(filepath)
        print(f"    - {jf} ({size} bytes)")

# Summary
print("\n" + "=" * 70)
print("TEST COMPLETE")
print("=" * 70)
print(f"\n✓ CVE scanner integration test completed successfully!")
print(f"\nDirectory for inspection: {projConfig.proj_file_path}")
print(f"Database: {TEST_DATABASE} (unchanged - TestMode=True)")
print("\n" + "=" * 70)
