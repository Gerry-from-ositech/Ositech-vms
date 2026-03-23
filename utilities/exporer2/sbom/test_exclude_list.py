#!/usr/bin/env python3
"""
Test script to verify that exclude_list only affects packageDBdata.csv
and not other outputs (SBOM JSON, HTML graphs).
"""

import json
import csv
import sys
from pathlib import Path


def test_exclude_list():
    """
    Test that excluded packages appear in SBOM but not in packageDBdata.csv
    """
    print("Testing exclude_list functionality...")
    print("=" * 80)

    # Files to check
    sbom_file = "exp2-sbom.json"
    csv_file = "packageDBdata.csv"

    # Test packages - modify these based on actual data
    # For this test, we'll check some common packages that might be excluded
    test_packages = ['zlib', 'libopenssl', 'base-files', 'busybox']

    # Read SBOM file
    if not Path(sbom_file).exists():
        print(f"❌ SBOM file '{sbom_file}' not found. Run buildExp2Sbom.py first.")
        return False

    print(f"\n1. Reading SBOM file: {sbom_file}")
    with open(sbom_file, 'r') as f:
        sbom_data = json.load(f)

    # Extract component names from SBOM
    sbom_components = set()
    if 'components' in sbom_data:
        for component in sbom_data['components']:
            if 'name' in component:
                sbom_components.add(component['name'])

    print(f"   Found {len(sbom_components)} components in SBOM")

    # Read CSV file
    if not Path(csv_file).exists():
        print(f"❌ CSV file '{csv_file}' not found. Run buildExp2Sbom.py first.")
        return False

    print(f"\n2. Reading CSV file: {csv_file}")
    with open(csv_file, 'r') as f:
        reader = csv.DictReader(f)
        csv_packages = set()
        for row in reader:
            if 'pkgname' in row:
                csv_packages.add(row['pkgname'])

    print(f"   Found {len(csv_packages)} packages in CSV")

    # Compare counts
    print(f"\n3. Comparison:")
    print(f"   SBOM components: {len(sbom_components)}")
    print(f"   CSV packages: {len(csv_packages)}")
    print(f"   Difference: {len(sbom_components) - len(csv_packages)}")

    # Check for test packages
    print(f"\n4. Checking test packages in both files:")
    print(f"   {'Package':<20} {'In SBOM':<15} {'In CSV':<15}")
    print(f"   {'-' * 50}")

    for pkg in test_packages:
        in_sbom = "✓ Yes" if pkg in sbom_components else "✗ No"
        in_csv = "✓ Yes" if pkg in csv_packages else "✗ No"
        print(f"   {pkg:<20} {in_sbom:<15} {in_csv:<15}")

    # Show packages in SBOM but not in CSV
    only_in_sbom = sbom_components - csv_packages
    if only_in_sbom:
        print(f"\n5. Packages in SBOM but NOT in CSV ({len(only_in_sbom)} total):")
        # Show first 20
        for pkg in sorted(only_in_sbom)[:20]:
            print(f"   - {pkg}")
        if len(only_in_sbom) > 20:
            print(f"   ... and {len(only_in_sbom) - 20} more")
    else:
        print(f"\n5. ✓ All SBOM components are in the CSV (no exclusions detected)")

    # Show packages in CSV but not in SBOM (should not happen)
    only_in_csv = csv_packages - sbom_components
    if only_in_csv:
        print(f"\n6. ⚠️  WARNING: Packages in CSV but NOT in SBOM ({len(only_in_csv)} total):")
        for pkg in sorted(only_in_csv)[:20]:
            print(f"   - {pkg}")
        if len(only_in_csv) > 20:
            print(f"   ... and {len(only_in_csv) - 20} more")

    print(f"\n{'=' * 80}")
    print("Test complete!")

    return True


def main():
    """Main entry point."""
    try:
        test_exclude_list()
    except Exception as e:
        print(f"\n❌ Error during test: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)


if __name__ == "__main__":
    main()
