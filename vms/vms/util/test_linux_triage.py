#!/usr/bin/env python3
"""
Test script for runLinuxTriage utility - Using Test1 project

This script demonstrates the programmatic use of LinuxTriageSession
for the Test1 project with testdb database.
"""

import sys
from .runLinuxTriage import LinuxTriageSession
from ..db import set_project_db


def test_triage_session():
    """Test the LinuxTriageSession functionality with Test1 project."""

    # Set to Test1 database
    print("Setting database to testdb (Test1 project)...")
    set_project_db('testdb')

    print("=" * 80)
    print("Testing LinuxTriageSession - Test1 Project")
    print("=" * 80)

    try:
        # Create session with Test1 project path
        print("\nInitializing triage session...")
        test1_path = "/home/gerry/vms/projects/Test1/"
        session = LinuxTriageSession(project_path=test1_path)

        print(f"\nSession initialized successfully!")
        print(f"  Project path: {session.project_path}")
        print(f"  NVD JSON path: {session.nvd_json_path}")
        print(f"  Total NVD CVEs: {len(session.nvd_cves.cves)}")
        print(f"  Unfixed Linux CVEs in DB: {len(session.db_cves)}")

        if session.db_cves:
            print(f"\nFirst 10 unfixed Linux CVEs:")
            for i, cve_id in enumerate(session.db_cves[:10], 1):
                print(f"  {i:3d}. {cve_id}")

            if len(session.db_cves) > 10:
                print(f"  ... and {len(session.db_cves) - 10} more")

            # Test finding a CVE in NVD data
            first_cve = session.db_cves[0]
            print(f"\nTesting CVE lookup for: {first_cve}")
            cve_data = session.find_cve_in_nvd(first_cve)

            if cve_data:
                print(f"  ✓ Found in NVD: Yes")
                cve_obj = cve_data.get('cve', {})
                print(f"  CVE ID: {cve_obj.get('id')}")
                print(f"  Published: {cve_obj.get('published')}")
                print(f"  Status: {cve_obj.get('vulnStatus')}")

                # Show description
                descriptions = cve_obj.get('descriptions', [])
                if descriptions:
                    desc = descriptions[0].get('value', '')
                    if len(desc) > 200:
                        print(f"  Description: {desc[:200]}...")
                    else:
                        print(f"  Description: {desc}")

                # Show severity if available
                metrics = cve_data.get('cve', {}).get('metrics', {})
                cvss_v31 = metrics.get('cvssMetricV31', [])
                cvss_v2 = metrics.get('cvssMetricV2', [])

                if cvss_v31:
                    cvss_data = cvss_v31[0].get('cvssData', {})
                    print(f"  CVSS v3.1: {cvss_data.get('baseScore')} ({cvss_data.get('baseSeverity')})")
                elif cvss_v2:
                    cvss_data = cvss_v2[0].get('cvssData', {})
                    print(f"  CVSS v2: {cvss_data.get('baseScore')} ({cvss_data.get('baseSeverity', 'N/A')})")
            else:
                print(f"  ✗ Found in NVD: No")
                print(f"    WARNING: CVE in database but not in NVD response file!")
        else:
            print("\nNo unfixed Linux CVEs found in database.")
            print("This might mean:")
            print("  - All Linux CVEs have been triaged")
            print("  - No Linux package CVEs in the database")
            print("  - Database connection issue")

        print("\n" + "=" * 80)
        print("Test completed successfully!")
        print("\nTo run interactive triage session:")
        print("  python -m vms.util.runLinuxTriage --db testdb --project /home/gerry/vms/projects/Test1")
        print("=" * 80)

        return True

    except FileNotFoundError as e:
        print(f"\nError: {e}")
        print("\nMake sure the NVD response file exists:")
        print("  /home/gerry/vms/projects/Test1/nvd_response/linux.json")
        return False

    except Exception as e:
        print(f"\nUnexpected error: {e}")
        import traceback
        traceback.print_exc()
        return False


if __name__ == "__main__":
    success = test_triage_session()
    sys.exit(0 if success else 1)
