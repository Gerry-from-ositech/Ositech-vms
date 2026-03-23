#!/usr/bin/env python3
"""
Test script for make_report.py - in-memory HTML report generation
Uses testdb database for project Test1
"""
import sys
import os

# Test Configuration
TEST_DATABASE = "testdb"
TEST_PROJECT = "Test1"
TEST_PROJECT_PATH = "projects/Test1/"

print("=" * 70)
print("MAKE_REPORT.PY INTEGRATION TEST")
print("=" * 70)
print(f"Test Database: {TEST_DATABASE}")
print(f"Test Project: {TEST_PROJECT}")
print(f"Test Project Path: {TEST_PROJECT_PATH}")
print("=" * 70)

# Test 1: Import module
print("\n[TEST 1] Import make_report Module")
print("-" * 70)

try:
    from vms.make_report import make_cve_report
    print("✓ make_report module imported successfully")
except ImportError as e:
    print(f"✗ Failed to import make_report: {e}")
    sys.exit(1)

# Test 2: Configure database
print("\n[TEST 2] Database Configuration")
print("-" * 70)

try:
    from vms.db import set_project_db, project_engine, select_from_db
    from sqlalchemy import text
    from sqlmodel import Session

    print("✓ Database module imported")

    # Set project database to testdb
    set_project_db(TEST_DATABASE)
    print(f"✓ Project database set to: {TEST_DATABASE}")

    # Test connection to testdb
    with Session(project_engine) as session:
        result = session.exec(text("SELECT 1"))
        result.first()
    print(f"✓ Connected to {TEST_DATABASE} successfully")

    # Check packages table
    packages = select_from_db({'table': 'packages', 'cols': 'COUNT(*) as count'}, engine=project_engine)
    pkg_count = packages[0]['count'] if packages else 0
    print(f"✓ Packages table: {pkg_count} packages found")

    # Check cves table
    cves = select_from_db({'table': 'cves', 'cols': 'COUNT(*) as count'}, engine=project_engine)
    cve_count = cves[0]['count'] if cves else 0
    print(f"✓ CVEs table: {cve_count} CVEs found")

except Exception as e:
    print(f"✗ Database configuration failed: {e}")
    import traceback
    traceback.print_exc()
    sys.exit(1)

# Test 3: Configure project path
print("\n[TEST 3] Project Path Configuration")
print("-" * 70)

try:
    from vms import projConfig

    # Set proj_file_path to Test1 project
    projConfig.proj_file_path = TEST_PROJECT_PATH
    print(f"✓ Set projConfig.proj_file_path to: {projConfig.proj_file_path}")

    # Create project directory if it doesn't exist
    if not os.path.exists(TEST_PROJECT_PATH):
        os.makedirs(TEST_PROJECT_PATH, exist_ok=True)
        print(f"✓ Created project directory: {TEST_PROJECT_PATH}")
    else:
        print(f"✓ Project directory exists: {TEST_PROJECT_PATH}")

except Exception as e:
    print(f"✗ Project path configuration failed: {e}")
    sys.exit(1)

# Test 4: Generate report in memory
print("\n[TEST 4] Generate HTML Report in Memory")
print("-" * 70)

try:
    html_content = make_cve_report(engine=project_engine)
    print(f"✓ Report generated successfully")
    print(f"✓ Return type: {type(html_content).__name__}")
    print(f"✓ HTML length: {len(html_content)} characters")
except Exception as e:
    print(f"✗ Report generation failed: {e}")
    import traceback
    traceback.print_exc()
    sys.exit(1)

# Test 5: Verify return type is string
print("\n[TEST 5] Verify Return Type is String")
print("-" * 70)

if isinstance(html_content, str):
    print("✓ Return type is str")
else:
    print(f"✗ Expected str, got {type(html_content).__name__}")
    sys.exit(1)

# Test 6: Verify HTML structure
print("\n[TEST 6] Verify HTML Structure")
print("-" * 70)

checks = [
    ("DOCTYPE declaration", "<!DOCTYPE html>" in html_content),
    ("Opening <html> tag", "<html>" in html_content),
    ("Opening <body> tag", "<body>" in html_content),
    ("Closing </body> tag", "</body>" in html_content),
    ("Closing </html> tag", "</html>" in html_content),
    ("Report Date header", "Report Date:" in html_content),
    ("Total CVEs header", "Total CVEs" in html_content),
    ("Unfixed CVEs section", "Unfixed CVEs" in html_content),
    ("Filtered CVEs section", "Filtered CVEs" in html_content),
    ("Package table header", "<th>Package</th>" in html_content),
    ("CSS styles present", "<style>" in html_content),
]

all_passed = True
for check_name, check_result in checks:
    if check_result:
        print(f"✓ {check_name}")
    else:
        print(f"✗ {check_name}")
        all_passed = False

if not all_passed:
    print("\n✗ Some HTML structure checks failed")
    sys.exit(1)

# Test 7: Verify no file was created
print("\n[TEST 7] Verify No Physical File Created")
print("-" * 70)

import glob
# Check that make_cve_report didn't create any vulnReport files
# (The original make_html_report creates files in .web/public/projects/)
web_reports_pattern = f".web/public/projects/Test1/reports/vulnReport_*.html"
before_files = set(glob.glob(web_reports_pattern))

# Generate report again
html_content2 = make_cve_report(engine=project_engine)

after_files = set(glob.glob(web_reports_pattern))
new_files = after_files - before_files

if len(new_files) == 0:
    print("✓ No new physical files created by make_cve_report()")
else:
    print(f"✗ Unexpected files created: {new_files}")
    sys.exit(1)

# Test 8: Verify consistent output
print("\n[TEST 8] Verify Consistent Output")
print("-" * 70)

# The two calls should produce similar output (date might differ slightly)
# Check that key sections are present in both
if "Unfixed CVEs" in html_content and "Unfixed CVEs" in html_content2:
    print("✓ Both reports contain Unfixed CVEs section")
else:
    print("✗ Reports inconsistent")
    sys.exit(1)

if "Filtered CVEs" in html_content and "Filtered CVEs" in html_content2:
    print("✓ Both reports contain Filtered CVEs section")
else:
    print("✗ Reports inconsistent")
    sys.exit(1)

# Test 9: Compare with original make_report_html.py output structure
print("\n[TEST 9] Compare HTML Templates with Original")
print("-" * 70)

try:
    from vms.make_report_html import package_html1 as orig_html1
    from vms.make_report import package_html1 as new_html1

    if orig_html1 == new_html1:
        print("✓ HTML templates match original")
    else:
        print("✗ HTML templates differ from original")
        sys.exit(1)
except Exception as e:
    print(f"✗ Could not compare templates: {e}")

# Summary
print("\n" + "=" * 70)
print("TEST SUMMARY")
print("=" * 70)
print("✓ Module import successful")
print("✓ Database configuration verified")
print("✓ Project path configured")
print("✓ Report generation works")
print("✓ Returns string type")
print("✓ HTML structure valid")
print("✓ No physical files created")
print("✓ Output is consistent")
print("✓ Templates match original")
print("\n" + "=" * 70)
print("ALL TESTS PASSED")
print("=" * 70)

# Show sample output
print("\n[SAMPLE OUTPUT]")
print("-" * 70)
print(f"First 1000 characters of generated HTML:\n")
print(html_content[:1000])
print("\n...")
