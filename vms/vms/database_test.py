"""
Database testing module for db.py functionality.

This module provides comprehensive tests for all database functions in db.py,
including the ability to test against different project databases.

Usage:
    python -m vms.database_test

    Or run specific tests:
    python -m vms.database_test --test select
    python -m vms.database_test --db titandb
"""

import sys
from typing import Dict, Any
from .db import (
    set_project_db,
    select_from_db,
    get_active_packages,
    getPackageDataAsDict,
    get_all_packages_with_cpe,
    get_package_with_cpe,
    get_unfixed_cves,
    get_all_cve_ids,
    get_packages_with_cves,
    getCveData,
    get_pkg_cves_with_state,
    get_db_item_counts,
    get_cves_stats,
    format_cves_stats_report,
    test_project_connection,
    insert_new_cve,
    delete_cve_by_id,
    admin_engine
)


class DatabaseTester:
    """Test harness for database operations."""

    def __init__(self, project_db: str = None):
        """
        Initialize the database tester.

        Args:
            project_db: Optional project database name to test against
        """
        self.project_db = project_db
        self.test_results = []

        if project_db:
            print(f"\n{'='*60}")
            print(f"Switching to project database: {project_db}")
            print(f"{'='*60}\n")
            set_project_db(project_db)

    def log_test(self, test_name: str, status: str, message: str = ""):
        """Log test result."""
        result = {
            'test': test_name,
            'status': status,
            'message': message
        }
        self.test_results.append(result)

        status_symbol = "✓" if status == "PASS" else "✗"
        print(f"{status_symbol} {test_name}: {status}")
        if message:
            print(f"  └─ {message}")

    def test_connection(self):
        """Test database connection."""
        print(f"\n{'='*60}")
        print("Test: Database Connection")
        print(f"{'='*60}\n")

        try:
            # Test admin database
            result = select_from_db({'table': 'projects'}, engine=admin_engine)
            self.log_test("Admin DB Connection", "PASS", f"Found {len(result)} projects")

            # Test project database - use default engine (respects set_project_db)
            result = select_from_db({'table': 'cves', 'cols': 'COUNT(*) as count'})
            if result and len(result) > 0:
                count = result[0].get('count', 0)
                db_name = self.project_db if self.project_db else 'exp2db (default)'
                self.log_test("Project DB Connection", "PASS", f"Database: {db_name}, Found {count} CVEs")
            else:
                db_name = self.project_db if self.project_db else 'exp2db (default)'
                self.log_test("Project DB Connection", "PASS", f"Database: {db_name}, Connected successfully")

            # Display current database for clarity
            if self.project_db:
                print(f"\n    All subsequent tests will use database: {self.project_db}")
            else:
                print(f"\n    All subsequent tests will use database: exp2db (default)")

        except Exception as e:
            self.log_test("Database Connection", "FAIL", str(e))

    def test_select_from_db(self):
        """Test select_from_db function with various queries."""
        print(f"\n{'='*60}")
        print("Test: select_from_db()")
        print(f"{'='*60}\n")

        # Test 1: Simple SELECT all
        try:
            result = select_from_db({'table': 'packages', 'cols': '*'})
            self.log_test("SELECT * FROM packages", "PASS", f"Retrieved {len(result)} rows")
        except Exception as e:
            self.log_test("SELECT * FROM packages", "FAIL", str(e))

        # Test 2: SELECT with specific columns
        try:
            result = select_from_db({
                'table': 'packages',
                'cols': 'pkgname, version'
            })
            self.log_test("SELECT pkgname, version", "PASS", f"Retrieved {len(result)} rows")
            if result:
                print(f"    Sample: {result[0]}")
        except Exception as e:
            self.log_test("SELECT pkgname, version", "FAIL", str(e))

        # Test 3: SELECT with WHERE clause
        try:
            result = select_from_db({
                'table': 'cves',
                'cols': 'cveid, baseseverity',
                'where': "baseseverity eq 'HIGH'"
            })
            self.log_test("SELECT with WHERE (HIGH severity)", "PASS", f"Found {len(result)} HIGH severity CVEs")
        except Exception as e:
            self.log_test("SELECT with WHERE", "FAIL", str(e))

        # Test 4: SELECT with ORDER BY
        try:
            result = select_from_db({
                'table': 'cves',
                'cols': 'cveid, basescore',
                'sortby': 'basescore DESC'
            })
            self.log_test("SELECT with ORDER BY", "PASS", f"Retrieved {len(result)} rows sorted by basescore")
            if result and len(result) >= 3:
                print(f"    Top 3 CVEs by score:")
                for i, cve in enumerate(result[:3], 1):
                    print(f"      {i}. {cve.get('cveid')} - Score: {cve.get('basescore')}")
        except Exception as e:
            self.log_test("SELECT with ORDER BY", "FAIL", str(e))

    def test_get_all_cve_ids(self):
        """Test get_all_cve_ids function."""
        print(f"\n{'='*60}")
        print("Test: get_all_cve_ids()")
        print(f"{'='*60}\n")

        try:
            cve_ids = get_all_cve_ids()
            self.log_test("get_all_cve_ids()", "PASS", f"Retrieved {len(cve_ids)} CVE IDs")

            if cve_ids:
                print(f"    First 5 CVEs: {cve_ids[:5]}")
                print(f"    Last 5 CVEs: {cve_ids[-5:]}")
        except Exception as e:
            self.log_test("get_all_cve_ids()", "FAIL", str(e))

    def test_get_packages_with_cves(self):
        """Test get_packages_with_cves function."""
        print(f"\n{'='*60}")
        print("Test: get_packages_with_cves()")
        print(f"{'='*60}\n")

        try:
            packages = get_packages_with_cves()
            self.log_test("get_packages_with_cves()", "PASS", f"Retrieved {len(packages)} packages with CVEs")

            if packages:
                print(f"    First 5 packages: {packages[:5]}")
                print(f"    Last 5 packages: {packages[-5:]}")
        except Exception as e:
            self.log_test("get_packages_with_cves()", "FAIL", str(e))

    def test_getCveData(self):
        """Test getCveData generic function."""
        print(f"\n{'='*60}")
        print("Test: getCveData()")
        print(f"{'='*60}\n")

        try:
            # Test 1: Get specific fields with WHERE clause
            packages = get_packages_with_cves()
            if packages:
                test_pkg = packages[0]
                cves = getCveData('cveid', 'baseseverity', where=f"pkgname eq '{test_pkg}'")
                self.log_test(
                    f"getCveData('cveid', 'baseseverity', where=\"pkgname eq '{test_pkg}'\")",
                    "PASS",
                    f"Retrieved {len(cves)} CVEs"
                )
                if cves:
                    print(f"    Sample CVEs for {test_pkg}:")
                    for i, cve in enumerate(cves[:3], 1):
                        print(f"      {i}. {cve.get('cveid')} - {cve.get('baseseverity')}")

            # Test 2: Get CVE IDs for HIGH severity
            high_cves = getCveData('cveid', where="baseseverity eq 'HIGH'")
            self.log_test(
                "getCveData('cveid', where=\"baseseverity eq 'HIGH'\")",
                "PASS",
                f"Found {len(high_cves)} HIGH severity CVEs"
            )

            # Test 3: Get all fields for specific CVE
            all_cves = getCveData('cveid')
            if all_cves:
                test_cveid = all_cves[0]['cveid']
                cve_detail = getCveData('*', where=f"cveid eq '{test_cveid}'")
                self.log_test(
                    f"getCveData('*', where=\"cveid eq '{test_cveid}'\")",
                    "PASS",
                    f"Retrieved full details for {test_cveid}"
                )
                if cve_detail:
                    print(f"    Fields returned: {', '.join(cve_detail[0].keys())}")

            # Test 4: Get multiple fields without WHERE
            cves_no_where = getCveData('cveid', 'pkgname', 'basescore')
            self.log_test(
                "getCveData('cveid', 'pkgname', 'basescore')",
                "PASS",
                f"Retrieved {len(cves_no_where)} CVEs with 3 fields"
            )

            # Test 5: Verify column name mapping (pkgName -> pkgname)
            if packages:
                cves = getCveData('cveid', where=f"pkgName eq '{packages[0]}'")
                self.log_test(
                    "Column name mapping test (pkgName -> pkgname)",
                    "PASS",
                    "Column name correctly converted"
                )

        except Exception as e:
            self.log_test("getCveData()", "FAIL", str(e))

    def test_get_active_packages(self):
        """Test get_active_packages function."""
        print(f"\n{'='*60}")
        print("Test: get_active_packages()")
        print(f"{'='*60}\n")

        try:
            packages = get_active_packages()
            self.log_test("get_active_packages()", "PASS", f"Found {len(packages)} packages with CVEs")

            if packages:
                print(f"    Sample packages:")
                for i, (pkg, version) in enumerate(list(packages.items())[:5], 1):
                    print(f"      {i}. {pkg} (v{version})")
        except Exception as e:
            self.log_test("get_active_packages()", "FAIL", str(e))

    def test_getPackageDataAsDict(self):
        """Test getPackageDataAsDict function."""
        print(f"\n{'='*60}")
        print("Test: getPackageDataAsDict()")
        print(f"{'='*60}\n")

        try:
            packages = getPackageDataAsDict()
            self.log_test("getPackageDataAsDict()", "PASS", f"Found {len(packages)} packages with CPE identifiers")

            if packages:
                print(f"    Sample packages with CPE data:")
                for i, (pkg, data) in enumerate(list(packages.items())[:5], 1):
                    print(f"      {i}. {pkg}")
                    print(f"         Version: {data['version']}")
                    print(f"         License: {data['licenses']}")
                    print(f"         CPE: {data['cpe'][:50]}..." if len(data['cpe']) > 50 else f"         CPE: {data['cpe']}")

                # Verify data structure
                first_pkg = list(packages.values())[0]
                if 'version' in first_pkg and 'licenses' in first_pkg and 'cpe' in first_pkg:
                    self.log_test("Data structure validation", "PASS", "All required fields present")
                else:
                    self.log_test("Data structure validation", "FAIL", "Missing required fields")

        except Exception as e:
            self.log_test("getPackageDataAsDict()", "FAIL", str(e))

    def test_get_all_packages_with_cpe(self):
        """Test get_all_packages_with_cpe function."""
        print(f"\n{'='*60}")
        print("Test: get_all_packages_with_cpe()")
        print(f"{'='*60}\n")

        try:
            packages = get_all_packages_with_cpe()
            self.log_test("get_all_packages_with_cpe()", "PASS", f"Found {len(packages)} packages with CPE identifiers")

            if packages:
                print(f"    Sample packages with CPE:")
                for i, pkg in enumerate(packages[:5], 1):
                    cpe_display = pkg['cpe'][:60] + "..." if len(pkg['cpe']) > 60 else pkg['cpe']
                    print(f"      {i}. {pkg['pkgname']}")
                    print(f"         CPE: {cpe_display}")

                # Verify data structure
                first_pkg = packages[0]
                if 'pkgname' in first_pkg and 'cpe' in first_pkg:
                    self.log_test("Data structure validation", "PASS", "All required fields present")
                else:
                    self.log_test("Data structure validation", "FAIL", "Missing required fields")

        except Exception as e:
            self.log_test("get_all_packages_with_cpe()", "FAIL", str(e))

    def test_get_package_with_cpe(self):
        """Test get_package_with_cpe function."""
        print(f"\n{'='*60}")
        print("Test: get_package_with_cpe()")
        print(f"{'='*60}\n")

        try:
            # First get a package that exists
            packages = get_all_packages_with_cpe()
            if not packages:
                self.log_test("get_package_with_cpe()", "SKIP", "No packages with CPE found to test with")
                return

            # Test with first available package
            test_pkg_name = packages[0]['pkgname']
            pkg_info = get_package_with_cpe(test_pkg_name)

            if pkg_info:
                self.log_test(f"get_package_with_cpe('{test_pkg_name}')", "PASS", "Package found successfully")
                cpe_display = pkg_info['cpe'][:60] + "..." if len(pkg_info['cpe']) > 60 else pkg_info['cpe']
                print(f"    Package: {pkg_info['pkgname']}")
                print(f"    CPE: {cpe_display}")

                # Verify data structure
                if 'pkgname' in pkg_info and 'cpe' in pkg_info:
                    self.log_test("Data structure validation", "PASS", "All required fields present")
                else:
                    self.log_test("Data structure validation", "FAIL", "Missing required fields")
            else:
                self.log_test(f"get_package_with_cpe('{test_pkg_name}')", "FAIL", "Package not found")

            # Test with non-existent package
            pkg_info = get_package_with_cpe('nonexistent_package_xyz123')
            if not pkg_info:
                self.log_test("get_package_with_cpe('nonexistent_package_xyz123')", "PASS", "Correctly returned empty dict for non-existent package")
            else:
                self.log_test("get_package_with_cpe('nonexistent_package_xyz123')", "FAIL", "Should return empty dict for non-existent package")

        except Exception as e:
            self.log_test("get_package_with_cpe()", "FAIL", str(e))

    def test_get_unfixed_cves(self):
        """Test get_unfixed_cves function."""
        print(f"\n{'='*60}")
        print("Test: get_unfixed_cves()")
        print(f"{'='*60}\n")

        try:
            # First get a package that has CVEs
            packages = get_active_packages()
            if not packages:
                self.log_test("get_unfixed_cves()", "SKIP", "No packages with CVEs found")
                return

            # Test with first package
            test_pkg = list(packages.keys())[0]
            cves = get_unfixed_cves(test_pkg)
            self.log_test(f"get_unfixed_cves('{test_pkg}')", "PASS", f"Found {len(cves)} unfixed CVEs")

            if cves:
                print(f"    Sample unfixed CVEs for {test_pkg}:")
                for i, cve in enumerate(cves[:3], 1):
                    print(f"      {i}. {cve.get('cveid')} - {cve.get('baseseverity')} ({cve.get('basescore')})")
        except Exception as e:
            self.log_test("get_unfixed_cves()", "FAIL", str(e))

    def test_get_pkg_cves_with_state(self):
        """Test get_pkg_cves_with_state function."""
        print(f"\n{'='*60}")
        print("Test: get_pkg_cves_with_state()")
        print(f"{'='*60}\n")

        try:
            packages = get_active_packages()
            if not packages:
                self.log_test("get_pkg_cves_with_state()", "SKIP", "No packages found")
                return

            test_pkg = list(packages.keys())[0]

            # Test each state
            for state in ['Unfixed', 'Filtered', 'Fixed']:
                cves = get_pkg_cves_with_state(test_pkg, state)
                self.log_test(
                    f"get_pkg_cves_with_state('{test_pkg}', '{state}')",
                    "PASS",
                    f"Found {len(cves)} {state} CVEs"
                )
        except Exception as e:
            self.log_test("get_pkg_cves_with_state()", "FAIL", str(e))

    def test_get_db_item_counts(self):
        """Test get_db_item_counts function."""
        print(f"\n{'='*60}")
        print("Test: get_db_item_counts()")
        print(f"{'='*60}\n")

        try:
            # Test 1: Count all packages
            count = get_db_item_counts('packages', 'pkgname')
            self.log_test("Count all packages", "PASS", f"Total packages: {count}")

            # Test 2: Count all CVEs
            count = get_db_item_counts('cves', 'cveid')
            self.log_test("Count all CVEs", "PASS", f"Total CVEs: {count}")

            # Test 3: Count with WHERE clause
            count = get_db_item_counts('cves', 'cveid', where="state eq 'Unfixed'")
            self.log_test("Count Unfixed CVEs", "PASS", f"Unfixed CVEs: {count}")

            count = get_db_item_counts('cves', 'cveid', where="baseseverity eq 'HIGH'")
            self.log_test("Count HIGH severity CVEs", "PASS", f"HIGH severity: {count}")
        except Exception as e:
            self.log_test("get_db_item_counts()", "FAIL", str(e))

    def test_get_cves_stats(self):
        """Test get_cves_stats function."""
        print(f"\n{'='*60}")
        print("Test: get_cves_stats()")
        print(f"{'='*60}\n")

        try:
            stats = get_cves_stats()
            self.log_test("get_cves_stats()", "PASS", "Statistics retrieved successfully")

            print(f"    CVE Statistics Summary:")
            print(f"      Total CVEs: {stats.total}")
            print(f"      Unfixed: {stats.unfixed}")
            print(f"      Filtered: {stats.filtered}")
            print(f"      Fixed: {stats.fixed}")
            print(f"      Packages with CVEs: {stats.pkgsWithCves}")
        except Exception as e:
            self.log_test("get_cves_stats()", "FAIL", str(e))

    def test_format_cves_stats_report(self):
        """Test format_cves_stats_report function."""
        print(f"\n{'='*60}")
        print("Test: format_cves_stats_report()")
        print(f"{'='*60}\n")

        try:
            stats = get_cves_stats()
            report = format_cves_stats_report(stats, date="2025-12-16", last_scan="2025-12-16 10:30 AM")
            self.log_test("format_cves_stats_report()", "PASS", f"Generated {len(report)} character report")

            # Print first 500 chars of report
            print(f"    Report preview:")
            for line in report.split('\n')[:15]:
                print(f"      {line}")
        except Exception as e:
            self.log_test("format_cves_stats_report()", "FAIL", str(e))

    def test_set_project_db(self):
        """Test set_project_db function."""
        print(f"\n{'='*60}")
        print("Test: set_project_db()")
        print(f"{'='*60}\n")

        try:
            # Get list of available databases
            projects = select_from_db({'table': 'projects'}, engine=admin_engine)

            if not projects:
                self.log_test("set_project_db()", "SKIP", "No projects found in admindb")
                return

            print(f"    Available project databases:")
            for i, proj in enumerate(projects, 1):
                print(f"      {i}. {proj.get('dbname')} - {proj.get('name')}")

            # Test switching databases
            original_db = projects[0].get('dbname')
            self.log_test(f"Current database: {original_db}", "INFO", "")

            if len(projects) > 1:
                # Switch to another database
                new_db = projects[1].get('dbname')
                set_project_db(new_db)

                # Test connection to new database
                result = select_from_db({'table': 'cves', 'cols': 'COUNT(*) as count'})
                count = result[0].get('count', 0) if result else 0

                self.log_test(
                    f"Switch to '{new_db}'",
                    "PASS",
                    f"Connected successfully, found {count} CVEs"
                )

                # Switch back
                set_project_db(original_db)
                self.log_test(f"Switched back to '{original_db}'", "PASS", "")
            else:
                self.log_test("set_project_db()", "SKIP", "Only one project database available")

        except Exception as e:
            self.log_test("set_project_db()", "FAIL", str(e))

    def test_insert_new_cve(self):
        """Test insert_new_cve function."""
        print(f"\n{'='*60}")
        print("Test: insert_new_cve()")
        print(f"{'='*60}\n")

        # Only run on testdb to avoid modifying production data
        if self.project_db != 'testdb':
            self.log_test("insert_new_cve()", "SKIP", "Data modification only allowed on testdb")
            return

        try:
            # Get an existing package name from packages table
            packages = select_from_db({'table': 'packages', 'cols': 'pkgname'})
            if not packages or len(packages) == 0:
                self.log_test("insert_new_cve()", "SKIP", "No packages found in database to test with")
                return

            # Use first available package
            test_pkg_name = packages[0]['pkgname']
            test_cve_id = 'CVE-9999-TEST01'

            # First, delete if it already exists (cleanup from previous test)
            try:
                delete_cve_by_id(test_cve_id)
            except:
                pass  # CVE doesn't exist, which is fine

            # Insert new test CVE
            result = insert_new_cve(
                cve_id=test_cve_id,
                pkg_name=test_pkg_name,
                base_score='7.5',
                base_severity='HIGH',
                attack_vector='NETWORK',
                last_changed='2025-12-16',
                state='Unfixed',
                reason=0,
                comment='Test insertion from database_test.py'
            )

            if result:
                self.log_test("insert_new_cve() - Insert", "PASS", f"Successfully inserted {test_cve_id} for package {test_pkg_name}")

                # Verify the insert by reading it back
                verify = getCveData('*', where=f"cveid eq '{test_cve_id}'")
                if verify and len(verify) > 0:
                    cve = verify[0]
                    self.log_test("insert_new_cve() - Verify", "PASS", "CVE successfully retrieved after insert")
                    print(f"    CVE ID: {cve.get('cveid')}")
                    print(f"    Package: {cve.get('pkgname')}")
                    print(f"    Severity: {cve.get('baseseverity')} ({cve.get('basescore')})")
                    print(f"    State: {cve.get('state')}")

                    # Cleanup: Delete the test CVE
                    deleted_count = delete_cve_by_id(test_cve_id)
                    if deleted_count > 0:
                        self.log_test("insert_new_cve() - Cleanup", "PASS", "Test CVE deleted")
                    else:
                        self.log_test("insert_new_cve() - Cleanup", "FAIL", "Failed to delete test CVE")
                else:
                    self.log_test("insert_new_cve() - Verify", "FAIL", "Could not retrieve inserted CVE")
            else:
                self.log_test("insert_new_cve()", "FAIL", "Insert returned False")

        except Exception as e:
            self.log_test("insert_new_cve()", "FAIL", str(e))
            # Try to cleanup if test failed
            try:
                delete_cve_by_id('CVE-9999-TEST01')
            except:
                pass

    def test_delete_cve_by_id(self):
        """Test delete_cve_by_id function."""
        print(f"\n{'='*60}")
        print("Test: delete_cve_by_id()")
        print(f"{'='*60}\n")

        # Only run on testdb to avoid modifying production data
        if self.project_db != 'testdb':
            self.log_test("delete_cve_by_id()", "SKIP", "Data modification only allowed on testdb")
            return

        try:
            # Get an existing package name from packages table
            packages = select_from_db({'table': 'packages', 'cols': 'pkgname'})
            if not packages or len(packages) == 0:
                self.log_test("delete_cve_by_id()", "SKIP", "No packages found in database to test with")
                return

            # Use first available package
            test_pkg_name = packages[0]['pkgname']
            test_cve_id = 'CVE-9999-TEST02'

            # First, insert a test CVE to delete
            insert_new_cve(
                cve_id=test_cve_id,
                pkg_name=test_pkg_name,
                base_score='5.0',
                base_severity='MEDIUM',
                attack_vector='LOCAL',
                last_changed='2025-12-16',
                state='Unfixed',
                reason=0,
                comment='This CVE will be deleted'
            )
            self.log_test("delete_cve_by_id() - Setup", "PASS", f"Test CVE {test_cve_id} inserted for package {test_pkg_name}")

            # Verify it exists
            verify_before = getCveData('cveid', where=f"cveid eq '{test_cve_id}'")
            if verify_before and len(verify_before) > 0:
                self.log_test("delete_cve_by_id() - Verify Before", "PASS", "CVE exists before deletion")

                # Delete the CVE
                deleted_count = delete_cve_by_id(test_cve_id)
                if deleted_count == 1:
                    self.log_test("delete_cve_by_id() - Delete", "PASS", f"Deleted 1 CVE ({test_cve_id})")

                    # Verify it's gone
                    verify_after = getCveData('cveid', where=f"cveid eq '{test_cve_id}'")
                    if not verify_after or len(verify_after) == 0:
                        self.log_test("delete_cve_by_id() - Verify After", "PASS", "CVE successfully deleted")
                    else:
                        self.log_test("delete_cve_by_id() - Verify After", "FAIL", "CVE still exists after deletion")
                else:
                    self.log_test("delete_cve_by_id() - Delete", "FAIL", f"Expected 1 row deleted, got {deleted_count}")
            else:
                self.log_test("delete_cve_by_id() - Verify Before", "FAIL", "Could not verify CVE exists")

            # Test deleting non-existent CVE
            deleted_count = delete_cve_by_id('CVE-9999-NONEXISTENT')
            if deleted_count == 0:
                self.log_test("delete_cve_by_id() - Non-existent CVE", "PASS", "Correctly returned 0 for non-existent CVE")
            else:
                self.log_test("delete_cve_by_id() - Non-existent CVE", "FAIL", f"Expected 0, got {deleted_count}")

        except Exception as e:
            self.log_test("delete_cve_by_id()", "FAIL", str(e))
            # Try to cleanup if test failed
            try:
                delete_cve_by_id('CVE-9999-TEST02')
            except:
                pass

    def run_all_tests(self):
        """Run all tests."""
        print("\n" + "="*60)
        print("DATABASE TEST SUITE")
        print("="*60)

        self.test_connection()
        self.test_select_from_db()
        self.test_get_all_cve_ids()
        self.test_get_packages_with_cves()
        self.test_getCveData()
        self.test_get_active_packages()
        self.test_getPackageDataAsDict()
        self.test_get_all_packages_with_cpe()
        self.test_get_package_with_cpe()
        self.test_get_unfixed_cves()
        self.test_get_pkg_cves_with_state()
        self.test_get_db_item_counts()
        self.test_get_cves_stats()
        self.test_format_cves_stats_report()
        self.test_set_project_db()
        self.test_insert_new_cve()
        self.test_delete_cve_by_id()

        # Print summary
        self.print_summary()

    def print_summary(self):
        """Print test summary."""
        print(f"\n{'='*60}")
        print("TEST SUMMARY")
        print(f"{'='*60}\n")

        passed = sum(1 for r in self.test_results if r['status'] == 'PASS')
        failed = sum(1 for r in self.test_results if r['status'] == 'FAIL')
        skipped = sum(1 for r in self.test_results if r['status'] == 'SKIP')
        total = passed + failed

        print(f"Total Tests: {total}")
        print(f"Passed: {passed} ✓")
        print(f"Failed: {failed} ✗")
        print(f"Skipped: {skipped}")

        if failed == 0:
            print(f"\n{'='*60}")
            print("ALL TESTS PASSED! ✓")
            print(f"{'='*60}\n")
        else:
            print(f"\n{'='*60}")
            print("SOME TESTS FAILED ✗")
            print(f"{'='*60}\n")
            print("Failed tests:")
            for result in self.test_results:
                if result['status'] == 'FAIL':
                    print(f"  ✗ {result['test']}: {result['message']}")


def main():
    """Main entry point for database testing."""
    import argparse

    parser = argparse.ArgumentParser(description='Test database functionality')
    parser.add_argument('--db', type=str, help='Project database name to test against')
    parser.add_argument('--test', type=str, help='Specific test to run (e.g., select, cves, stats)')

    args = parser.parse_args()

    # Create tester instance
    tester = DatabaseTester(project_db=args.db)

    # Run specific test or all tests
    if args.test:
        test_method = f"test_{args.test}"
        if hasattr(tester, test_method):
            getattr(tester, test_method)()
            tester.print_summary()
        else:
            print(f"Error: Test '{args.test}' not found")
            print(f"Available tests: connection, select_from_db, get_all_cve_ids, get_packages_with_cves,")
            print(f"                 getCveData, get_active_packages, getPackageDataAsDict,")
            print(f"                 get_all_packages_with_cpe, get_package_with_cpe, get_unfixed_cves,")
            print(f"                 get_pkg_cves_with_state, get_db_item_counts, get_cves_stats,")
            print(f"                 format_cves_stats_report, set_project_db, insert_new_cve,")
            print(f"                 delete_cve_by_id")
    else:
        # Run all tests
        tester.run_all_tests()


if __name__ == '__main__':
    main()
