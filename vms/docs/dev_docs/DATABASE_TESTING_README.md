# Database Testing Guide

## Quick Start

### Run All Tests (Default Database: exp2db)
```bash
cd /home/gerry/vms
python -m vms.database_test
```

### Run All Tests Against Specific Database
```bash
python -m vms.database_test --db titandb
```

### Run Specific Test
```bash
python -m vms.database_test --test get_all_cve_ids
python -m vms.database_test --test connection
python -m vms.database_test --test select_from_db
```

---

## What Gets Tested

### 1. Database Connection Test
- Tests admin database connection
- Tests project database connection
- Shows number of projects and CVEs found

### 2. select_from_db() Test
- SELECT * query
- SELECT with specific columns
- SELECT with WHERE clause
- SELECT with ORDER BY
- Shows sample results

### 3. get_all_cve_ids() Test ⭐ NEW
- Retrieves all CVE IDs from database
- Shows count and sample CVE IDs
- Tests sorting

### 4. get_active_packages() Test
- Finds packages that have CVEs
- Shows package count and sample packages with versions

### 5. get_unfixed_cves() Test
- Gets unfixed CVEs for a sample package
- Shows CVE details (ID, severity, score)

### 6. get_pkg_cves_with_state() Test
- Tests retrieval for all three states: Unfixed, Filtered, Fixed
- Shows counts for each state

### 7. get_db_item_counts() Test
- Counts total packages
- Counts total CVEs
- Counts filtered CVEs (Unfixed, HIGH severity, etc.)

### 8. get_cves_stats() Test
- Generates comprehensive statistics
- Shows summary of unfixed/filtered/fixed CVEs

### 9. format_cves_stats_report() Test
- Generates formatted report
- Shows preview of report output

### 10. set_project_db() Test
- Lists available project databases
- Tests switching between databases
- Verifies connection after switch

---

## Example Output

```
============================================================
DATABASE TEST SUITE
============================================================

============================================================
Test: Database Connection
============================================================

✓ Admin DB Connection: PASS
  └─ Found 2 projects
✓ Project DB Connection: PASS
  └─ Found 2946 CVEs

============================================================
Test: select_from_db()
============================================================

✓ SELECT * FROM packages: PASS
  └─ Retrieved 150 rows
✓ SELECT pkgname, version: PASS
  └─ Retrieved 150 rows
    Sample: {'pkgname': 'openssl', 'version': '1.1.1k-r0'}
✓ SELECT with WHERE (HIGH severity): PASS
  └─ Found 487 HIGH severity CVEs
✓ SELECT with ORDER BY: PASS
  └─ Retrieved 2946 rows sorted by basescore
    Top 3 CVEs by score:
      1. CVE-2023-1234 - Score: 9.8
      2. CVE-2023-5678 - Score: 9.1
      3. CVE-2024-9012 - Score: 8.8

============================================================
Test: get_all_cve_ids()
============================================================

✓ get_all_cve_ids(): PASS
  └─ Retrieved 2946 CVE IDs
    First 5 CVEs: ['CVE-2019-1001', 'CVE-2019-1002', ...]
    Last 5 CVEs: ['CVE-2024-9998', 'CVE-2024-9999', ...]

...

============================================================
TEST SUMMARY
============================================================

Total Tests: 25
Passed: 25 ✓
Failed: 0 ✗
Skipped: 0

============================================================
ALL TESTS PASSED! ✓
============================================================
```

---

## Testing Against Different Databases

### List Available Databases
```python
from vms.db import select_from_db, admin_engine

projects = select_from_db({'table': 'projects'}, engine=admin_engine)
for proj in projects:
    print(f"{proj['dbname']}: {proj['name']}")
```

### Test Each Database
```bash
# Test exp2db
python -m vms.database_test --db exp2db

# Test titandb
python -m vms.database_test --db titandb
```

---

## Interactive Testing

### Python Shell Example
```python
# Start Python shell
python

# Import test module
from vms.database_test import DatabaseTester

# Create tester for specific database
tester = DatabaseTester(project_db='titandb')

# Run specific tests
tester.test_connection()
tester.test_get_all_cve_ids()
tester.test_get_cves_stats()

# Run all tests
tester.run_all_tests()
```

---

## Testing New get_all_cve_ids() Function

### Direct Function Test
```python
from vms.db import get_all_cve_ids, set_project_db

# Test with default database
cve_ids = get_all_cve_ids()
print(f"Total CVEs: {len(cve_ids)}")
print(f"First 10: {cve_ids[:10]}")

# Test with different database
set_project_db('titandb')
titan_cves = get_all_cve_ids()
print(f"Titandb CVEs: {len(titan_cves)}")
```

### Via Test Suite
```bash
python -m vms.database_test --test get_all_cve_ids
```

Expected output:
```
============================================================
Test: get_all_cve_ids()
============================================================

✓ get_all_cve_ids(): PASS
  └─ Retrieved 2946 CVE IDs
    First 5 CVEs: ['CVE-2019-1001', 'CVE-2019-1002', ...]
    Last 5 CVEs: ['CVE-2024-9998', 'CVE-2024-9999', ...]
```

---

## Troubleshooting

### Database Connection Errors
```
Error: Database not available: connection refused
```
**Solution:** Ensure PostgreSQL is running:
```bash
sudo systemctl status postgresql
sudo systemctl start postgresql
```

### Authentication Errors
```
Error: authentication failed for user "ositech"
```
**Solution:** Check database credentials in `vms/db.py`:
```python
DB_URL_ROOT = "postgresql://ositech:Ositech430@localhost/"
```

### Table Not Found
```
Error: relation "cves" does not exist
```
**Solution:** Verify you're connecting to correct database:
```bash
psql -U ositech -d exp2db -c "\dt"
```

---

## Adding Custom Tests

### Create Custom Test Function
```python
from vms.database_test import DatabaseTester

class CustomTester(DatabaseTester):
    def test_custom_query(self):
        """Test custom database operation."""
        print("\nTest: Custom Query")
        print("="*60)

        try:
            # Your custom test logic
            from vms.db import select_from_db

            result = select_from_db({
                'table': 'cves',
                'cols': 'COUNT(*) as total',
                'where': "basescore gte 9.0"
            })

            count = result[0]['total'] if result else 0
            self.log_test("Critical CVEs (9.0+)", "PASS", f"Found {count} critical CVEs")

        except Exception as e:
            self.log_test("Critical CVEs", "FAIL", str(e))

# Run custom test
tester = CustomTester()
tester.test_custom_query()
```

---

## Test Coverage

✅ Database connections (admin + project)
✅ Query building (SELECT with WHERE, ORDER BY)
✅ CVE retrieval (all CVE IDs, unfixed CVEs, state-based)
✅ Package queries (active packages, package-CVE relationships)
✅ Statistics generation and formatting
✅ Database switching (set_project_db)
✅ Counting functions (packages, CVEs, filtered counts)
✅ Error handling and exception paths

---

## Integration with Command System

The database test module can be integrated with the command execution system:

```python
# In vms/commands.py
async def simulate_database_test_task():
    """Run database tests as a command."""
    from .database_test import DatabaseTester

    put_status("Initializing database tests...")
    await asyncio.sleep(0.5)

    tester = DatabaseTester()

    put_status("Testing database connection...")
    tester.test_connection()

    put_status("Testing get_all_cve_ids()...")
    tester.test_get_all_cve_ids()

    put_status("Testing statistics...")
    tester.test_get_cves_stats()

    # Report results
    passed = sum(1 for r in tester.test_results if r['status'] == 'PASS')
    failed = sum(1 for r in tester.test_results if r['status'] == 'FAIL')

    put_status(f"Tests completed: {passed} passed, {failed} failed")
    put_status("completed")
```

---

## Summary

### Quick Reference

| Command | Purpose |
|---------|---------|
| `python -m vms.database_test` | Run all tests |
| `python -m vms.database_test --db titandb` | Test specific database |
| `python -m vms.database_test --test connection` | Run specific test |

### Test Categories
1. ✅ Connection testing
2. ✅ Query functionality
3. ✅ CVE operations (including new get_all_cve_ids)
4. ✅ Package operations
5. ✅ Statistics and reporting
6. ✅ Database switching
7. ✅ Counting operations

### Files
- `vms/db.py` - Database module
- `vms/database_test.py` - Test suite
- `DB_ANALYSIS.md` - Comprehensive documentation
- `DATABASE_TESTING_README.md` - This guide
