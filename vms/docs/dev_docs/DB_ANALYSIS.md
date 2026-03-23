# Database Module (db.py) Analysis

## Overview

The `db.py` module provides a comprehensive database abstraction layer for the VMS application, managing connections to both administrative and project-specific PostgreSQL databases.

## Architecture

### Database Structure

```
┌─────────────────────────────────────────────────────┐
│                   PostgreSQL Server                  │
│                 (localhost:5432)                     │
├──────────────────────┬──────────────────────────────┤
│   Admin Database     │   Project Databases          │
│   (admindb)          │   (exp2db, titandb, etc.)    │
├──────────────────────┼──────────────────────────────┤
│ Tables:              │ Tables:                      │
│ - users              │ - packages                   │
│ - projects           │ - cves                       │
└──────────────────────┴──────────────────────────────┘
```

### Connection Management

**Two Database Engines:**
1. **admin_engine** - Connects to `admindb` (user/project management)
2. **project_engine** - Connects to project databases (CVE data)

**Dynamic Engine Switching:**
The `set_project_db(proj_db)` function allows runtime switching between project databases:

```python
# Switch to different project database
set_project_db('titandb')  # Now project_engine points to titandb

# Switch to another project
set_project_db('exp2db')   # Now project_engine points to exp2db
```

---

## Functions Inventory

### 1. Connection Functions

#### `set_project_db(proj_db: str)`
**Purpose:** Dynamically change the project database connection

**Usage:**
```python
set_project_db('titandb')  # Switch to titandb
```

**Note:** This modifies the global `project_engine` variable, affecting all subsequent database operations.

---

#### `get_admin_session() -> Generator[Session, None, None]`
**Purpose:** Get a database session for admin operations

**Usage:**
```python
for session in get_admin_session():
    # Perform admin database operations
    result = session.exec(query)
```

---

#### `get_project_session() -> Generator[Session, None, None]`
**Purpose:** Get a database session for project operations

**Usage:**
```python
for session in get_project_session():
    # Perform project database operations
    result = session.exec(query)
```

---

### 2. Query Functions

#### `select_from_db(select_args: Dict, engine=None) -> List[Dict[str, Any]]`
**Purpose:** Flexible SELECT query builder with symbolic operators

**Parameters:**
- `table` (required): Table name
- `cols` (optional): Column names (default: '*')
- `where` (optional): WHERE clause with symbolic operators
- `sortby` (optional): ORDER BY clause
- `engine` (optional): Database engine (default: project_engine)

**Symbolic Operators:**
| Symbolic | SQL Equivalent |
|----------|---------------|
| `eq`     | `=`          |
| `ne`     | `!=`         |
| `like`   | `LIKE`       |
| `gt`     | `>`          |
| `lt`     | `<`          |
| `gte`    | `>=`         |
| `lte`    | `<=`         |

**Examples:**
```python
# Simple SELECT all
result = select_from_db({'table': 'packages'})

# SELECT specific columns
result = select_from_db({
    'table': 'cves',
    'cols': 'cveid, basescore, baseseverity'
})

# SELECT with WHERE clause
result = select_from_db({
    'table': 'cves',
    'where': "state eq 'Unfixed' AND baseseverity eq 'HIGH'"
})

# SELECT with ORDER BY
result = select_from_db({
    'table': 'cves',
    'cols': 'cveid, basescore',
    'sortby': 'basescore DESC'
})

# Complex query
result = select_from_db({
    'table': 'cves',
    'cols': 'cveid, pkgname, baseseverity',
    'where': "basescore gt 7.0 AND state ne 'Fixed'",
    'sortby': 'basescore DESC'
})
```

---

#### `get_all_cve_ids(engine=None) -> List[str]` ⭐ NEW
**Purpose:** Get all CVE IDs from the cves table

**Returns:** List of CVE ID strings, sorted alphabetically

**Example:**
```python
cve_ids = get_all_cve_ids()
print(f"Total CVEs: {len(cve_ids)}")
for cve_id in cve_ids[:10]:
    print(cve_id)

# Output:
# Total CVEs: 2946
# CVE-2019-1234
# CVE-2019-5678
# ...
```

**Implementation:**
```python
def get_all_cve_ids(engine=None) -> List[str]:
    select_args = {
        'table': 'cves',
        'cols': 'cveid',
        'sortby': 'cveid ASC'
    }
    results = select_from_db(select_args, engine=engine)
    return [row.get('cveid', '') for row in results if row.get('cveid')]
```

---

#### `get_active_packages(engine=None) -> Dict[str, str]`
**Purpose:** Get packages that have CVEs with their versions

**Returns:** Dictionary mapping package names to versions

**Algorithm:**
1. Query distinct package names from `cves` table
2. Query all package versions from `packages` table
3. Return only packages that have CVEs

**Example:**
```python
packages = get_active_packages()
print(f"Packages with CVEs: {len(packages)}")

for pkgname, version in list(packages.items())[:5]:
    print(f"{pkgname}: v{version}")

# Output:
# Packages with CVEs: 25
# openssl: v1.1.1k
# libcurl: v7.68.0
# zlib: v1.2.11
# ...
```

---

#### `get_unfixed_cves(pkg_name: str, engine=None) -> List[Dict[str, Any]]`
**Purpose:** Get all unfixed CVEs for a specific package

**Returns:** List of dictionaries with CVE details

**Example:**
```python
cves = get_unfixed_cves('openssl')
print(f"Unfixed CVEs for openssl: {len(cves)}")

for cve in cves:
    print(f"{cve['cveid']}: {cve['baseseverity']} ({cve['basescore']})")

# Output:
# CVE-2023-1234: HIGH (7.5)
# CVE-2023-5678: MEDIUM (5.3)
```

---

#### `get_pkg_cves_with_state(pkgName: str, state: str, engine=None) -> List[Tuple]`
**Purpose:** Get CVE data for a package filtered by state

**Parameters:**
- `pkgName`: Package name
- `state`: 'Unfixed', 'Filtered', or 'Fixed'

**Returns:** List of tuples: (cveid, basescore, baseseverity, attackvector, comment)

**Example:**
```python
# Get unfixed CVEs
unfixed = get_pkg_cves_with_state('linux', 'Unfixed')
for cveid, score, severity, vector, comment in unfixed:
    print(f"{cveid}: {severity} - {vector}")

# Get filtered CVEs
filtered = get_pkg_cves_with_state('linux', 'Filtered')
print(f"Filtered CVEs: {len(filtered)}")
```

---

#### `get_db_item_counts(table: str, item: str, where: str = '', engine=None) -> int`
**Purpose:** Count items in a table with optional filtering

**Example:**
```python
# Count all packages
total_packages = get_db_item_counts('packages', 'pkgname')

# Count unfixed CVEs
unfixed_count = get_db_item_counts('cves', 'cveid', where="state eq 'Unfixed'")

# Count HIGH severity CVEs
high_count = get_db_item_counts('cves', 'cveid', where="baseseverity eq 'HIGH'")

print(f"Total Packages: {total_packages}")
print(f"Unfixed CVEs: {unfixed_count}")
print(f"HIGH Severity: {high_count}")
```

---

### 3. Statistics Functions

#### `get_cves_stats(engine=None) -> CveStats`
**Purpose:** Get comprehensive CVE statistics

**Returns:** CveStats dataclass with detailed metrics

**CveStats Fields:**
```python
@dataclass
class CveStats:
    total: int                  # Total CVEs
    numOfPkgs: int             # Total packages
    pkgsWithCves: int          # Packages with CVEs
    unfixed: int               # Unfixed CVEs
    unfixedUser: int           # Unfixed user-space CVEs
    unfixedKernel: int         # Unfixed kernel CVEs
    unfixedHigh: int           # Unfixed HIGH severity
    highUser: int              # HIGH user-space
    highKernel: int            # HIGH kernel
    filtered: int              # Filtered CVEs
    filteredLinux: int         # Filtered kernel CVEs
    filteredUser: int          # Filtered user-space
    filteredHigh: int          # Filtered HIGH severity
    filteredHighLinux: int     # Filtered HIGH kernel
    filteredHighUser: int      # Filtered HIGH user-space
    fixed: int                 # Fixed CVEs
    fixedUser: int             # Fixed user-space
    fixedKernel: int           # Fixed kernel
    fixedHigh: int             # Fixed HIGH severity
    fixedHighLinux: int        # Fixed HIGH kernel
    fixedHighUser: int         # Fixed HIGH user-space
    totalPkgsWithCpes: int     # Packages with CPE identifiers
```

**Example:**
```python
stats = get_cves_stats()
print(f"Total CVEs: {stats.total}")
print(f"Unfixed: {stats.unfixed}")
print(f"Fixed: {stats.fixed}")
print(f"HIGH Severity Unfixed: {stats.unfixedHigh}")
```

---

#### `format_cves_stats_report(stats: CveStats, date: str = None, last_scan: str = None) -> str`
**Purpose:** Format CVE statistics into a human-readable report

**Example:**
```python
stats = get_cves_stats()
report = format_cves_stats_report(
    stats,
    date="2025-12-16",
    last_scan="2025-12-16 10:30 AM"
)
print(report)

# Output:
# ========================================
# CVE Statistics Report
# Date: 2025-12-16
# Last Scan: 2025-12-16 10:30 AM
# ========================================
# Total CVEs: 2946
# Packages with CVEs: 25
# ...
```

---

### 4. Data Modification Functions

#### `delete_from_db(delete_args: Dict, engine=None) -> int`
**Purpose:** Delete rows from a table

**Parameters:**
- `table` (required): Table name
- `where` (required): WHERE clause

**Returns:** Number of rows deleted

**Example:**
```python
# Delete a specific CVE
deleted = delete_from_db({
    'table': 'cves',
    'where': "cveid eq 'CVE-2023-1234'"
})

print(f"Deleted {deleted} row(s)")
```

**Security Note:** Uses raw SQL - be cautious with user input!

---

#### `insert_into_db(insert_args: Dict, engine=None) -> bool`
**Purpose:** Insert or update a row in a table

**Parameters:**
- `table` (required): Table name
- `values` (required): Dict of column:value pairs

**Returns:** True if successful, False otherwise

**Example:**
```python
# Insert a new package
success = insert_into_db({
    'table': 'packages',
    'values': {
        'pkgname': 'new-package',
        'version': '1.0.0',
        'licenses': 'MIT'
    }
})

if success:
    print("Package inserted successfully")
```

---

### 5. Utility Functions

#### `test_project_connection(dbname: str) -> bool`
**Purpose:** Test connection to a project database

**Example:**
```python
if test_project_connection('titandb'):
    print("Connection successful")
    set_project_db('titandb')
else:
    print("Connection failed")
```

---

## Testing the Module

### Using the Database Test Suite

The `database_test.py` module provides comprehensive testing:

#### Run All Tests
```bash
python -m vms.database_test
```

#### Test Against Specific Database
```bash
python -m vms.database_test --db titandb
```

#### Run Specific Test
```bash
python -m vms.database_test --test select_from_db
python -m vms.database_test --test get_all_cve_ids
python -m vms.database_test --test get_cves_stats
```

#### Available Tests
- `connection` - Test database connections
- `select_from_db` - Test SELECT queries
- `get_all_cve_ids` - Test CVE ID retrieval ⭐ NEW
- `get_active_packages` - Test package retrieval
- `get_unfixed_cves` - Test unfixed CVE queries
- `get_pkg_cves_with_state` - Test state-based queries
- `get_db_item_counts` - Test counting functions
- `get_cves_stats` - Test statistics generation
- `format_cves_stats_report` - Test report formatting
- `set_project_db` - Test database switching

---

## Database Switching Examples

### Example 1: Switch Between Projects
```python
from vms.db import set_project_db, get_all_cve_ids, get_cves_stats

# Start with default database (exp2db)
cves_exp2 = get_all_cve_ids()
print(f"exp2db CVEs: {len(cves_exp2)}")

# Switch to titandb
set_project_db('titandb')
cves_titan = get_all_cve_ids()
print(f"titandb CVEs: {len(cves_titan)}")

# Switch back
set_project_db('exp2db')
```

### Example 2: Compare Statistics Across Projects
```python
from vms.db import set_project_db, get_cves_stats

projects = ['exp2db', 'titandb']
stats_comparison = {}

for proj in projects:
    set_project_db(proj)
    stats = get_cves_stats()
    stats_comparison[proj] = {
        'total': stats.total,
        'unfixed': stats.unfixed,
        'high_severity': stats.unfixedHigh
    }

for proj, stats in stats_comparison.items():
    print(f"\n{proj}:")
    print(f"  Total CVEs: {stats['total']}")
    print(f"  Unfixed: {stats['unfixed']}")
    print(f"  HIGH Severity: {stats['high_severity']}")
```

---

## Best Practices

### 1. Always Specify Engine When Needed
```python
# Good: Explicit engine
result = select_from_db({'table': 'users'}, engine=admin_engine)

# Also good: Relies on default project_engine
result = select_from_db({'table': 'cves'})
```

### 2. Use Symbolic Operators for Readability
```python
# Good: Symbolic operators
select_from_db({
    'table': 'cves',
    'where': "state eq 'Unfixed' AND basescore gt 7.0"
})

# Also valid: Direct SQL operators
select_from_db({
    'table': 'cves',
    'where': "state = 'Unfixed' AND basescore > 7.0"
})
```

### 3. Handle Exceptions
```python
try:
    cves = get_all_cve_ids()
except Exception as e:
    print(f"Error retrieving CVEs: {e}")
    cves = []
```

### 4. Test Database Connection Before Switching
```python
if test_project_connection('newdb'):
    set_project_db('newdb')
else:
    print("Cannot connect to newdb, staying on current database")
```

---

## Security Considerations

### SQL Injection Risk
Functions using raw SQL (like `select_from_db`, `delete_from_db`) are vulnerable to SQL injection if user input is not properly sanitized.

**Unsafe:**
```python
user_input = request.get('pkg_name')  # Could be: "'; DROP TABLE cves; --"
select_from_db({
    'table': 'cves',
    'where': f"pkgname = '{user_input}'"  # ❌ Dangerous!
})
```

**Safer:**
```python
# Use wrapper functions that handle specific use cases
cves = get_unfixed_cves(user_input)  # ✓ Function handles sanitization
```

### Recommendations
1. Use specific wrapper functions (like `get_unfixed_cves`) instead of raw queries
2. Validate and sanitize all user input before building WHERE clauses
3. Consider using parameterized queries for user-facing operations
4. Implement input validation at the application layer

---

## Summary

### Key Capabilities
✅ Dual database management (admin + project)
✅ Dynamic database switching via `set_project_db()`
✅ Flexible query builder with symbolic operators
✅ Comprehensive CVE statistics
✅ Package and CVE relationship management
✅ **NEW:** Direct CVE ID retrieval with `get_all_cve_ids()`
✅ Comprehensive test suite

### Function Count
- **13 public functions**
- **2 global engines**
- **1 dataclass** (CveStats)
- **Comprehensive test module** with 10 test categories

### Files
- `vms/db.py` - Main database module (700 lines)
- `vms/database_test.py` - Test suite (450+ lines) ⭐ NEW
- `DB_ANALYSIS.md` - This documentation ⭐ NEW
