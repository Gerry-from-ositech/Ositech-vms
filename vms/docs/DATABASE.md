# VMS Database Schemas & Abstraction

**Last Updated:** 2025-12-23

## Overview

VMS uses a local PostgreSQL database with a custom abstraction layer (`db.py`) that provides symbolic operators and a dict-based query interface. This prevents SQL injection and provides a consistent API across the application.

The system maintains two database types:
- **Admin Database** - User accounts and project metadata
- **Project Databases** - Per-project CVE and package data, Packages derived from the Projects SBOM

---

## Database Functions

### `select_from_db(query_args, engine=None) → List[Dict]`

**Query Args:**
```python
{
    'table': 'cves',                    # Required
    'cols': 'cveid,baseseverity',       # Optional (default: '*')
    'where': "pkgname eq 'linux'",      # Optional
    'sortby': 'cveid',                  # Optional
    'order': 'DESC'                     # Optional (default: 'ASC')
}
```

**Example:**
```python
cves = select_from_db({
    'table': 'cves',
    'cols': 'cveid,baseseverity,state',
    'where': "pkgname eq 'linux' AND state ne 'Filtered'",
    'sortby': 'baseseverity',
    'order': 'DESC'
}, engine=project_engine)
```

### `insert_into_db(insert_args, engine=None) → bool`

**Insert Args:**
```python
{
    'table': 'users',
    'values': {
        'userid': 'john',
        'email': 'john@example.com',
        'role': 'admin'
    }
}
```

**Example:**
```python
success = insert_into_db({
    'table': 'users',
    'values': {
        'userid': 'john',
        'email': 'john@example.com',
        'role': 'admin'
    }
}, engine=admin_engine)
```

### `update_db(update_args, engine=None) → int`

**Update Args:**
```python
{
    'table': 'cves',
    'set': {
        'state': 'Fixed',
        'comment': 'Patch applied'
    },
    'where': "cveid eq 'CVE-2024-1234' AND pkgname eq 'linux'"
}
```

**Returns:** Number of rows updated

**Example:**
```python
rows_updated = update_db({
    'table': 'cves',
    'set': {'state': 'Fixed'},
    'where': "cveid eq 'CVE-2024-1234'"
}, engine=project_engine)
```

### `delete_from_db(delete_args, engine=None) → int`

**Delete Args:**
```python
{
    'table': 'cves',
    'where': "cveid eq 'CVE-2024-1234'"
}
```

**Returns:** Number of rows deleted

---

## Database Engines

### admin_engine

User and project database (`/home/gerry/vms/admin.db`)

```python
from .db import admin_engine
users = select_from_db({'table': 'users'}, engine=admin_engine)
```

### project_engine

Current project's CVE database (dynamically updated)

```python
from .db import project_engine
cves = select_from_db({'table': 'cves'}, engine=project_engine)
```

**CRITICAL**: `project_engine` is a module global that changes when user selects a project. Always use the current value, never cache it.

---

## Database Schemas

VMS uses a local PostgreSQL database instance. The system maintains two types of databases:

1. **Admin Database** (`admin.db` / `admindb`) - Contains users and projects
2. **Project Databases** (`<project>.db`) - Each project has its own database with CVE and package data

### Important Note: PostgreSQL Identifier Case Sensitivity

PostgreSQL table and column names are case-sensitive if explicitly quoted with double quotes during creation. If created without quotes, PostgreSQL converts them to lowercase.

```sql
-- Created without quotes - stored as lowercase
CREATE TABLE MyTable (id INT);
SELECT * FROM mytable;  -- Works (unquoted identifiers fold to lowercase)

-- Created with quotes - stored as-is
CREATE TABLE "MyTable" (id INT);
SELECT * FROM "MyTable";  -- Must use exact case
```

### Admin Database Schema

#### `users` Table

Stores user accounts with role-based access.

| Column | Type | Constraints | Description |
|--------|------|-------------|-------------|
| `userid` | text | PRIMARY KEY, NOT NULL | Unique user identifier |
| `email` | text | NOT NULL | User email address |
| `role` | text | NOT NULL | User role (Admin, User, etc.) |
| `project` | text | NOT NULL | Associated project |

**Indexes:**
- `users_pkey` PRIMARY KEY (userid)

#### `projects` Table

Stores project metadata.

| Column | Type | Constraints | Description |
|--------|------|-------------|-------------|
| `dbname` | text | PRIMARY KEY, NOT NULL | Database name for project |
| `name` | text | NOT NULL | Project display name |
| `alias` | text | NOT NULL | Project alias/short name |

**Indexes:**
- `projects_pkey` PRIMARY KEY (dbname)

---

### Project Database Schema

Each project has its own database with identical schema containing package and CVE information.

#### `packages` Table

Stores software package information.

| Column | Type | Constraints | Description |
|--------|------|-------------|-------------|
| `pkgname` | text | PRIMARY KEY, NOT NULL | Package name |
| `version` | text | | Package version |
| `licenses` | text | | License information |
| `cpe` | text | | Common Platform Enumeration identifier |
| `flag` | integer | | Status flag |
| `comment` | text | | Additional notes |

**Indexes:**
- `packages_pkey` PRIMARY KEY (pkgname)

**Referenced By:**
- `cves.pkgname` (FOREIGN KEY)

#### `cves` Table

Stores CVE vulnerability data for packages.

| Column | Type | Constraints | Description |
|--------|------|-------------|-------------|
| `cveid` | text | | CVE identifier (e.g., CVE-2024-1234) |
| `pkgname` | text | FOREIGN KEY → packages(pkgname) | Associated package name |
| `basescore` | double precision | | CVSS base score (0.0-10.0) |
| `baseseverity` | text | | Severity rating (LOW, MEDIUM, HIGH, CRITICAL) |
| `attackvector` | text | | Attack vector (NETWORK, LOCAL, etc.) |
| `lastchanged` | text | | Last modification timestamp |
| `state` | text | | Triage state (Unfixed, Fixed, Filtered, Ignored) |
| `reason` | integer | | Reason code for state |
| `comment` | text | | Triage comments and notes |

**Foreign Key Constraints:**
- `cves_pkgname_fkey` FOREIGN KEY (pkgname) REFERENCES packages(pkgname)

**Common State Values:**
- `Unfixed` - Vulnerability identified but not yet addressed
- `Fixed` - Vulnerability has been patched
- `Filtered` - Vulnerability marked as N/A (not applicable), Low risk or other reason


---

## Symbolic Operators

### Comparison Operators

| Symbolic | SQL | Usage |
|----------|-----|-------|
| `eq` | `=` | `"pkgname eq 'linux'"` |
| `ne` | `!=` | `"state ne 'Filtered'"` |
| `gt` | `>` | `"score gt 7.0"` |
| `lt` | `<` | `"score lt 4.0"` |
| `gte` | `>=` | `"score gte 7.0"` |
| `lte` | `<=` | `"score lte 4.0"` |
| `like` | `LIKE` | `"cveid like 'CVE-2024%'"` |

### Complex Queries

Combine operators with `AND` / `OR`:

```python
where = "pkgname eq 'linux' AND (state eq 'Unfixed' OR state eq 'Fixed')"
```

---

## Query Conventions

### 1. Always use symbolic operators

```python
# GOOD
where="pkgname eq 'linux' AND state ne 'Filtered'"

# BAD - avoid raw SQL operators
where="pkgname = 'linux' AND state != 'Filtered'"
```

### 2. Always quote string values

```python
# GOOD
where=f"cveid eq '{cve_id}'"

# BAD - SQL injection risk
where=f"cveid = {cve_id}"
```

### 3. Use explicit column selection

```python
# GOOD - only fetch needed columns
select_from_db({
    'table': 'cves',
    'cols': 'cveid,baseseverity,state'
})

# AVOID - fetching all columns when not needed
select_from_db({'table': 'cves'})  # Returns all columns
```

---

## Critical Rules

### Never Cache project_engine

**DON'T:**
```python
class CVEService:
    def __init__(self):
        self.engine = project_engine  # WRONG - captured at init time
```

**DO:**
```python
class CVEService:
    def __init__(self, engine=None):
        self.engine = engine or project_engine  # Uses current value
```

**Why**: `project_engine` changes when user switches projects. Always reference the current global value.

### Avoid Raw SQL

**DON'T:**
```python
query = f"SELECT * FROM cves WHERE pkgname = '{package}'"
session.exec(text(query))
```

**DO:**
```python
select_from_db({
    'table': 'cves',
    'where': f"pkgname eq '{package}'"
})
```

**Why**: Database abstraction handles SQL injection protection and operator mapping.
