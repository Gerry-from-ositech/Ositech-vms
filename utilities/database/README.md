# Database Archive and Restore Utilities

Two complementary CLI utilities for backing up and restoring PostgreSQL databases with proper foreign key constraint handling.

## Overview

- **archiveDB.py**: Archives databases to timestamped CSV files
- **restoreDB.py**: Restores databases from archived CSV files
- **db_survey.py**: Shared database survey functionality

## Prerequisites

- Python 3.7+
- psycopg3 (`pip install psycopg[binary]`)
- PostgreSQL databases accessible at configured URLs

## Database Configuration

The utilities work with two PostgreSQL databases:

- **admindb**: `postgresql://ositech:Ositech430@localhost/admindb`
  - Tables: `users`, `projects`
- **exp2db**: `postgresql://ositech:Ositech430@localhost/exp2db`
  - Tables: `packages`, `cves` (with foreign key: `cves.pkgname` → `packages.pkgname`)

## Usage

### Archive Databases

```bash
python archiveDB.py
```

**Features:**
- Surveys database state before proceeding
- Prompts for user confirmation
- Creates timestamped directory (e.g., `dbArchive-20241230_143022`)
- Exports all tables to CSV files with headers
- Generates metadata file with archive summary
- Shows detailed summary of exported data

**Output:**
```
dbArchive-20241230_143022/
├── admindb_users.csv
├── admindb_projects.csv
├── exp2db_packages.csv
├── exp2db_cves.csv
└── archive_metadata.txt
```

### Restore Databases

```bash
python restoreDB.py <archive_directory>
```

**Example:**
```bash
python restoreDB.py dbArchive-20241230_143022
```

**Features:**
- Validates archive directory and required CSV files
- Surveys current database state
- Prompts for confirmation before clearing data
- Restores tables in dependency order to handle foreign keys:
  1. `admindb.users`
  2. `admindb.projects`
  3. `exp2db.packages` (must precede cves)
  4. `exp2db.cves` (depends on packages)
- Shows detailed summary of restored data

## Foreign Key Constraint Handling

The restore utility ensures data integrity by:

1. **Dependency-Aware Ordering**: Tables are restored in a specific order to satisfy foreign key constraints
2. **Critical Path Protection**: If `packages` table fails to restore, the process stops before attempting `cves` to prevent constraint violations
3. **Transaction Safety**: Each table restoration is wrapped in transactions with rollback on failure

## Safety Features

- **Database Survey**: Both utilities check database connectivity and table state before proceeding
- **User Confirmation**: Interactive prompts prevent accidental data loss
- **Validation**: Archive directory and file validation before restore
- **Clear Feedback**: Detailed progress reporting and error messages
- **Metadata Tracking**: Archive metadata for documentation and verification

## Error Handling

- Connection failures are detected and reported
- Missing tables or files are identified
- Partial failures are clearly indicated in summaries
- Transaction rollbacks prevent data corruption
- User can abort operations at confirmation prompts

## Example Output

### Archive Summary
```
📋 ARCHIVE SUMMARY
============================================================

📊 Database: admindb
   ✅ users: admindb_users.csv (1 rows)
   ✅ projects: admindb_projects.csv (1 rows)
   Subtotal: 2 rows

📊 Database: exp2db
   ✅ packages: exp2db_packages.csv (202 rows)
   ✅ cves: exp2db_cves.csv (2,630 rows)
   Subtotal: 2,832 rows

📁 Archive directory: dbArchive-20241230_143022
📄 Total files created: 4
📈 Total rows archived: 2,834
📝 Metadata file: archive_metadata.txt
```

### Restore Summary
```
📋 RESTORE SUMMARY
============================================================

📊 Database: admindb
   ✅ users: 1 rows
   ✅ projects: 1 rows
   Subtotal: 2 rows

📊 Database: exp2db
   ✅ packages: 202 rows
   ✅ cves: 2,630 rows
   Subtotal: 2,832 rows

📈 Overall Summary:
   Tables processed: 4
   Tables successful: 4
   Total rows restored: 2,834

✅ All tables restored successfully!
```