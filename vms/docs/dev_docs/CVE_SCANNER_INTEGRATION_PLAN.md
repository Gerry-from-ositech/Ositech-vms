# CVE Scanner Integration Plan

## Overview
Integrate existing CVE scanning code from the `cvescan/` directory into the Reflex VMS application to enable long-running vulnerability scanning tasks.

## Current State Analysis

### Existing Code in cvescan/
- **vulnerabilityScanner.py**: Main scanner for all packages or single package
- **packageScanner.py**: Scans specific package with custom CPE and version
- **scanUtilities.py**: NVD API utilities (async fetch_cves, getCvssMetrics)
- **scanHistory.py**: Scan statistics tracking
- **triageLinuxCves.py**: Auto-triage Linux CVEs
- **triageNonLinux.py**: Triage non-Linux packages
- **lookup.py**: Linux component lookup
- **nvdRespCves.py**: NVD response processing

### Integration Points Required
1. New file: `vms/scanner.py` - Main backend function for scanning
2. Update: `vms/commands.py` - Add scan_for_cves command handlers
3. Fix: Import paths in cvescan modules (use relative imports)
4. Fix: Database calls in cvescan code (use new db module interface)
5. Configure: projConfig.proj_file_path before scanning starts

## Critical Configuration Understanding

### proj_file_path Configuration
**Key Insight:** `projConfig.proj_file_path` is set during user registration after login.

**Format:** `"projects/project_id"` where:
- `project_id` = project alias with all blanks replaced by underscores
- Example: "My Project" → `"projects/My_Project"`

**Purpose:** Used in vulnerabilityScanner to ensure files/directories are written to the correct project-specific location:
- `{proj_file_path}nvd_response/` - NVD API responses
- `{proj_file_path}nvd_response_prev/` - Previous scan responses
- `{proj_file_path}current_scan_time` - Timestamp file
- `{proj_file_path}scan.log` - Scan logging

**Database:** All projects share the same database schema, but each has its own database instance.

**Implementation Impact:**
- Scanner must access `projConfig.proj_file_path` which is already set during login
- No need to set it in scanner.py - it's already configured
- Ensure project directories exist before scanning
- All scan artifacts go to project-specific directories

## Implementation Plan

### Phase 1: Fix Dependencies in cvescan/ Modules

#### 1.1 Fix vulnerabilityScanner.py
**Issues:**
- Line 12: Import path `from ..projConfig import proj_file_path` ✓ (correct)
- Line 14: Import path `from ..db import db` (old interface - needs fix)
- Lines 37, 42, 53, 159, 218: Database calls use old `db` object methods
- Line 16: Import paths for triage modules

**Changes:**
- Replace `from ..db import db` with `from ..db import select_from_db, insert_into_db, delete_from_db, project_engine`
- Replace old db method calls with new Dict-based interface
- Fix SQL query syntax (lines 37, 42):
  - Line 37: `{'table': 'packages', 'cols':'pkgname,cpe','where':'cpe != "unknown"','sortby': 'pkgName'}`
  - Line 42: `{'table': 'packages', 'cols':'pkgname,cpe','where':f'pkgName = "{pkg_names}"'}`
- Line 53: `select_from_db({'table': 'cves', 'cols':'cveId'})`
- Line 159: Need to create `get_cve_data()` helper or use select_from_db
- Line 218: Need `insert_new_cve()` function in db.py or direct insert
- Line 246: Need `delete_cve_by_id()` function

#### 1.2 Fix packageScanner.py
**Issues:**
- Already has correct relative imports
- Uses scanUtilities functions (OK - already async)
- Line 17: `ScanPackage()` is not async but calls async `fetch_cves()`

**Changes:**
- Make `ScanPackage()` async: `async def ScanPackage(self)`
- Add await: `ok, cves, errMsg = await fetch_cves(self.cpe)`

#### 1.3 Fix scanHistory.py
**Issues:**
- Line 16: Import `from ..db import db` (old interface)
- Line 28: `db.get_packages_with_cves()` uses old method
- File paths not using proj_file_path

**Changes:**
- Update to use new db module with `select_from_db()`
- Replace line 28: `rows = select_from_db({'table': 'cves', 'cols': 'DISTINCT pkgname', 'sortby': 'pkgname'})`
- Add proj_file_path to scan_history.json paths (lines 64, 66, 80)

#### 1.4 Fix scanUtilities.py
**Status:** ✓ Ready to use
- Already async
- Uses httpx for async HTTP
- API key from environment or default

**Changes:**
- None required

#### 1.5 Fix triageLinuxCves.py and triageNonLinux.py
**Review needed for:**
- Database calls (if any)
- File I/O paths
- Import paths

### Phase 2: Create scanner.py Integration Module

Create `vms/scanner.py` with:

```python
"""
CVE Scanner integration for Reflex VMS application.
Provides async scanning functions that integrate cvescan modules with command system.
"""
from typing import Dict, Any
from .cvescan import vulnerabilityScanner, packageScanner
from .projConfig import proj_file_path
import os


async def scan_for_cves(params: Dict[str, Any], update_status):
    """
    Backend function for CVE scanning with three modes:

    Mode 1 - Scan all packages:
        params = {'pkgs': 'all'}

    Mode 2 - Scan specific package:
        params = {'pkgs': 'package_name'}

    Mode 3 - Scan with custom CPE:
        params = {'pkgs': 'pkg_name', 'cpe': 'cpe_string', 'version': 'x.y.z'}

    Args:
        params: Dict with scanning parameters
        update_status: Callback function for status updates (from commands.put_status)

    Returns:
        Dict with scan results:
        - Mode 1/2: {"new_cve_count": int}
        - Mode 3: {"numOfCves": int}
        - Error: {"Failed": "error message"}
    """

    # Validate proj_file_path is configured
    if not proj_file_path:
        update_status("ERROR: Project not configured (proj_file_path not set)")
        return {"Failed": "Project configuration missing"}

    # Ensure project directory exists
    if not os.path.exists(proj_file_path):
        update_status(f"Creating project directory: {proj_file_path}")
        os.makedirs(proj_file_path, exist_ok=True)

    # Validate params
    if 'pkgs' not in params:
        return {"Failed": "Invalid parameters: 'pkgs' field required"}

    try:
        # Mode 3: Custom CPE scan
        if 'cpe' in params and params['cpe']:
            if 'version' not in params:
                return {"Failed": "Invalid parameters: 'version' required with 'cpe'"}

            pkg_name = params['pkgs']
            cpe = params['cpe']
            version = params['version']

            scanner = packageScanner.PackageVulnScanner(
                pkg_name, cpe, version, update_status
            )
            count = await scanner.ScanPackage()

            if count is False:  # Failed scan
                return {"Failed": f"Scan failed for {pkg_name}"}

            update_status(f"{count} CVEs found for {pkg_name} Ver. {version}")
            return {"numOfCves": count}

        # Mode 1 or 2: VulnScanner
        else:
            pkg_name = params['pkgs']
            scanner = vulnerabilityScanner.VulnScanner(pkg_name, update_status)
            count = await scanner.PerformScan()

            if count == -1:  # Error indicator
                return {"Failed": "Scan failed - check logs"}

            return {"new_cve_count": count}

    except Exception as e:
        error_msg = f"Exception during scan: {str(e)}"
        update_status(error_msg)
        return {"Failed": error_msg}
```

### Phase 3: Integrate with commands.py

Add to `vms/commands.py`:

1. **Import scanner module** (after line 15)
   ```python
   from . import scanner
   ```

2. **Add command handler in command_start()** (after line 62)
   ```python
   elif command_name == 'scan_for_cves':
       _task_running = True
       asyncio.create_task(run_cve_scan_task(params))
       return {'status': 'running'}
   ```

3. **Create async task function** (after line 245)
   ```python
   async def run_cve_scan_task(params: Dict[str, Any]):
       """
       Execute CVE scan task.

       Args:
           params: Scanning parameters from frontend
       """
       global _task_result

       try:
           # Call scanner with status callback
           result = await scanner.scan_for_cves(params, put_status)

           # Check for failure
           if "Failed" in result:
               put_status(f"Scan failed: {result['Failed']}")
               _task_result = {'status': 'error', 'error': result['Failed']}
               put_status("failed")
           else:
               # Success - report results
               if "new_cve_count" in result:
                   count = result['new_cve_count']
                   put_status(f"Scan completed: {count} new CVEs found")
               elif "numOfCves" in result:
                   count = result['numOfCves']
                   put_status(f"Package scan completed: {count} CVEs found")

               _task_result = {'status': 'success', **result}
               put_status("completed")

       except Exception as e:
           put_status(f"Error during CVE scan: {str(e)}")
           _task_result = {'status': 'error', 'error': str(e)}
           put_status("failed")
   ```

### Phase 4: Add Database Helper Functions

Add to `vms/db.py` (functions needed by vulnerabilityScanner):

```python
def get_cve_data(cols: str, where: str = None, engine=None) -> List[Tuple]:
    """
    Get CVE data from database.

    Args:
        cols: Column name(s) to retrieve
        where: Optional WHERE clause
        engine: Database engine to use

    Returns:
        List of tuples with requested data
    """
    if engine is None:
        engine = project_engine

    select_args = {'table': 'cves', 'cols': cols}
    if where:
        select_args['where'] = where

    rows = select_from_db(select_args, engine)
    # Convert list of dicts to list of tuples for compatibility
    return [(row[cols],) for row in rows]


def insert_new_cve(cve_id: str, pkg_name: str, base_score: float,
                   base_severity: str, attack_vector: str, last_changed: str,
                   state: str, reason: int, comment: str, engine=None) -> bool:
    """
    Insert new CVE into database.

    Returns:
        True if successful, False otherwise
    """
    if engine is None:
        engine = project_engine

    data = {
        'cveId': cve_id,
        'pkgName': pkg_name,
        'baseScore': base_score,
        'baseSeverity': base_severity,
        'attackVector': attack_vector,
        'lastChanged': last_changed,
        'state': state,
        'reason': reason,
        'comment': comment
    }

    return insert_into_db({'table': 'cves', 'data': data}, engine)


def delete_cve_by_id(cve_id: str, engine=None) -> bool:
    """
    Delete CVE by ID.

    Returns:
        True if successful, False otherwise
    """
    if engine is None:
        engine = project_engine

    return delete_from_db({'table': 'cves', 'where': f'cveId = "{cve_id}"'}, engine)


def get_packages_with_cves(engine=None) -> List[Tuple[str]]:
    """
    Get distinct package names that have CVEs.

    Returns:
        List of tuples: [(pkgname,), ...]
    """
    if engine is None:
        engine = project_engine

    rows = select_from_db({
        'table': 'cves',
        'cols': 'DISTINCT pkgname',
        'sortby': 'pkgname'
    }, engine)

    return [(row['pkgname'],) for row in rows]
```

### Phase 5: Update vulnerabilityScanner.py Database Calls

**Line 12-14 imports:**
```python
from ..projConfig import proj_file_path
from .scanUtilities import getCvssMetrics, fetch_cves
from ..db import select_from_db, insert_new_cve, delete_cve_by_id, get_cve_data, get_packages_with_cves, project_engine
```

**Line 37-42 (replace):**
```python
if pkg_names.lower() == 'all':
    pkg_list = select_from_db({
        'table': 'packages',
        'cols': 'pkgname,cpe',
        'where': 'cpe ne "unknown"',
        'sortby': 'pkgName'
    }, engine=project_engine)
else:
    self.scan_type = pkg_names
    pkg_list = select_from_db({
        'table': 'packages',
        'cols': 'pkgname,cpe',
        'where': f'pkgName eq "{pkg_names}"'
    }, engine=project_engine)
```

**Line 45 (update dict comprehension):**
```python
self.pkg_name_cpe = {i['pkgname']: i['cpe'] for i in pkg_list}
```

**Line 53-54 (replace):**
```python
data = select_from_db({'table': 'cves', 'cols': 'cveId'}, engine=project_engine)
self.cve_list = [x['cveId'] for x in data]
```

**Line 66 (make async):**
```python
async def PerformScan(self):
```

**Line 103 (add await):**
```python
ok, cves, errMsg = await fetch_cves(self.pkg_name_cpe[pkg])
```

**Line 159:**
```python
pkg_cve_list = [x[0] for x in get_cve_data('cveId', where=f"pkgName='{pkgName}'", engine=project_engine)]
```

**Line 218:**
```python
r = insert_new_cve(id, pkgName, baseScore, baseSeverity, attackVector,
                   lastChanged, state, reason, comment, engine=project_engine)
```

**Line 246:**
```python
delete_cve_by_id(id, engine=project_engine)
```

### Phase 6: Update scanHistory.py

**Line 16 (import):**
```python
from ..db import select_from_db, project_engine, get_packages_with_cves
from ..projConfig import proj_file_path
```

**Line 28:**
```python
rows = get_packages_with_cves(engine=project_engine)
```

**Lines 64, 66, 80 (add proj_file_path):**
```python
if os.path.exists(f"{proj_file_path}scan_history.json"):
    with open(f"{proj_file_path}scan_history.json", "r") as f:
```

### Phase 7: Testing Strategy

1. **Setup Test:**
   - Login as user
   - Verify proj_file_path is set
   - Verify project directory exists

2. **Unit Test Each Mode:**
   - Test Mode 1: scan all packages
   - Test Mode 2: scan single package (e.g., 'openssl')
   - Test Mode 3: scan with custom CPE

3. **Integration Test:**
   - Test command_start/status/result flow
   - Test status message queue updates
   - Test timeout handling

4. **Error Scenarios:**
   - Invalid parameters
   - NVD API failures (503 errors)
   - Database connection issues
   - Missing proj_file_path configuration

5. **File System Test:**
   - Verify nvd_response/ directory created
   - Verify JSON files written correctly
   - Verify scan_history.json updated

## File Structure After Integration

```
vms/
├── __init__.py
├── vms.py (State class with proj_file_path logic)
├── commands.py (MODIFIED - add scan_for_cves handlers)
├── scanner.py (NEW - integration layer)
├── db.py (MODIFIED - add helper functions)
├── projConfig.py (already has proj_file_path)
└── cvescan/
    ├── __init__.py
    ├── vulnerabilityScanner.py (MODIFIED - async, db calls, imports)
    ├── packageScanner.py (MODIFIED - make async)
    ├── scanUtilities.py (OK - no changes)
    ├── scanHistory.py (MODIFIED - db calls, file paths)
    ├── triageLinuxCves.py (REVIEW)
    ├── triageNonLinux.py (REVIEW)
    ├── lookup.py (REVIEW)
    └── nvdRespCves.py (REVIEW)

projects/
├── Project_1/
│   ├── nvd_response/
│   ├── scan_history.json
│   └── current_scan_time
└── Project_2/
    ├── nvd_response/
    ├── scan_history.json
    └── current_scan_time
```

## API Usage Examples

### From Frontend (Reflex State methods):

```python
# In vms.py State class:

def scan_all_packages(self):
    """Scan all packages for CVEs"""
    from .commands import command_start
    result = command_start('scan_for_cves', {'pkgs': 'all'})
    if result['status'] == 'running':
        self.command_running = True
        self.start_polling()

def scan_package(self, package_name: str):
    """Scan specific package for CVEs"""
    from .commands import command_start
    result = command_start('scan_for_cves', {'pkgs': package_name})
    if result['status'] == 'running':
        self.command_running = True
        self.start_polling()

def scan_package_with_cpe(self, pkg_name: str, cpe: str, version: str):
    """Scan package with custom CPE"""
    from .commands import command_start
    result = command_start('scan_for_cves', {
        'pkgs': pkg_name,
        'cpe': cpe,
        'version': version
    })
    if result['status'] == 'running':
        self.command_running = True
        self.start_polling()
```

## Implementation Order

1. ✅ Analyze existing code and create plan
2. Add database helper functions to db.py
3. Update vulnerabilityScanner.py (imports, db calls, make async)
4. Update packageScanner.py (make async)
5. Update scanHistory.py (db calls, file paths)
6. Create scanner.py integration module
7. Add command handlers to commands.py
8. Test Mode 1: scan all packages
9. Test Mode 2: scan single package
10. Test Mode 3: scan with custom CPE
11. Test file creation in project directories
12. Handle edge cases and errors
13. Update frontend to add scan buttons/UI

## Risk Mitigation

### Risk: Long scan times block UI
**Mitigation:** ✓ Already handled by async command system with status polling

### Risk: NVD API rate limits
**Mitigation:** API key in environment variable, proper error handling in fetch_cves()

### Risk: Database inconsistencies
**Mitigation:** Transaction handling, TestMode flag for dry runs (line 27)

### Risk: Import/path issues
**Mitigation:** Proper relative imports, __init__.py in cvescan/

### Risk: Multiple projects interfering
**Mitigation:** ✓ Each project has its own directory via proj_file_path

### Risk: proj_file_path not set
**Mitigation:** Validation check in scanner.py before starting scan

## Success Criteria

- [ ] All three scanning modes work correctly
- [ ] Status updates appear in real-time during scan
- [ ] Results are properly stored in project database
- [ ] Scan files written to correct project directory
- [ ] No blocking of UI during long scans
- [ ] Proper error handling and reporting
- [ ] Scan history maintained per project
- [ ] Linux CVE auto-triage functions correctly
- [ ] Integration with existing command system is seamless
- [ ] Multiple projects can be scanned independently

## Key Insights Summary

1. **Project Isolation:** Each project gets its own directory (`projects/project_id/`) for scan artifacts
2. **Single Schema:** All projects share the same database schema but different database instances
3. **Pre-configured Path:** `proj_file_path` is already set during login, no need to configure in scanner
4. **File Organization:** All scan outputs (nvd_response/, scan_history.json) go to project-specific paths
5. **State Management:** Reflex State already tracks project configuration, leverage this
