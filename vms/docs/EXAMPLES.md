# VMS Common Tasks & Troubleshooting

**Last Updated:** 2025-12-22

## Common Tasks

### Add New Menu Item

**1. Add state variable** (if expandable):
```python
class State(rx.State):
    my_menu_expanded: bool = False
```

**2. Add handler method:**
```python
def menu_my_action(self):
    # Business logic
    self.append_output("Action executed\n")
```

**3. Add UI in sidebar** (vms.py ~line 1600):
```python
rx.text(
    "My Action",
    padding="10px 15px 10px 35px",
    on_click=State.menu_my_action,
    color=rx.cond(State.commands_running, "#cccccc", "#000000"),
)
```

### Add New Service Method

**1. Add to appropriate service** (e.g., `services/cve_service.py`):
```python
def get_critical_cves(self, package: str) -> List[Dict]:
    """Get all CRITICAL severity CVEs for a package."""
    return select_from_db({
        'table': 'cves',
        'where': f"pkgname eq '{package}' AND baseseverity eq 'CRITICAL'"
    }, engine=self.engine)
```

**2. Use in State method:**
```python
def load_critical_cves(self):
    from .services import CVEService
    cve_service = CVEService()
    self.critical_cves = cve_service.get_critical_cves(self.selected_package)
```

### Add New Database Table

**1. Create migration** (manual SQL for now):
```sql
CREATE TABLE my_table (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    created_at TEXT
);
```

**2. Add service methods:**
```python
class MyService:
    def __init__(self, engine=None):
        self.engine = engine or project_engine

    def get_all_items(self) -> List[Dict]:
        return select_from_db({'table': 'my_table'}, engine=self.engine)
```

---

## Troubleshooting

### "Directory not empty" error during scan

**Cause**: `nvd_response_prev/` not being removed before rename

**Fix**: Check lines 88-97 in `cvescan/vulnerabilityScanner.py`

### Status messages delayed in output window

**Cause**: Not draining queue before sleeping

**Fix**: Check `poll_command_status()` - ensure it drains all messages before `asyncio.sleep(1)`

```python
# Correct pattern
while self.command_polling:
    # Drain ALL messages
    while True:
        status = command_status()
        if not status:
            break
        # Process message
    await asyncio.sleep(1)  # Sleep AFTER draining
```

### Database not updating after project switch

**Cause**: Cached old `project_engine` reference

**Fix**: Always use `from .db import project_engine` (current value), never cache it in `__init__`:

```python
# Correct
class CVEService:
    def __init__(self, engine=None):
        self.engine = engine or project_engine  # Uses current value
```

### Modal not closing after save

**Cause**: Forgot to set `self.modal_open = False`

**Fix**: Add to save handler after successful update:

```python
def save_cve_changes(self):
    success = cve_service.update_cve_state(...)
    if success:
        self.modal_open = False  # Close modal
        self.handle_cve_state_change(self.cve_state)  # Refresh list
```

### UI not updating during async operation

**Cause**: Forgot to `yield` in async handler

**Fix**: Add `yield` after each state change:

```python
async def long_running_handler(self):
    self.status = "Starting..."
    yield  # Force UI update
    await long_task()
    self.status = "Done"
    yield  # Force UI update
```

### Import errors with relative paths

**Cause**: Incorrect relative import depth (too many or too few dots)

**Fix**: Check module location:
- Same directory: `from .module import Class`
- Parent directory: `from ..module import Class`
- Subdirectory: `from .subdir.module import Class`

---

## Testing Checklist

### Authentication Flow
1. Login with valid user
2. Login with invalid user
3. Logout

### Project Management
1. Select different projects
2. Verify database switches correctly
3. Check `proj_file_path` updates

### CVE Triage
1. Select package
2. Filter by state (Unfixed, Fixed, Filtered, Ignored)
3. Open CVE modal
4. Change state and save
5. Verify database updated

### Scanning
1. Scan all packages (long task)
2. Scan single package
3. Scan package with custom version
4. Verify status updates appear in real-time
5. Check scan history updated

### Reporting
1. View CVE statistics
2. Generate HTML report
3. Show scan history (Last and All)
4. Clear scan history

### User Management (Admin only)
1. Create new user
2. Delete user
3. Clear all users

---

## Quick Reference

### Critical File Locations

- **Main app**: `vms/vms.py` (State class + UI)
- **Database**: `vms/db.py` (abstraction layer)
- **Commands**: `vms/commands.py` (async execution)
- **Services**: `vms/services/*.py` (business logic)
- **Scanner**: `vms/cvescan/vulnerabilityScanner.py`
- **Config**: `vms/projConfig.py` (proj_file_path global)

### Key State Methods

- `handle_login()` - User authentication
- `handle_project_select()` - Project switching
- `handle_package_selection()` - Load CVEs for package
- `start_command_task()` - Execute async commands
- `poll_command_status()` - Poll for status updates

### Database Engines

- `admin_engine` - User/project database
- `project_engine` - Current project CVE database (dynamic)
