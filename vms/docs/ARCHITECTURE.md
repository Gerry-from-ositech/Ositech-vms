# VMS Architecture & Design Patterns

**Last Updated:** 2025-12-22

## High-Level Architecture

```
┌─────────────────────────────────────────────────────────┐
│                    Reflex Frontend                       │
│  (vms.py - State class + UI components)                 │
└────────────────┬────────────────────────────────────────┘
                 │
         ┌───────┴────────┐
         │                │
┌────────▼─────┐  ┌──────▼──────┐
│   Services    │  │  Commands   │
│  (Business    │  │  (Async     │
│   Logic)      │  │   Tasks)    │
└────────┬──────┘  └──────┬──────┘
         │                │
         └────────┬───────┘
                  │
         ┌────────▼────────┐
         │   Database      │
         │   (db.py)       │
         └─────────────────┘
                  │
         ┌────────▼────────┐
         │  PostgreSQL DBs │
         │  - admin.db     │
         │  - project1.db, │
         │    project2.db, │
         │    etc.         │
         └─────────────────┘
```

## Design Philosophy

**Separation of Concerns:**
- **UI Layer** (vms.py State class): Manages reactive state, UI events, navigation
- **Service Layer** (vms/services/): Contains business logic, data transformations
- **Database Layer** (db.py): Abstracts SQL operations with symbolic operators
- **Command Layer** (commands.py): Handles async task execution and status communication
- **Scanner Layer** (cvescan/): CVE scanning and triage logic

**Key Principle**: State methods are thin wrappers that delegate to services. Business logic never appears directly in State methods.

---

## Directory Structure

```
vms/
├── vms.py                          # Main application file
│                                   # - State class (54 methods, 53 state vars)
│                                   # - All UI components
│                                   # - Page routing
│
├── db.py                           # Database abstraction layer
│                                   # - select_from_db()
│                                   # - insert_into_db()
│                                   # - update_db()
│                                   # - delete_from_db()
│
├── commands.py                     # Async command execution system
│                                   # - command_start()
│                                   # - command_status()
│                                   # - command_result()
│
├── scanner.py                      # CVE scanner integration
│                                   # - scan_for_cves() - main entry point
│
├── projConfig.py                   # Project configuration
│                                   # - proj_file_path (global, dynamically set)
│
├── make_report_html.py             # HTML report generation
│
├── services/                       # Service layer (business logic)
│   ├── __init__.py
│   ├── user_service.py
│   ├── cve_service.py
│   ├── report_service.py
│   ├── package_service.py
│   └── command_service.py
│
└── cvescan/                        # CVE scanning modules
    ├── vulnerabilityScanner.py     # Main scanner (all packages)
    ├── packageScanner.py           # Single package scanner
    ├── scanUtilities.py            # NVD API client
    ├── triageLinuxCves.py          # Linux CVE filtering
    ├── triageNonLinux.py           # Non-Linux CVE analysis
    └── scanHistory.py              # Scan history tracking
```

**Project Data Structure:**
```
/home/gerry/vms/
├── vms/                            # Application code
├── projects/                       # Per-project data
│   ├── project1/
│   │   ├── scan_history.json
│   │   ├── current_scan_time
│   │   ├── linux_components.json
│   │   ├── nvd_response/
│   │   └── nvd_response_prev/
│   ├── project2/
│   └── project3/
├── admin.db                        # User & project database
├── project1.db                     # Project CVE databases
├── project2.db
└── assets/                         # Reflex assets
    └── projects/                   # Project-specific assets
```

---

## Key Design Patterns

### 1. Service Pattern with Dependency Injection

**Pattern:**
```python
class UserService:
    def __init__(self, engine=None):
        self.engine = engine or admin_engine

    def get_all_users(self) -> List[Dict]:
        return select_from_db({'table': 'users'}, engine=self.engine)
```

**Usage in State:**
```python
def load_all_users(self):
    user_service = UserService()  # Uses default engine
    self.all_users = user_service.get_all_users()
```

**Why**: Services are stateless and testable. Engine dependency injection allows testing with different databases.

### 2. Async Command Execution (3-Command Pattern)

**Pattern:**
```python
# 1. Start command
command_start('scan_all_packages', {'pkgs': 'all'})
    → Returns {'status': 'running'}
    → Spawns async task in background

# 2. Poll for status (1-second intervals)
command_status()
    → Returns status messages from Queue
    → Returns 'completed' or 'failed' when done

# 3. Get final result
command_result()
    → Returns task result dict
```

**Why**: Allows long-running tasks (CVE scans) without blocking UI. Queue draining ensures real-time message display.

### 3. Symbolic Database Operators

**Pattern:**
```python
select_from_db({
    'table': 'cves',
    'where': "pkgname eq 'linux' AND state ne 'Filtered'"
})
```

**Operator Mapping:**
- `eq` → `=`
- `ne` → `!=`
- `like` → `LIKE`
- `gt/lt/gte/lte` → `>/</>=/<=`

**Why**: More readable than raw SQL operators, prevents SQL injection through proper escaping.

### 4. State Method Delegation

**Good Pattern:**
```python
def handle_package_selection(self):
    from .services import CVEService
    cve_service = CVEService()
    self.cve_data = cve_service.get_cves_by_package_and_state(
        self.selected_package,
        self.cve_state
    )
```

**Why**: State class stays thin and focused on UI coordination. Business logic is testable and reusable.

### 5. Project Context Management

**Pattern:**
```python
# Global project path (dynamically updated)
from .projConfig import proj_file_path

# Set during login/project selection
def handle_project_select(self, index):
    project_name = self.project_names[index]
    import vms.projConfig as config
    config.proj_file_path = f"{self.projects_dir}/{project_name}/"

    # Reconnect to project database
    global project_engine
    project_engine = get_project_db_connection()
```

**Why**: Single global context simplifies code. All modules access current project via `proj_file_path`.
