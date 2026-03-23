# VMS Service Layer

**Last Updated:** 2025-12-22

## Overview

The service layer contains business logic and data transformations. Services are stateless, testable, and provide a clean separation between UI (State) and database operations.

---

## Service Modules

### UserService (`services/user_service.py`)

User management operations.

**Methods:**
- `get_all_users()` → List[Dict]
- `create_user(userid, email, role, projects)` → bool
- `delete_user(userid)` → int
- `delete_all_users()` → int
- `authenticate_user(userid)` → Optional[Dict]
- `get_user_projects(userid)` → List[Dict]

**Example:**
```python
from .services import UserService

user_service = UserService()
users = user_service.get_all_users()
```

### CVEService (`services/cve_service.py`)

CVE data operations and queries.

**Methods:**
- `get_packages_with_cves()` → List[str]
- `get_cves_by_package_and_state(package, state)` → List[Dict]
- `search_cve_by_id(cve_id, cve_data)` → Tuple[int, str]
- `update_cve_state(cve_id, package, new_state, comment)` → bool
- `update_cve_comment(cve_id, package, comment)` → bool
- `get_package_version(package)` → str

**Example:**
```python
from .services import CVEService

cve_service = CVEService()
cves = cve_service.get_cves_by_package_and_state('linux', 'Unfixed')
```

### ReportService (`services/report_service.py`)

Statistics and reporting.

**Methods:**
- `generate_stats_report(include_scan_time)` → str
- `get_cve_stats()` → CveStats
- `create_html_report(project_dir, project_name)` → Dict

**Example:**
```python
from .services import ReportService

report_service = ReportService()
stats = report_service.get_cve_stats()
```

### PackageService (`services/package_service.py`)

Package operations.

**Methods:**
- `get_active_packages()` → Dict[str, str]
- `get_package_list_for_display()` → List[str]

**Example:**
```python
from .services import PackageService

pkg_service = PackageService()
packages = pkg_service.get_active_packages()
```

### CommandService (`services/command_service.py`)

Command execution wrapper.

**Methods:**
- `start_command(command_name, params)` → Dict
- `get_status()` → str
- `get_result()` → Dict

---

## Service Design Rules

### 1. Stateless Services

Services should not maintain instance state (except engine).

**DON'T:**
```python
class CVEService:
    def __init__(self):
        self.current_package = ""  # WRONG - state in service
        self.cve_cache = {}
```

**DO:**
```python
class CVEService:
    def __init__(self, engine=None):
        self.engine = engine or project_engine  # Only engine

    def get_cves(self, package):  # Pass data as parameters
        return select_from_db({...})
```

### 2. Dependency Injection

Always accept `engine=None` parameter with defaults.

```python
class UserService:
    def __init__(self, engine=None):
        self.engine = engine or admin_engine

    def get_all_users(self) -> List[Dict]:
        return select_from_db({'table': 'users'}, engine=self.engine)
```

**Why**: Allows testing with different database engines.

### 3. Return Data, Never Modify State

Services return data; they never modify UI state directly.

**GOOD:**
```python
def get_all_users(self) -> List[Dict]:
    return select_from_db({'table': 'users'}, engine=self.engine)
```

**BAD:**
```python
def get_all_users(self, state):
    state.all_users = select_from_db(...)  # WRONG
```

### 4. Error Handling

Return error indicators (False, None, empty dict) rather than raising exceptions to UI.

```python
def create_user(self, userid, email, role) -> bool:
    try:
        result = insert_into_db({...}, engine=self.engine)
        return result
    except Exception as e:
        logger.error(f"Failed to create user: {e}")
        return False
```

### 5. Single Responsibility

Each service handles one domain area.

- UserService → User management
- CVEService → CVE operations
- ReportService → Statistics & reporting
- PackageService → Package operations

---

## Usage in State Methods

Services are instantiated and used in State methods:

```python
def load_all_users(self):
    from .services import UserService
    user_service = UserService()
    self.all_users = user_service.get_all_users()
```

```python
def handle_package_selection(self):
    from .services import CVEService
    cve_service = CVEService()
    self.cve_data = cve_service.get_cves_by_package_and_state(
        self.selected_package,
        self.cve_state
    )
```

**Why**: Keeps State methods thin and focused on UI coordination. Business logic is testable and reusable.
