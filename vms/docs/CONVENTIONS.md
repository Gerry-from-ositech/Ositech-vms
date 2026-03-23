# VMS Coding Conventions

**Last Updated:** 2025-12-22

## Python Style

### Imports

Standard library → Third-party → Local modules

```python
import os
from datetime import datetime

import asyncio
from typing import Dict, List

from .db import select_from_db, project_engine
from .services import CVEService
```

### Naming Conventions

- **Classes**: `PascalCase` (VulnScanner, UserService)
- **Functions/methods**: `snake_case` (handle_login, get_all_users)
- **Constants**: `UPPER_SNAKE_CASE` (TestMode, naComment)
- **Private**: `_leading_underscore` (_task_result, _status_queue)

### Type Hints

Use for function signatures:

```python
def get_cves_by_package(package: str, state: str) -> List[Dict]:
    ...

async def scan_for_cves(params: Dict[str, Any], update_status) -> Dict:
    ...
```

### Docstrings

Use for public functions, especially services:

```python
def update_db(update_args: Dict, engine=None) -> int:
    """
    Execute UPDATE query. Returns rows updated.

    Args:
        update_args: Dict with 'table', 'set', 'where' keys
        engine: Database engine (default: project_engine)

    Returns:
        Number of rows updated
    """
```

---

## State Class Conventions

### State Variables

Type-annotated class attributes:

```python
class State(rx.State):
    login_input: str = ""
    cve_data: List[Dict] = []
    modal_open: bool = False
```

### Event Handlers

```python
def handle_click(self):
    self.selected_item = "foo"

async def handle_async_click(self):
    self.loading = True
    yield
    # ... async work ...
    self.loading = False
    yield
```

### Computed Variables

Use `@rx.var` decorator:

```python
@rx.var
def filtered_cves(self) -> List[Dict]:
    return [cve for cve in self.cve_data if cve['state'] == 'Filtered']
```

---

## Things to Avoid

### 1. Business Logic in State Methods

**DON'T:**
```python
def handle_package_selection(self):
    # 50 lines of data processing, filtering, transforming
    result = select_from_db({...})
    filtered = [x for x in result if ...]
    # ... more logic ...
    self.cve_data = filtered
```

**DO:**
```python
def handle_package_selection(self):
    from .services import CVEService
    cve_service = CVEService()
    self.cve_data = cve_service.get_cves_by_package_and_state(
        self.selected_package,
        self.cve_state
    )
```

### 2. Direct Database Calls in State

**DON'T:**
```python
def load_users(self):
    self.users = select_from_db({'table': 'users'}, engine=admin_engine)
```

**DO:**
```python
def load_users(self):
    from .services import UserService
    user_service = UserService()
    self.users = user_service.get_all_users()
```

**Exception**: Initialization code and very simple lookups may call DB directly if no service exists yet.

### 3. Hardcoding Project Paths

**DON'T:**
```python
with open('/home/gerry/vms/projects/project1/scan_history.json') as f:
    data = json.load(f)
```

**DO:**
```python
from .projConfig import proj_file_path
with open(f'{proj_file_path}scan_history.json') as f:
    data = json.load(f)
```

---

## Performance Best Practices

1. **Database Queries**: Use explicit column selection to reduce data transfer
2. **State Variables**: Minimize complex computed vars - cache results when possible
3. **Queue Draining**: Always drain message queue to prevent polling delays
4. **File Operations**: Use context managers (`with open(...)`) to ensure proper cleanup
5. **Async Operations**: Use `asyncio.create_task()` for background tasks, not `await` in UI handlers

---

## Security Notes

1. **SQL Injection**: All database functions escape single quotes in string values
2. **File Access**: All file operations use `proj_file_path` - no user-provided paths
3. **Authentication**: User IDs stored in State, checked on every page load
4. **Role-Based Access**: Admin vs. regular user permissions enforced in handlers
5. **NVD API**: No API key exposed (uses public endpoints)

---

## Remember

1. **Separation of Concerns**: UI in State, business logic in services
2. **Queue Draining**: Always drain before sleeping in polling
3. **Yield Often**: Async handlers must yield to update UI
4. **Dynamic Engines**: Never cache `project_engine`
5. **Services are Stateless**: Pass data as parameters, return results
