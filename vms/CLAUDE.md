# VMS (Vulnerability Management System) - AI Assistant Guide

**Last Updated:** 2025-12-22
**Project Type:** Reflex Web Application
**Framework:** Reflex (reactive web framework)
**Database:** SQLAlchemy with PostgreSQL (local instance)

---

## Project Overview

VMS is a web-based Vulnerability Management System that:
- Scans software packages for CVEs using NVD (National Vulnerability Database) API
- Manages multiple projects with separate CVE databases
- Provides CVE triage workflows (Unfixed, Fixed, Filtered, Ignored states)
- Generates HTML reports of vulnerability status
- Supports multi-user authentication with role-based access
- Tracks scan history and statistics

**Key Technologies:**
- **Reflex**: Python web framework with reactive state management
- **SQLAlchemy**: Database ORM with custom query builder
- **AsyncIO**: For long-running CVE scan tasks
- **NVD API**: CVE data source from NIST

---

## Documentation Index

Detailed documentation has been split into focused topics for easier navigation:

### Core Concepts
- **[Architecture & Design Patterns](docs/ARCHITECTURE.md)** - System design, directory structure, and key design patterns
- **[Database Abstraction](docs/DATABASE.md)** - Database schemas, engines, query functions, and symbolic operators
- **[Service Layer](docs/SERVICES.md)** - Business logic services and design rules
- **[Command Execution](docs/COMMANDS.md)** - Async task execution system with Queue-based status communication

### Development Guide
- **[UI Patterns](docs/UI_PATTERNS.md)** - Reflex UI patterns, state management, and event handlers
- **[Coding Conventions](docs/CONVENTIONS.md)** - Python style, naming conventions, and anti-patterns
- **[Common Tasks & Examples](docs/EXAMPLES.md)** - How-to guides and troubleshooting

---

## Quick Start for AI Assistants

### Core Principles

1. **Separation of Concerns**
   - UI logic in State class (vms.py)
   - Business logic in Services (vms/services/)
   - Database abstraction in db.py
   - Async commands in commands.py

2. **State Methods are Thin Wrappers**
   ```python
   def load_users(self):
       from .services import UserService
       user_service = UserService()
       self.users = user_service.get_all_users()
   ```

3. **Always Use Symbolic Operators**
   ```python
   where="pkgname eq 'linux' AND state ne 'Filtered'"
   ```

4. **Never Cache project_engine**
   ```python
   # Correct - uses current value
   def __init__(self, engine=None):
       self.engine = engine or project_engine
   ```

5. **Drain Queue Before Sleeping**
   ```python
   # In async polling loops
   while True:
       status = command_status()
       if not status:
           break
       # Process message
   await asyncio.sleep(1)  # Sleep AFTER draining
   ```

6. **Yield in Async Handlers**
   ```python
   async def handler(self):
       self.status = "Starting..."
       yield  # Force UI update
       await task()
       yield  # Force UI update
   ```

---

## Project Structure

```
vms/
├── vms.py              # Main app (State + UI)
├── db.py               # Database abstraction
├── commands.py         # Async command execution
├── scanner.py          # CVE scanner integration
├── projConfig.py       # Project context (proj_file_path)
├── services/           # Business logic layer
└── cvescan/            # CVE scanning modules
```

**Data:**
```
/home/gerry/vms/
├── admin.db            # Users & projects
├── project1.db         # Project CVE data
├── projects/           # Per-project files
│   └── project1/
│       ├── scan_history.json
│       └── nvd_response/
```

---

## Critical Files

| File | Purpose | Key Functions |
|------|---------|---------------|
| `vms/vms.py` | Main app | State class, UI components, routing |
| `vms/db.py` | Database | select_from_db(), update_db(), engines |
| `vms/commands.py` | Async tasks | command_start(), command_status() |
| `vms/services/*.py` | Business logic | User, CVE, Report, Package services |
| `vms/projConfig.py` | Project context | proj_file_path (global) |

---

## Common Patterns

### Add Menu Item
1. Add state variable (if needed)
2. Create handler method
3. Add UI element with `on_click=State.handler`

### Add Service Method
1. Add method to appropriate service
2. Use dependency injection for engine
3. Return data (never modify State)

### Add Async Command
1. Define command in commands.py
2. Implement task runner with put_status()
3. Call from State with start_command_task()

See **[Common Tasks & Examples](docs/EXAMPLES.md)** for detailed examples.

---

## Troubleshooting Quick Reference

| Issue | Cause | Fix |
|-------|-------|-----|
| Status messages delayed | Not draining queue | Drain all messages before sleep |
| DB not updating after project switch | Cached project_engine | Use `engine or project_engine` pattern |
| UI not updating during async | Missing yield | Add yield after state changes |
| Modal not closing | Forgot to set flag | Set modal_open = False |

See **[Examples](docs/EXAMPLES.md#troubleshooting)** for detailed solutions.

---

## Key Technologies & Files

### Reflex Framework
- State-based reactive UI
- Event handlers for user interactions
- See **[UI Patterns](docs/UI_PATTERNS.md)**

### Database Layer
- PostgreSQL database schemas (users, projects, packages, cves)
- Symbolic operators (eq, ne, like, gt, lt)
- Two engines: admin_engine, project_engine
- See **[Database](docs/DATABASE.md)** for complete schema definitions

### Service Pattern
- Stateless business logic
- Dependency injection for engines
- See **[Services](docs/SERVICES.md)**

### Async Commands
- Queue-based status communication
- 3-command pattern: start, poll, result
- See **[Commands](docs/COMMANDS.md)**

---

## For More Details

- **Architecture & Design**: See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- **Database Schemas & Queries**: See [docs/DATABASE.md](docs/DATABASE.md)
- **Business Logic**: See [docs/SERVICES.md](docs/SERVICES.md)
- **Async Tasks**: See [docs/COMMANDS.md](docs/COMMANDS.md)
- **UI Development**: See [docs/UI_PATTERNS.md](docs/UI_PATTERNS.md)
- **Code Style**: See [docs/CONVENTIONS.md](docs/CONVENTIONS.md)
- **How-To Guides**: See [docs/EXAMPLES.md](docs/EXAMPLES.md)

---

**Project Owner**: Gerry
**AI Assistant**: Claude (Anthropic)
**Last Major Refactor**: 2024-03 (Service layer extraction)

**Original Documentation**: CLAUDE.md.backup (1,434 lines - archived)
