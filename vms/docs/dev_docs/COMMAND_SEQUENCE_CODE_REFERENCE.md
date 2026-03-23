# Command Sequence - Quick Code Reference

## Core Pattern Overview

```python
# Backend: commands.py
Queue → command_start() → asyncio.create_task(simulation) → put_status()
     ↓                                                          ↓
command_status() ← Queue.get() ← put_status("message")
     ↓
command_result() ← returns final result dict

# Frontend: vms.py
menu_handler() → start_command_task() → poll_command_status() → get_command_result()
                        ↓                      ↓                        ↓
                    yield (UI)          await sleep(1)            yield (UI)
```

---

## commands.py - Complete Module

```python
"""
Command execution system for long-running tasks.
Provides 3-command sequence: start → status → result
"""

import asyncio
from queue import Queue
from typing import Dict, Any

# Global state
_status_queue = Queue()
_task_result = {}
_task_running = False


def command_start(command_name: str, params: Dict[str, Any]) -> Dict[str, Any]:
    """
    Start command execution.

    Returns:
        {'status': 'running'} - Started successfully
        {'status': 'failed', 'error': '...'} - Failed to start
        {'status': 'completed', 'result': {...}} - Completed immediately (rare)
    """
    global _task_running, _task_result

    # Clear previous state
    while not _status_queue.empty():
        _status_queue.get()
    _task_result = {}

    if command_name == 'scan_all_packages':
        _task_running = True
        asyncio.create_task(simulate_long_scan_task())
        return {'status': 'running'}

    elif command_name == 'scan_single_package':
        _task_running = True
        asyncio.create_task(simulate_short_scan_task())
        return {'status': 'running'}

    else:
        return {'status': 'failed', 'error': f'Unknown command: {command_name}'}


def command_status() -> str:
    """
    Get next status message from queue.

    Returns:
        '' - No message available
        'message\n' - Status message with trailing newline
        'completed' or 'failed' - Signals task end
    """
    if _status_queue.empty():
        return ''
    return _status_queue.get()


def command_result() -> Dict[str, Any]:
    """Get final result from completed task."""
    global _task_running
    _task_running = False
    return _task_result.copy()


def put_status(message: str):
    """Task puts status message in queue (auto-adds newline)."""
    if not message.endswith('\n'):
        message += '\n'
    _status_queue.put(message)


async def simulate_long_scan_task():
    """Long-running simulation: 1+ minute with database reads."""
    global _task_result

    try:
        put_status("Starting scan of all packages...")
        await asyncio.sleep(1)

        # Import here to avoid circular imports
        from .db import get_active_packages, project_engine

        put_status("Reading active packages from database...")
        await asyncio.sleep(2)

        packages = get_active_packages(engine=project_engine)
        total = len(packages)

        put_status(f"Found {total} active packages with CVEs")
        await asyncio.sleep(1)

        # Process packages with random delays
        import random
        total_cves = 0

        for i, pkg in enumerate(packages[:30], 1):  # Limit to 30
            pkgname = pkg['pkgname']
            cve_count = pkg.get('cve_count', 0)
            total_cves += cve_count

            put_status(f"[{i}/30] {pkgname} - {cve_count} CVEs")

            # Random delay 0.5-2 seconds
            await asyncio.sleep(random.uniform(0.5, 2.0))

        put_status("Scan completed successfully")
        _task_result = {
            'status': 'success',
            'packages_scanned': min(total, 30),
            'total_cves': total_cves
        }
        put_status("completed")

    except Exception as e:
        put_status(f"Error during scan: {str(e)}")
        _task_result = {'status': 'error', 'error': str(e)}
        put_status("failed")


async def simulate_short_scan_task():
    """Short simulation: Quick package count (< 5 seconds)."""
    global _task_result

    try:
        put_status("Performing quick package count...")
        await asyncio.sleep(1)

        from .db import get_active_packages, project_engine

        packages = get_active_packages(engine=project_engine)
        total = len(packages)

        await asyncio.sleep(1)

        _task_result = {
            'status': 'success',
            'total_packages': total
        }
        put_status("completed")

    except Exception as e:
        _task_result = {'status': 'error', 'error': str(e)}
        put_status("failed")
```

---

## vms.py - State Variables (Add to State class)

```python
class State(rx.State):
    # ... existing variables ...

    # Command execution state
    command_running: bool = False
    command_polling: bool = False
    poll_count: int = 0
    max_polls: int = 120  # 2-minute timeout
    show_spinner: bool = False
```

---

## vms.py - Async Generator Methods (Add to State class)

```python
async def start_command_task(self, command_name: str, params: Dict[str, Any]):
    """Start command and begin polling."""
    from .commands import command_start

    # Clear output
    self.output_text = ""
    yield

    # Start command
    result = command_start(command_name, params)

    if result['status'] == 'failed':
        self.append_output(f"✗ Command failed: {result.get('error', 'Unknown error')}\n")
        return

    elif result['status'] == 'completed':
        self.append_output(f"✓ Command completed immediately\n")
        if 'result' in result:
            self.append_output(f"Result: {result['result']}\n")
        return

    # Command is running
    self.command_running = True
    self.command_polling = True
    self.show_spinner = True
    self.poll_count = 0
    self.append_output(f"=== STARTING: {command_name} ===\n")
    yield

    # Poll for status
    async for _ in self.poll_command_status():
        yield _

    # Get final result
    async for _ in self.get_command_result():
        yield _


async def poll_command_status(self):
    """Poll for status messages every 1 second."""
    from .commands import command_status

    while self.command_polling and self.poll_count < self.max_polls:
        await asyncio.sleep(1)  # ✅ Non-blocking!

        status = command_status()

        if status:
            if status.startswith('completed'):
                self.command_polling = False
                self.append_output("=== TASK COMPLETED ===\n")
                yield
                break
            elif status.startswith('failed'):
                self.command_polling = False
                self.append_output("=== TASK FAILED ===\n")
                yield
                break
            else:
                # Regular status message
                self.append_output(status)
                yield
                yield rx.call_script("scrollOutputToBottom()")

        self.poll_count += 1
        yield

    # Timeout check
    if self.poll_count >= self.max_polls:
        self.command_polling = False
        self.append_output("*** TIMEOUT: Task did not complete within 2 minutes ***\n")
        self.show_spinner = False
        self.command_running = False
        yield


async def get_command_result(self):
    """Retrieve and display final result."""
    from .commands import command_result

    result = command_result()

    if result:
        if result.get('status') == 'success':
            self.append_output("Result:\n")
            for key, value in result.items():
                if key != 'status':
                    self.append_output(f"  {key}: {value}\n")
        else:
            self.append_output(f"✗ Error: {result.get('error', 'Unknown error')}\n")

    # Re-enable UI
    self.show_spinner = False
    self.command_running = False
    yield
```

---

## vms.py - Menu Handlers (Replace existing methods)

```python
async def menu_scan_all_packages(self):
    """Handle Scan all Packages - long-running simulation."""
    async for _ in self.start_command_task('scan_all_packages', {}):
        yield _


async def menu_scan_single_package(self):
    """Handle Scan single Package - short simulation."""
    async for _ in self.start_command_task('scan_single_package', {}):
        yield _
```

---

## vms.py - UI Updates

### Add Spinner Next to Project Name

Find the project name heading in the home page and update:

```python
# Before
rx.heading(State.registered_project_name, size="8")

# After
rx.hstack(
    rx.heading(State.registered_project_name, size="8"),
    rx.cond(
        State.show_spinner,
        rx.spinner(size="3", loading=True),
        rx.fragment()
    ),
    spacing="3",
    align="center"
)
```

### Disable Menu Items During Execution

Update all menu items in navigation:

```python
# Before
rx.menu.item(
    "Scan all Packages",
    on_click=State.menu_scan_all_packages
)

# After
rx.menu.item(
    "Scan all Packages",
    on_click=State.menu_scan_all_packages,
    disabled=State.command_running  # ✅ Add this
)
```

Apply to all menu items that should be disabled.

### Ensure Auto-Scroll JavaScript

Verify this exists (likely already present):

```python
rx.script("""
    window.scrollOutputToBottom = function() {
        setTimeout(() => {
            requestAnimationFrame(() => {
                const outputWindow = document.getElementById('output-window');
                if (outputWindow) {
                    outputWindow.scrollTop = outputWindow.scrollHeight;
                }
            });
        }, 50);
    }
""")
```

---

## Import Statement (Add to top of vms.py)

```python
import asyncio  # ✅ Add if not present
```

---

## Testing Commands

```bash
# Start application
cd /home/gerry/vms
reflex run

# In browser:
# 1. Login and select project
# 2. Click "Scan all Packages" → Should run 1+ minute
# 3. Click "Scan single Package" → Should complete < 5 seconds
```

---

## Critical Pattern Notes

### ✅ DO THIS

```python
await asyncio.sleep(1)  # Non-blocking sleep
async def handler(self):  # Async generator
    yield  # Update UI
    async for _ in other_gen():  # Delegate to other async generator
        yield _
```

### ❌ NEVER DO THIS

```python
time.sleep(1)  # ❌ Blocks event loop!
def handler(self):  # ❌ Not async
    return value  # ❌ Can't return value from async generator
yield from other_gen()  # ❌ Wrong syntax for async generators
```

---

## Troubleshooting

**Status messages not appearing?**
- Check: Using `await asyncio.sleep(1)` not `time.sleep(1)`
- Check: Task actually running (`asyncio.create_task()` called?)

**UI not updating?**
- Check: Using `yield` after state changes
- Check: Methods are `async def` not `def`

**JavaScript errors?**
- Check: `window.scrollOutputToBottom` defined (not just `function`)
- Check: Element ID is 'output-window'

**Timeout immediately?**
- Check: `command_polling` set to `True`
- Check: `max_polls` is reasonable (120 = 2 minutes)

---

## Quick Reference: Message Flow

```
1. User clicks → menu_scan_all_packages()
2. → start_command_task('scan_all_packages', {})
3. → command_start() returns {'status': 'running'}
4. → asyncio.create_task(simulate_long_scan_task())
5. → poll_command_status() starts (await asyncio.sleep(1) loop)
6. → simulate_long_scan_task() → put_status("message")
7. → command_status() → Queue.get() → returns message
8. → append_output(message) → yield → UI updates
9. → simulate_long_scan_task() → put_status("completed")
10. → poll_command_status() detects "completed" → breaks
11. → get_command_result() → command_result() → display
12. → show_spinner = False, command_running = False → yield
```

---

## Files Checklist

- [ ] Create `/home/gerry/vms/vms/commands.py` (new file)
- [ ] Modify `/home/gerry/vms/vms/vms.py` (add code to State class)
- [ ] Test with both menu items
- [ ] Verify no console errors

---

**Full details in:** `COMMAND_SEQUENCE_IMPLEMENTATION_PLAN.md`
