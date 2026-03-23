# Command Sequence Implementation Plan

## Overview
Implement a 3-command sequence pattern for executing long-running tasks in the VMS Reflex application with real-time status updates.

## Objectives
1. Create a backend command execution system supporting synchronous task execution
2. Implement queue-based status messaging between backend and frontend
3. Provide real-time UI updates with polling mechanism
4. Test with two scenarios: long-running task (1+ minute) and short task (< 5 seconds)

---

## Architecture

### 3-Command Sequence Pattern

```
┌─────────────┐        ┌─────────────┐        ┌─────────────┐
│  Frontend   │        │   Backend   │        │  Async Task │
└──────┬──────┘        └──────┬──────┘        └──────┬──────┘
       │                      │                       │
       │──command_start────→  │                       │
       │←─{status:running}──  │                       │
       │                      │───start_task───────→  │
       │                      │                       │
       │──command_status───→  │                       │
       │←─status_msg────────  │←──put_status()────┤
       │                      │                       │
       │──command_status───→  │                       │
       │←─status_msg────────  │←──put_status()────┤
       │                      │                       │
       │   (polling every 1 second)                   │
       │                      │                       │
       │──command_status───→  │                       │
       │←─"completed"───────  │←──put_status()────┤
       │                      │                       │
       │──command_result───→  │                       │
       │←─{result}──────────  │                       │
       │                      │                       │
```

### Key Components

1. **commands.py** - Backend command execution module
   - `command_start(name, params)` - Initiates task execution
   - `command_status()` - Returns status messages from Queue
   - `command_result()` - Returns final task result
   - `put_status(message)` - Task puts status messages in Queue
   - Global Queue for status messages
   - Global dict for storing task results

2. **vms.py State Methods** - Frontend async generators
   - `start_command_task()` - Initiates command and starts polling
   - `poll_command_status()` - Polls for status updates every 1 second
   - `get_command_result()` - Retrieves final result
   - `menu_scan_all_packages()` - Triggers long-running simulation
   - `menu_scan_single_package()` - Triggers short simulation

3. **Async Task Simulations**
   - `simulate_long_scan_task()` - 1+ minute task with database reads
   - `simulate_short_scan_task()` - Quick task returning immediate result

---

## Implementation Details

### 1. commands.py Module

```python
import asyncio
from queue import Queue
from typing import Dict, Any

# Global state for command execution
_status_queue = Queue()
_task_result = {}
_task_running = False

def command_start(command_name: str, params: Dict[str, Any]) -> Dict[str, Any]:
    """
    Start a command execution.

    Returns:
        {'status': 'running'} - Task started successfully
        {'status': 'failed', 'error': 'message'} - Invalid command or parameters
        {'status': 'completed', 'result': {...}} - Task completed immediately
    """
    global _task_running, _task_result

    # Clear previous state
    while not _status_queue.empty():
        _status_queue.get()
    _task_result = {}

    if command_name == 'scan_all_packages':
        # Long-running task
        _task_running = True
        asyncio.create_task(simulate_long_scan_task())
        return {'status': 'running'}

    elif command_name == 'scan_single_package':
        # Short task - returns immediately
        _task_running = True
        asyncio.create_task(simulate_short_scan_task())
        return {'status': 'running'}

    else:
        return {'status': 'failed', 'error': f'Unknown command: {command_name}'}

def command_status() -> str:
    """
    Poll for status messages from running task.

    Returns:
        '' - No status available
        'status message\n' - Status update for display
        'completed' or 'failed' - Task finished
    """
    if _status_queue.empty():
        return ''
    return _status_queue.get()

def command_result() -> Dict[str, Any]:
    """
    Get final result from completed task.

    Returns:
        Dict with task-specific result data
    """
    global _task_running
    _task_running = False
    return _task_result.copy()

def put_status(message: str):
    """
    Task puts status message in queue for frontend polling.
    Automatically adds trailing newline if not present.
    """
    if not message.endswith('\n'):
        message += '\n'
    _status_queue.put(message)

async def simulate_long_scan_task():
    """
    Simulate long-running task: Scan all packages (1+ minute).
    Reads from database, random delays, frequent status updates.
    """
    global _task_result

    try:
        put_status("Starting scan of all packages...")
        await asyncio.sleep(1)

        # Import database functions
        from .db import get_active_packages, project_engine

        put_status("Reading active packages from database...")
        await asyncio.sleep(2)

        # Get active packages
        packages = get_active_packages(engine=project_engine)
        total_packages = len(packages)

        put_status(f"Found {total_packages} active packages with CVEs")
        await asyncio.sleep(1)

        # Simulate processing each package
        import random
        total_cves = 0

        for i, pkg in enumerate(packages, 1):
            pkgname = pkg['pkgname']
            cve_count = pkg.get('cve_count', 0)
            total_cves += cve_count

            # Status update every package
            put_status(f"[{i}/{total_packages}] {pkgname} - {cve_count} CVEs")

            # Random delay between 0.5-2 seconds
            delay = random.uniform(0.5, 2.0)
            await asyncio.sleep(delay)

            # Break after 1 minute to avoid excessive runtime
            if i >= 30:  # Process at least 30 packages
                break

        # Completion
        put_status("Scan completed successfully")
        _task_result = {
            'status': 'success',
            'packages_scanned': min(total_packages, 30),
            'total_cves': total_cves
        }
        put_status("completed")

    except Exception as e:
        put_status(f"Error during scan: {str(e)}")
        _task_result = {'status': 'error', 'error': str(e)}
        put_status("failed")

async def simulate_short_scan_task():
    """
    Simulate short task: Quick package count (< 5 seconds).
    """
    global _task_result

    try:
        put_status("Performing quick package count...")
        await asyncio.sleep(1)

        from .db import get_active_packages, project_engine

        packages = get_active_packages(engine=project_engine)
        total_packages = len(packages)

        await asyncio.sleep(1)

        _task_result = {
            'status': 'success',
            'total_packages': total_packages
        }
        put_status("completed")

    except Exception as e:
        _task_result = {'status': 'error', 'error': str(e)}
        put_status("failed")
```

### 2. State Variables (vms.py)

Add to `State` class:

```python
class State(rx.State):
    # ... existing variables ...

    # Command execution state
    command_running: bool = False
    command_polling: bool = False
    poll_count: int = 0
    max_polls: int = 120  # 2-minute timeout (120 seconds × 1 second interval)
    show_spinner: bool = False
```

### 3. State Methods (vms.py)

```python
async def start_command_task(self, command_name: str, params: Dict[str, Any]):
    """
    Start a command and begin polling for status.
    Uses async generator pattern for real-time UI updates.
    """
    from .commands import command_start

    # Clear output
    self.output_text = ""
    yield

    # Start command
    result = command_start(command_name, params)

    if result['status'] == 'failed':
        # Command failed to start
        self.append_output(f"✗ Command failed: {result.get('error', 'Unknown error')}\n")
        return

    elif result['status'] == 'completed':
        # Command completed immediately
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

    # Start polling
    async for _ in self.poll_command_status():
        yield _

    # Get final result
    async for _ in self.get_command_result():
        yield _

async def poll_command_status(self):
    """
    Poll for status messages from running command.
    Uses non-blocking async sleep to allow task execution.
    """
    from .commands import command_status

    while self.command_polling and self.poll_count < self.max_polls:
        await asyncio.sleep(1)  # Non-blocking sleep

        status = command_status()

        if status:
            # Check for completion/failure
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
                # Auto-scroll output window
                yield rx.call_script("scrollOutputToBottom()")

        self.poll_count += 1
        yield

    # Check for timeout
    if self.poll_count >= self.max_polls:
        self.command_polling = False
        self.append_output("*** TIMEOUT: Task did not complete within 2 minutes ***\n")
        self.show_spinner = False
        self.command_running = False
        yield

async def get_command_result(self):
    """
    Retrieve final result from completed command.
    """
    from .commands import command_result

    result = command_result()

    if result:
        if result.get('status') == 'success':
            # Display result details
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

async def menu_scan_all_packages(self):
    """Handle Scan all Packages menu click - long-running simulation."""
    async for _ in self.start_command_task('scan_all_packages', {}):
        yield _

async def menu_scan_single_package(self):
    """Handle Scan single Package menu click - short simulation."""
    async for _ in self.start_command_task('scan_single_package', {}):
        yield _
```

### 4. UI Updates

Add spinner component next to project name in home page:

```python
# In home page layout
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

Ensure output window has auto-scroll JavaScript:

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

Disable menu items during command execution:

```python
rx.menu.item(
    "Scan all Packages",
    on_click=State.menu_scan_all_packages,
    disabled=State.command_running
)
```

---

## Testing Plan

### Test 1: Long-Running Task (Scan all Packages)

**Steps:**
1. Start application: `reflex run`
2. Login and select a project
3. Click "Scan all Packages" from navigation menu

**Expected Behavior:**
- ✅ All menu items disable immediately
- ✅ Spinner appears next to project name
- ✅ Output window shows: `=== STARTING: scan_all_packages ===`
- ✅ After ~1s: "Starting scan of all packages..."
- ✅ After ~3s: "Reading active packages from database..."
- ✅ After ~5s: "Found X active packages with CVEs"
- ✅ Status updates appear one at a time with random delays
- ✅ Output window auto-scrolls to show latest message
- ✅ After processing 30+ packages: "Scan completed successfully"
- ✅ Final output: "=== TASK COMPLETED ===" with result details
- ✅ Spinner disappears
- ✅ Menu items re-enable
- ✅ Total execution time: 1-2 minutes

### Test 2: Short Task (Scan single Package)

**Steps:**
1. Click "Scan single Package" from navigation menu

**Expected Behavior:**
- ✅ Menu items disable immediately
- ✅ Spinner appears
- ✅ Output shows: `=== STARTING: scan_single_package ===`
- ✅ After ~1s: "Performing quick package count..."
- ✅ After ~2s: "=== TASK COMPLETED ==="
- ✅ Result shows: "total_packages: X"
- ✅ Spinner disappears
- ✅ Menu items re-enable
- ✅ Total execution time: < 5 seconds

### Test 3: Timeout Scenario

**Approach:**
Modify simulate_long_scan_task to sleep longer than 2 minutes:

```python
async def simulate_long_scan_task():
    put_status("Starting...")
    await asyncio.sleep(150)  # 2.5 minutes
    put_status("This should never appear")
```

**Expected Behavior:**
- ✅ After 2 minutes (120 polls): Timeout message appears
- ✅ UI re-enables
- ✅ Spinner disappears

### Test 4: Multiple Sequential Tasks

**Steps:**
1. Run "Scan single Package"
2. Wait for completion
3. Immediately run "Scan all Packages"
4. Wait for completion
5. Run "Scan single Package" again

**Expected Behavior:**
- ✅ Each task runs independently
- ✅ No state pollution between tasks
- ✅ Output window clears for each new task
- ✅ All UI state resets properly

### Test 5: Browser Console Check

**Validation:**
- ✅ No JavaScript errors in console
- ✅ scrollOutputToBottom function defined globally
- ✅ No React warnings or errors
- ✅ WebSocket connection stable

---

## Implementation Order

1. ✅ Create commands.py module with basic structure
2. ✅ Implement Queue-based messaging system
3. ✅ Add simulate_long_scan_task() with database reads
4. ✅ Add simulate_short_scan_task()
5. ✅ Add State variables for command execution
6. ✅ Implement start_command_task() async generator
7. ✅ Implement poll_command_status() async generator
8. ✅ Implement get_command_result() async generator
9. ✅ Update menu_scan_all_packages()
10. ✅ Update menu_scan_single_package()
11. ✅ Add spinner to UI
12. ✅ Add disabled state to menu items
13. ✅ Test all scenarios
14. ✅ Document results

---

## Key Design Decisions

### Why Queue Instead of Direct State?
- Messages accumulate between poll intervals
- FIFO order preserved
- No messages lost
- Simple thread-safe communication

### Why Async Generators?
- Non-blocking sleep with `await asyncio.sleep(1)`
- Real-time UI updates with `yield`
- Event loop remains free for async tasks
- Clean integration with Reflex

### Why 1-Second Poll Interval?
- Balance between responsiveness and overhead
- Matches user expectation for "real-time"
- Allows async task sufficient execution time
- Low server load

### Why 2-Minute Timeout?
- Prevents infinite loops if backend crashes
- Long enough for legitimate operations
- User feedback if something goes wrong
- Configurable via `max_polls` variable

---

## Files to Create/Modify

### New Files
- `vms/commands.py` - Command execution system

### Modified Files
- `vms/vms.py` - State methods, UI updates
  - Add State variables (command_running, etc.)
  - Add async generator methods
  - Update menu handlers
  - Add spinner to UI
  - Add disabled state to menu items

### No Changes Needed
- `vms/db.py` - Already has get_active_packages()
- Assets/templates - Using existing structure

---

## Success Criteria

✅ Long-running task shows real-time status updates
✅ Short task completes quickly with result
✅ UI disables/enables properly
✅ Spinner shows during execution
✅ Output window auto-scrolls
✅ Timeout handling works
✅ No JavaScript errors
✅ Tasks run synchronously (one at a time)
✅ Database reads work correctly
✅ Status messages display properly
✅ Code follows async generator pattern from ASYNC_GENERATOR_FIX.md

---

## References

- `/home/gerry/vms/vms/context/command_sequence.txt` - Requirements spec
- `/home/gerry/vms/vms/context/ASYNC_GENERATOR_FIX.md` - Async pattern guidance
- `/home/gerry/vms/vms/context/COMPLETE_FIX_SUMMARY.md` - Implementation patterns
- `/home/gerry/vms/vms/context/database_context.txt` - Database schema

---

## Risk Mitigation

### Database Connection Issues
- Wrap database calls in try/except
- Return error status if connection fails
- Display user-friendly error messages

### Event Loop Blocking
- Use `await asyncio.sleep()` (never `time.sleep()`)
- Keep async tasks independent
- Monitor CPU usage during testing

### Queue Memory Buildup
- Clear Queue at start of each task
- Consume messages promptly during polling
- Limit status message frequency if needed

### UI State Desync
- Always yield after state changes
- Reset all state variables properly
- Test rapid sequential task execution

---

## Post-Implementation

### Documentation
- Update this plan with actual results
- Document any deviations from plan
- Create troubleshooting guide if needed

### Future Enhancements
- Add progress bar component
- Support concurrent tasks with task IDs
- Add task cancellation feature
- Implement task history/logging
- Add real scanning functionality
