# VMS Command Execution System

**Last Updated:** 2025-12-22

## Overview

Long-running tasks (CVE scans) use async execution with Queue-based status communication. This allows background processing without blocking the UI.

---

## Command Flow

```
UI (State)          Commands Module         Background Task
    │                     │                        │
    ├─ start_command() ──>│                        │
    │                     ├─ create_task() ───────>│
    │<─ {'status':'running'}                       │
    │                     │                        │
    ├─ poll_status() ────>│                        │
    │                     ├─ get from Queue        │
    │<─ status message    │<───────── put_status() │
    │                     │                        │
    ├─ poll_status() ────>│                        │
    │<─ 'completed'       │<───────── put_status('completed')
    │                     │                        │
    ├─ get_result() ─────>│                        │
    │<─ result dict       │                        │
```

---

## Three-Command Pattern

### 1. Start Command

```python
command_start('scan_all_packages', {'pkgs': 'all'})
    → Returns {'status': 'running'}
    → Spawns async task in background
```

### 2. Poll for Status

```python
command_status()
    → Returns status messages from Queue
    → Returns 'completed' or 'failed' when done
```

Poll at 1-second intervals.

### 3. Get Final Result

```python
command_result()
    → Returns task result dict
```

---

## Backend Task Pattern

```python
async def run_cve_scan_task(params: Dict[str, Any]):
    global _task_result

    try:
        put_status("Starting CVE scan...")

        # Call scanner with status callback
        result = await scanner.scan_for_cves(params, put_status)

        if "Failed" in result:
            put_status(f"Scan failed: {result['Failed']}")
            _task_result = {'status': 'error', 'error': result['Failed']}
            put_status("failed")
        else:
            put_status(f"Scan completed: {result['new_cve_count']} new CVEs")
            _task_result = {'status': 'success', **result}
            put_status("completed")

    except Exception as e:
        put_status(f"Error: {str(e)}")
        _task_result = {'status': 'error', 'error': str(e)}
        put_status("failed")
```

---

## Frontend Polling Pattern

```python
async def start_command_task(self, command_name, params):
    from .commands import command_start, command_result

    # Start task
    result = command_start(command_name, params)
    if result['status'] != 'running':
        yield
        return

    # Start polling
    self.command_polling = True
    self.poll_count = 0
    async for _ in self.poll_command_status():
        yield _

    # Get final result
    result = command_result()
    self.append_output(f"Task completed: {result}\n")
```

---

## Keep-Alive Protocol

Backend sends "..." messages to indicate task is alive and reset timeout:

### Backend
```python
async def long_running_scan():
    for i in range(100):
        if i % 10 == 0:
            put_status("...")  # Keep-alive
        # Process item
        put_status(f"Processing item {i}")
```

### Frontend
```python
async def poll_command_status(self):
    while self.command_polling:
        status = command_status()
        if status.startswith('...'):
            # Keep-alive - reset timeout, don't display
            self.poll_count = 0
        elif status == 'completed':
            return
        else:
            # Regular message - display it
            self.append_output(status)
```

---

## Queue Draining for Real-Time Updates

**CRITICAL**: Always drain the queue before sleeping to prevent message delays.

### Correct Pattern

```python
async def poll_command_status(self):
    while self.command_polling:
        messages_processed = 0

        # Drain ALL available messages
        while True:
            status = command_status()
            if not status:
                break
            messages_processed += 1
            # Process status message

        # Only increment timeout counter if no messages
        if messages_processed == 0:
            self.poll_count += 1

        yield
        await asyncio.sleep(1)  # Sleep AFTER draining
```

**Why**: Without draining, if backend sends multiple messages quickly, frontend only processes one per second, causing delays.

### Wrong Pattern

```python
# DON'T DO THIS
async def poll_command_status(self):
    while self.command_polling:
        status = command_status()  # Only gets one message
        if status:
            self.append_output(status)
        await asyncio.sleep(1)  # Sleeps even if more messages available
```

---

## Adding New Commands

### 1. Define command in commands.py

```python
elif command_name == 'my_new_command':
    _task_running = True
    asyncio.create_task(run_my_task(params))
    return {'status': 'running'}
```

### 2. Implement task runner

```python
async def run_my_task(params: Dict[str, Any]):
    global _task_result
    try:
        put_status("Starting my task...")
        # ... async work ...
        result = {'data': 'foo'}
        _task_result = {'status': 'success', **result}
        put_status("completed")
    except Exception as e:
        _task_result = {'status': 'error', 'error': str(e)}
        put_status("failed")
```

### 3. Call from State

```python
async def menu_my_action(self):
    async for _ in self.start_command_task('my_new_command', {'param': 'value'}):
        yield _
```
