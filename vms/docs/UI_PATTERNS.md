# VMS UI Patterns (Reflex)

**Last Updated:** 2025-12-22

## Reflex State Management

### State Variables

Reactive variables - UI automatically updates when they change:

```python
class State(rx.State):
    # Simple reactive variables
    login_input: str = ""
    selected_package: str = ""

    # Computed variables (automatically recalculate)
    @rx.var
    def filtered_cves(self) -> List[Dict]:
        return [cve for cve in self.cve_data if cve['state'] == 'Filtered']
```

### Event Handlers

State methods that respond to UI events:

```python
def handle_login(self):
    # Called when login form submitted
    # Can return navigation: return rx.redirect('/home')

async def start_scan(self):
    # Async handlers for long-running operations
    # Must yield to update UI during execution
    self.append_output("Starting...\n")
    yield
    # ... async work ...
    yield
```

**CRITICAL**: Async handlers must `yield` to update UI.

---

## Common UI Patterns

### Navigation Menu with Expansion

```python
# State variables
admin_expanded: bool = False

# Handler
def toggle_admin(self):
    self.admin_expanded = not self.admin_expanded

# UI
rx.vstack(
    rx.hstack(
        rx.text("Admin", flex="1"),
        rx.cond(State.admin_expanded, rx.text("v"), rx.text(">")),
        on_click=State.toggle_admin,
    ),
    rx.cond(
        State.admin_expanded,
        rx.vstack(
            rx.text("Manage Users", on_click=State.menu_manage_users),
            rx.text("Clear Scan History", on_click=State.menu_clear_scan_history),
        ),
    ),
)
```

### Form with Autocomplete

```python
rx.form(
    rx.vstack(
        rx.input(
            placeholder="Enter User ID",
            value=State.login_input,
            on_change=State.set_login_input,
            autocomplete="username",  # Enable browser autocomplete
            name="username",
            type="text",
            auto_focus=True,
        ),
        rx.button("Login", type="submit"),
    ),
    on_submit=State.handle_login,
)
```

### Draggable Modal Dialog

```python
rx.box(
    rx.vstack(
        # Header with drag handle
        rx.box(
            rx.heading("Title", text_align="center"),
            id="modal-drag-handle",
            cursor="move",
        ),
        # Modal content
        ...
    ),
    id="modal-content",
    position="fixed",
    top="30%",
    left="50%",
    transform="translate(-50%, -30%)",
    on_mount=rx.call_script("""
        // Drag functionality JavaScript
        const modal = document.getElementById('modal-content');
        const handle = document.getElementById('modal-drag-handle');
        // ... drag event listeners ...
    """),
)
```

### Keyboard Navigation with Hidden Input

**Problem**: Reflex components don't support `on_key_down` events.

**Solution**: Use hidden focused input + visual list:

```python
# State
highlighted_index: int = 0

async def handle_keydown(self, key: str):
    if key == "ArrowDown":
        if self.highlighted_index < len(self.items) - 1:
            self.highlighted_index += 1
    elif key == "ArrowUp":
        if self.highlighted_index > 0:
            self.highlighted_index -= 1
    elif key == "Enter":
        result = self.select_item(self.highlighted_index)
        if result:
            yield result

# UI
rx.vstack(
    # Hidden input for keyboard capture
    rx.input(
        on_key_down=State.handle_keydown,
        position="absolute",
        opacity="0",
        width="1px",
        height="1px",
        auto_focus=True,
        read_only=True,
    ),
    # Visual list with highlighting
    rx.foreach(
        State.items,
        lambda item, index: rx.box(
            rx.text(item),
            background=rx.cond(
                State.highlighted_index == index,
                "#e3f2fd",
                "transparent"
            ),
            on_click=lambda: State.select_item(index),
        ),
    ),
)
```

---

## Navigation Patterns

### Return redirect from handler

```python
def handle_login(self):
    if self.authenticate_user():
        return rx.redirect('/home')
```

### Programmatic navigation

```python
async def menu_triage_cves(self):
    self.load_triage_page()
    yield rx.redirect('/triage')
```

---

## Critical UI Rules

### 1. Always Yield in Async Handlers

**DON'T:**
```python
async def long_running_handler(self):
    self.status = "Starting..."
    # UI won't update until end
    await long_task()
    self.status = "Done"
```

**DO:**
```python
async def long_running_handler(self):
    self.status = "Starting..."
    yield  # Force UI update
    await long_task()
    self.status = "Done"
    yield  # Force UI update
```

**Why**: Reflex only updates UI when handler yields or returns.

### 2. Use Conditional Rendering

```python
rx.cond(
    State.is_admin,
    rx.button("Admin Panel"),  # Shown if True
    rx.text("Access Denied")   # Shown if False
)
```

### 3. Dynamic Lists with rx.foreach

```python
rx.foreach(
    State.items,
    lambda item: rx.text(item)
)
```
