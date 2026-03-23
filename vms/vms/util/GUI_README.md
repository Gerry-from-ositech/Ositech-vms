# Linux CVE Triage GUI

A graphical user interface for triaging Linux CVEs with project selection and interactive navigation.

## Features

- **Project Selection**: Select from available projects in the database
- **Interactive Navigation**: Navigate through CVEs with Next, Previous, Go to, and Find
- **Dual Output Model**:
  - **Console**: Detailed CVE data in JSON format for examination
  - **GUI Window**: Triage workflow, results, and status messages
- **Accumulating Display**: Triage results accumulate in the GUI as you work, with automatic scrolling
- **Auto-Triage**: Automatic component matching with results shown in GUI
- **Database Updates**: Update CVE status with confirmation dialogs
- **Scan Statistics**: View detailed scan history and statistics
- **Configuration Editor**: Modify display profiles and settings interactively

## Usage

### Launch the GUI

From the project root directory:

```bash
# Using the launcher script
./triage_linux_gui.sh

# Or directly with Python
python -m vms.util.runLinuxTriageGUI
```

### Understanding the Dual Output Model

The GUI uses a split output model for better workflow visibility:

**Console (Terminal) Output**:
- Detailed CVE data in JSON format
- Full field information as configured in triage_config.py
- Useful for:
  - Detailed examination of CVE fields
  - Copy/paste of specific data
  - Piping to other tools or logging
  - Reference while working in the GUI

**GUI Text Window**:
- Triage workflow and status messages
- Displays a running log of:
  - `[Position] Loading CVE-ID...` when navigating to a CVE
  - `Running auto-triage...` during automatic checks
  - `Triage Result: ...` showing component matches or "No match found"
  - `--- Manual Triage: CVE-ID ---` when you click Triage & Update
  - `SUCCESS: CVE-ID marked as Filtered` after database updates
  - Error messages if operations fail
- Accumulates as you work, auto-scrolls to show latest
- Use "Clear Display" to reset the log

This separation allows you to monitor the triage workflow in the GUI while examining detailed CVE data in the console.

### Workflow

1. **Project Selection (Page 1)**
   - On startup, the GUI displays a list of all projects from the database
   - Select a project from the list
   - Double-click or click "Continue" to proceed

2. **Main Triage Interface (Page 2)**
   - **Navigation Panel (Left)**:
     - `Next CVE`: Move to the next CVE in the list
     - `Previous CVE`: Move to the previous CVE
     - `Go to...`: Jump to a specific position (1-N)
     - `Find CVE`: Search for a CVE by ID
     - `Triage & Update`: Run triage and optionally update database
     - `List All CVEs`: View all CVEs in a scrollable list
     - `Show Statistics`: Display scan history statistics
     - `Settings...`: Open configuration dialog
     - `Clear Display`: Clear all accumulated text from the display

   - **CVE Display (Right)**:
     - Shows triage workflow and results (accumulates as you work)
     - Dark theme background for reduced eye strain
     - Auto-scrolls to show new content when data is appended
     - Displays:
       - CVE loading status
       - Auto-triage progress and results
       - Manual triage operations and outcomes
       - Database update confirmations
       - Error messages
     - Use "Clear Display" button to clear accumulated text

   - **Console Output**:
     - Detailed CVE data is printed to the console (terminal)
     - Full JSON formatted CVE information with all fields
     - Useful for detailed examination or piping to other tools

   - **Status Bar (Bottom)**:
     - Shows current position and CVE ID

### Configuration Dialog

The Settings dialog allows you to customize the display:

- **Display Profiles**: Choose from predefined field sets
  - Full: All CVE fields
  - Summary: Basic info + newest metrics
  - Clean: Recommended view (default)
  - Metrics Only: Focus on CVSS scores
  - Minimal: ID, status, description
  - References: With patch links

- **Display Options**:
  - Width: Number of characters for text wrapping (60-200)
  - Depth: Nesting depth for JSON display (None = unlimited)

- **Other Settings**:
  - Show position in unfixed list
  - Auto-uppercase CVE IDs in search

- **Buttons**:
  - `Apply`: Update display in current session (temporary)
  - `Save to File`: Save profile selection to triage_config.py (persistent)
  - `Cancel`: Close without changes

## Architecture

### File Structure

```
vms/util/
├── runLinuxTriageGUI.py       # GUI entry point
├── gui/
│   ├── __init__.py            # Package exports
│   ├── main_window.py         # LinuxTriageGUI main window
│   ├── project_selection.py   # ProjectSelectionFrame (Page 1)
│   ├── main_triage.py         # MainTriageFrame (Page 2)
│   └── config_dialog.py       # ConfigDialog for settings
```

### Design Principles

1. **Zero Business Logic Changes**: The GUI wraps the existing `LinuxTriageSession` class without modification
2. **Reuses Existing Components**: All triage logic, database queries, and filtering come from existing modules
3. **Frame Switching**: Single window with two frames that switch using tkraise()
4. **Async Integration**: ThreadPoolExecutor handles async triage operations
5. **Confirmation Required**: All database updates require user confirmation (same as CLI)

### Key Classes

- **`LinuxTriageGUI`**: Main window (inherits from tk.Tk)
  - Manages frame switching
  - Handles session initialization
  - Coordinates project selection → triage workflow

- **`ProjectSelectionFrame`**: Page 1 (project selection)
  - Queries database for project list
  - Handles project selection
  - Derives project path and database name
  - Initializes session via controller

- **`MainTriageFrame`**: Page 2 (main triage interface)
  - Navigation controls
  - CVE display with dark theme
  - Auto-triage integration
  - Dialog management

- **`ConfigDialog`**: Configuration editor
  - Profile selection
  - Display options
  - Persistent settings (saves to triage_config.py)

## Database Integration

### Project Selection
```python
select_args = {
    'table': 'projects',
    'cols': 'alias, name, dbname',
    'sortby': 'alias ASC'
}
results = select_from_db(select_args, engine=admin_engine)
```

### Session Initialization
```python
# Set project configuration
projConfig.proj_file_path = project_path

# Set project database
set_project_db(dbname)

# Create session (imports TriageLinux with correct path)
session = LinuxTriageSession(project_path=project_path)
```

## Dependencies

- Python 3.x
- tkinter (usually included with Python)
- All existing VMS dependencies (sqlalchemy, aiohttp, etc.)

## Comparison with CLI

| Feature | CLI | GUI |
|---------|-----|-----|
| Project Selection | Command-line argument | Interactive list |
| Navigation | Menu numbers | Buttons + dialogs |
| CVE Display | Terminal output | Console (terminal) |
| Triage Results | Terminal output | GUI text window |
| Auto-Triage | Manual trigger | Automatic + manual |
| Configuration | Edit file manually | Interactive dialog |
| Theme | Terminal theme | Dark theme (text area) |
| DB Updates | Confirmation prompt | Confirmation dialog |
| Workflow Log | None | Accumulating in GUI |

## Troubleshooting

### Import Errors
If you get import errors when launching:
```bash
# Verify tkinter is installed
python -c "import tkinter; print('OK')"

# Check module imports
python -c "from vms.util.gui import LinuxTriageGUI; print('OK')"
```

### Display Issues
- If text is too small/large, adjust in Settings dialog
- If CVE data is truncated, increase Width in settings
- If nested structures are cut off, increase Depth or set to None

### Database Connection
- Ensure database is accessible
- Check that project exists in projects table
- Verify database credentials in configuration

## Future Enhancements

Potential improvements:
- Keyboard shortcuts for navigation
- Syntax highlighting for JSON display
- Bulk triage operations
- Export functionality
- Search filters
- History navigation (back/forward)
- Split pane resizing
- Custom themes

## Related Documentation

- `runLinuxTriage_README.md` - CLI version documentation
- `TRIAGE_SETUP.md` - Initial setup and configuration
- `TRIAGE_INTEGRATION.md` - Integration with VMS system
- `triage_config.py` - Configuration file format
