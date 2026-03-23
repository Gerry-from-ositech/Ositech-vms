# VMS HTML File Management

This document describes how VMS manages and serves HTML files in the browser.

## Overview

VMS handles two types of HTML files:
- **Static HTML**: Installed once during project setup (dependency graphs)
- **Dynamic HTML**: Generated at runtime (vulnerability reports)

Both types are served through Reflex's `.web/public/` directory without triggering hot reloads.

---

## Static HTML Files

### Use Case
Dependency graph visualizations that don't change after project installation.

### File Locations
```
Source:  assets/projects/{project}/depends/dependency_graph.html
         assets/projects/{project}/depends/lib/...

Served:  .web/public/projects/{project}/depends/dependency_graph.html
         .web/public/projects/{project}/depends/lib/...

URL:     http://localhost:3000/projects/{project}/depends/dependency_graph.html
```

### How It Works
1. **Installation**: Copy files to `assets/projects/{project}/depends/`
2. **Startup**: Reflex automatically copies from `assets/` to `.web/public/`
3. **Runtime**: Menu → "Show dependencies" → Opens in new browser tab

### Implementation
```python
def menu_show_dependencies(self):
    project_name = self.project_dir.rstrip('/').split('/')[-1]
    depends_url = f"/projects/{project_name}/depends/dependency_graph.html"
    yield rx.call_script(f"window.open('{depends_url}', '_blank')")
```

**Location**: `vms/vms.py:441-471`

---

## Dynamic HTML Files

### Use Case
Vulnerability reports generated from database scans.

### File Locations
```
Generated: .web/public/projects/{project}/reports/vulnReport_{timestamp}.html

URL:       http://localhost:3000/projects/{project}/reports/vulnReport_{timestamp}.html
```

### How It Works
1. **Generation**: User clicks "Create full report"
2. **Write**: HTML written directly to `.web/public/projects/{project}/reports/`
3. **Cleanup**: Automatically keeps only 2 most recent reports
4. **Display**: Opens in new browser tab after 100ms delay

### Implementation
```python
# Write directly to .web/public (avoids hot reload)
web_reports_dir = f".web/public/projects/{proj_name}/reports"
fileName = f"{web_reports_dir}/vulnReport_{timestamp}.html"

# Cleanup - keep only 2 most recent
all_reports = glob.glob(f"{web_reports_dir}/vulnReport_*.html")
if len(all_reports) > 2:
    all_reports.sort(key=os.path.getmtime, reverse=True)
    for old_report in all_reports[2:]:
        os.remove(old_report)
```

**Location**: `vms/make_report_html.py:161-312`

---

## Key Design Decisions

### Why Write to `.web/public/` Directly?

**Problem**: Reflex only copies files from `assets/` to `.web/public/` at startup, not during runtime.

**Solution**:
- **Static files**: Use `assets/` → Copied at startup
- **Dynamic files**: Write directly to `.web/public/` → Available immediately

### Why No Hot Reload?

Writing to `.web/public/` doesn't trigger Reflex's file watcher, avoiding the hot reload storm that would occur if writing to `assets/`.

### Why 100ms Delay?

Small delay ensures:
1. File write operation completes
2. Browser has stable state
3. URL is ready to load

---

## File Structure

```
vms/
├── assets/
│   ├── projects/
│   │   └── {project}/
│   │       └── depends/              # Static dependency graphs
│   │           ├── dependency_graph.html
│   │           └── lib/
│   │               ├── bindings/
│   │               ├── tom-select/
│   │               └── vis-9.1.2/
│   └── [favicon, logos, etc.]        # Other static assets
│
├── projects/
│   └── {project}/                    # Project data files
│       ├── scan_history.json
│       ├── current_scan_time
│       ├── linux_components.json
│       └── scan.log
│
└── .web/public/                      # Served by Reflex
    └── projects/
        └── {project}/
            ├── depends/              # Static (copied at startup)
            │   ├── dependency_graph.html
            │   └── lib/
            └── reports/              # Dynamic (written at runtime)
                ├── vulnReport_2025_12_15_06-20_PM.html
                └── vulnReport_2025_12_15_06-19_PM.html
```

---

## Usage Examples

### View Dependency Graph
1. Select project and navigate to home page
2. Click "Show dependencies" in navigation menu
3. Dependency graph opens in new browser tab
4. File served from: `/projects/{project}/depends/dependency_graph.html`

### Generate Vulnerability Report
1. Select project and navigate to home page
2. Click "Create full report" in navigation menu
3. Wait for "✓ Successfully created HTML report" message
4. Report opens in new browser tab after 100ms
5. File served from: `/projects/{project}/reports/vulnReport_{timestamp}.html`
6. Only 2 most recent reports are retained

---

## Adding New Projects

See `INSTALL_PROJECT.md` for detailed instructions on:
- Creating directory structure
- Installing dependency graph files
- Restarting Reflex to copy static files

---

## Troubleshooting

### Dependency Graph Shows 404
- **Check**: File exists at `assets/projects/{project}/depends/dependency_graph.html`
- **Fix**: Restart Reflex to copy from `assets/` to `.web/public/`

### Report Shows 404
- **Check**: File exists at `.web/public/projects/{project}/reports/vulnReport_*.html`
- **Fix**: Regenerate report by clicking "Create full report"

### Old Reports Accumulating
- **Expected**: Only 2 most recent reports are kept
- **Check**: Cleanup runs automatically after each report generation
- **Manual**: Delete files from `.web/public/projects/{project}/reports/`

---

## Related Files

- `vms/make_report_html.py` - Generates vulnerability reports
- `vms/vms.py:441-471` - Show dependencies handler
- `vms/vms.py:488-542` - Create report handler
- `vms/.env` - Configuration documentation
- `INSTALL_PROJECT.md` - Project installation guide
