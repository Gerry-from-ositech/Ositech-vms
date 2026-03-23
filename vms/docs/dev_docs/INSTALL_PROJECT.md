# Installing a New Project

When adding a new project to VMS, follow these steps:

## 1. Create Project Directories

```bash
# Create project data directory (for runtime files)
mkdir -p projects/{project_name}

# Create static assets directory (for HTML dependencies)
mkdir -p assets/projects/{project_name}/depends
```

## 2. Install Static Dependency Graph

Copy the dependency graph HTML and supporting files:

```bash
# Copy dependency graph HTML
cp /path/to/dependency_graph.html assets/projects/{project_name}/depends/

# Copy supporting libraries (JS, CSS, etc.)
cp -r /path/to/lib assets/projects/{project_name}/depends/
```

**Important:** The dependency graph file must be named `dependency_graph.html`

## 3. Directory Structure

After installation, the structure should look like:

```
vms/
├── assets/
│   └── projects/
│       └── {project_name}/
│           └── depends/
│               ├── dependency_graph.html  # Main HTML file
│               └── lib/                   # Supporting libraries
│                   ├── bindings/
│                   ├── tom-select/
│                   └── vis-9.1.2/
│
└── projects/
    └── {project_name}/
        ├── scan_history.json
        ├── current_scan_time
        ├── linux_components.json
        ├── nvd_response/
        └── scan.log
```

## 4. Reflex Behavior

- **Static files** (dependency graphs): Reflex copies from `assets/` to `.web/public/` at startup
- **Dynamic files** (reports): Written directly to `.web/public/projects/{project}/reports/` at runtime
- **URL pattern**: Static files served at `/projects/{project_name}/depends/dependency_graph.html`

## 5. Restart Reflex

After installing static files, restart Reflex to copy them to `.web/public/`:

```bash
reflex run
```

## Example: Installing Explorer_II Project

```bash
# Create directories
mkdir -p projects/Explorer_II
mkdir -p assets/projects/Explorer_II/depends

# Copy dependency graph files
cp ~/Explorer_II/dependency_graph.html assets/projects/Explorer_II/depends/
cp -r ~/Explorer_II/lib assets/projects/Explorer_II/depends/

# Restart Reflex
reflex run
```

The dependency graph will now be accessible via the "Show dependencies" menu item.
