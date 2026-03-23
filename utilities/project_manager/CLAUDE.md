# Project Manager — VMS Utilities

CLI utilities for managing VMS (Vulnerability Management System) projects backed by PostgreSQL.

## Overview

This directory contains Python scripts for installing, managing, querying, and uninstalling VMS projects. Each project has its own PostgreSQL database (e.g., `exp2db`, `titandb`) registered in a central `admindb`. Projects are created from CycloneDX SBOM tar archives.

## Key Scripts

- `vms_proj_install.py` — Install a new project from a CycloneDX SBOM tar archive
- `vms_proj_manage.py` — Manage installed projects (e.g., delete CVEs/NVD responses)
- `uninstall_project.py` — Remove a project (database, files, admindb record)
- `test_proj_db.py` — Interactive SQL SELECT tool for project databases
- `list_projects.py` — List all installed projects
- `compare_project_packages.py` — Diff packages between two project databases
- `dump_components_to_csv.py` — Export SBOM components to CSV
- `sbom_browser.py` — Interactive CLI browser for CycloneDX v1.6 SBOMs
- `visualize_dependencies.py` / `visualize_dependency_tree.py` — Generate HTML dependency visualizations
- `openwrt_version_normalizer.py` — Normalize OpenWRT package versions

## Database

- PostgreSQL on localhost, user `ositech`
- `admindb` — Central registry with `users` and `projects` tables
- Per-project databases — Each contains `packages`, `cves`, and `group_packages` tables
- Schema details in `database_schema.txt`

## Directory Layout

- `lib/` — Frontend assets (vis.js, tom-select, bindings)
- Project data lives at `../../vms/projects/` (resolved from script dir)
- Project assets at `../../vms/assets/projects/`

## Dependencies

- Python 3 with `psycopg`, `tabulate`, `argparse`
- PostgreSQL running locally
- Scripts check that Reflex (the web app server) is not running before performing DB operations

## Conventions

- All scripts use `DB_URL_ROOT = "postgresql://ositech:Ositech430@localhost/"` as the connection base
- Project aliases map to filesystem directories with spaces replaced by underscores
- Scripts are standalone CLI tools; run with `python3 <script>.py` or `./script.py`
