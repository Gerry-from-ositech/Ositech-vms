#!/usr/bin/env python3
"""VMS Project Installer — installs a new project from a CycloneDX SBOM tar archive."""

import argparse
import csv
import json
import shutil
import subprocess
import sys
import tarfile
from collections import defaultdict
from pathlib import Path

import psycopg
from tabulate import tabulate

from visualize_dependency_tree import load_dependencies, filter_dependencies, generate_html
from visualize_dependencies import load_dependencies as load_dep_graph, build_graph, create_visualization

DB_URL_ROOT = "postgresql://ositech:Ositech430@localhost/"
ADMIN_DATABASE_URL = f"{DB_URL_ROOT}admindb"
TMP_SBOM_DIR = Path("/tmp/SBOM")

SCRIPT_DIR = Path(__file__).parent
VMS_PROJECTS_DIR = (SCRIPT_DIR / "../../vms/projects").resolve()
VMS_ASSETS_DIR   = (SCRIPT_DIR / "../../vms/assets/projects").resolve()


def check_reflex_not_running():
    result = subprocess.run(["pgrep", "-f", "reflex"], capture_output=True)
    if result.returncode == 0:
        print("WARNING: Reflex is currently running. Please stop it before installing a project.")
        sys.exit(1)


def find_sbom_name_in_tar(tarfile_path: str) -> str:
    """Inspect tar contents for a *_SBOM.json file and return the project_name from it."""
    with tarfile.open(tarfile_path, "r:gz") as tar:
        names = tar.getnames()
    sbom_files = [n for n in names if n.endswith("_SBOM.json")]
    if not sbom_files:
        print("ERROR: No SBOM file (*_SBOM.json) found in tar archive. Installation aborted.")
        sys.exit(1)
    # e.g. "ExplorerII-OpenWRT21.02-Z8106_SBOM.json" → "ExplorerII-OpenWRT21.02-Z8106"
    basename = Path(sbom_files[0]).name
    project_name = basename[: -len("_SBOM.json")]
    return project_name


def get_project_list() -> list:
    """Return all rows from admindb.projects as a list of (dbname, name, alias)."""
    with psycopg.connect(ADMIN_DATABASE_URL) as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT dbname, name, alias FROM projects")
            return cur.fetchall()


def list_installed_projects(rows: list) -> None:
    data = [[row[2], row[0], row[1]] for row in rows]  # alias, dbname, name
    headers = ["Alias", "DBname", "Project Name"]
    print(tabulate(data, headers=headers, tablefmt="grid"))


def prompt_alias() -> str:
    alias = input("Enter Project Alias - a short form name for the project (or 'q' to abort): ").strip()
    if alias.lower() == "q" or not alias:
        print("Installation aborted.")
        sys.exit(0)
    return alias


def prompt_dbname() -> str:
    dbname = input("Enter project database name (or 'q' to abort): ").strip()
    if dbname.lower() == "q" or not dbname:
        print("Installation aborted.")
        sys.exit(0)
    return dbname


def extract_tar(tarfile_path: str):
    if TMP_SBOM_DIR.exists():
        shutil.rmtree(TMP_SBOM_DIR)
    TMP_SBOM_DIR.mkdir(parents=True)

    with tarfile.open(tarfile_path, "r:gz") as tar:
        tar.extractall(TMP_SBOM_DIR)

    extracted = list(TMP_SBOM_DIR.glob("**/*"))
    sbom_files = [f for f in extracted if "SBOM" in f.name]
    if not sbom_files:
        print("ERROR: No SBOM file found in tar archive.")
        sys.exit(1)

    print(f"Extracted to {TMP_SBOM_DIR}")
    for f in extracted:
        if f.is_file():
            print(f"  {f.relative_to(TMP_SBOM_DIR)}")
    print(f"SBOM file: {sbom_files[0].name}")


def _extract_license(comp: dict) -> str:
    """Extract license string from a CycloneDX component."""
    licenses = comp.get("licenses", [])
    parts = []
    for lic in licenses:
        if "expression" in lic:
            parts.append(lic["expression"])
        elif "license" in lic:
            obj = lic["license"]
            parts.append(obj.get("id") or obj.get("name", ""))
    return " AND ".join(parts) if parts else "unknown"


def _find_kernel_cpe(components: list) -> tuple:
    """Return (cpe, version) for the Linux kernel, constructing CPE from kernel component if needed."""
    for comp in components:
        cpe = comp.get("cpe", "")
        if "linux_kernel" in cpe.lower():
            return cpe, comp.get("version")
    for comp in components:
        if comp.get("name") == "kernel":
            version = comp.get("version", "")
            if version:
                base = version.split("-")[0]
                return f"cpe:2.3:o:linux:linux_kernel:{base}:*:*:*:*:*:*:*", version
    return "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*", None


def _extract_patched_cves(comp: dict) -> str:
    for prop in comp.get("properties", []):
        if prop.get("name") == "openwrt:patched_cves":
            return prop.get("value", "")
    return ""


def _get_primary(comps: list, is_kernel: bool = False) -> dict:
    """Select the primary component from a CPE group."""
    if is_kernel:
        for c in comps:
            if c.get("name") == "kernel":
                return c
        non_kmod = [c for c in comps if not c.get("name", "").startswith("kmod-")]
        if non_kmod:
            return sorted(non_kmod, key=lambda c: c.get("name", ""))[0]
    # Prefer explicit primary role
    for c in comps:
        props = {p["name"]: p["value"] for p in c.get("properties", [])}
        if props.get("openwrt:role") == "primary":
            return c
    non_kmod = [c for c in comps if not c.get("name", "").startswith("kmod-")]
    candidates = non_kmod if non_kmod else comps
    return sorted(candidates, key=lambda c: c.get("name", ""))[0]


def extract_packages_from_sbom() -> Path:
    """Parse the CycloneDX SBOM JSON in TMP_SBOM_DIR and write sbom_packages.csv."""
    sbom_files = list(TMP_SBOM_DIR.glob("*SBOM*.json"))
    if not sbom_files:
        print("ERROR: No SBOM JSON file found in /tmp/SBOM.")
        sys.exit(1)
    sbom_path = sbom_files[0]

    with sbom_path.open(encoding="utf-8") as f:
        sbom = json.load(f)

    components = sbom.get("components", [])
    kernel_cpe, _ = _find_kernel_cpe(components)

    # Group components by effective CPE
    cpe_groups: dict = defaultdict(list)
    no_cpe: list = []
    for comp in components:
        name = comp.get("name", "")
        cpe = comp.get("cpe")
        if name.startswith("kmod-") or name == "kernel":
            cpe_groups[kernel_cpe].append(comp)
        elif cpe:
            cpe_groups[cpe].append(comp)
        else:
            no_cpe.append(comp)

    # Build component_dict: name -> (version, licenses, cpe, patched_cves, cpe_group)
    component_dict = {}

    for cpe, comps in cpe_groups.items():
        is_kernel = (cpe == kernel_cpe)
        if len(comps) > 1:
            group_names = sorted(c.get("name", "unknown") for c in comps)
            cpe_group = ",".join(group_names)
            primary = _get_primary(comps, is_kernel=is_kernel)
        else:
            cpe_group = ""
            primary = comps[0]
        name = primary.get("name", "unknown")
        component_dict[name] = (
            primary.get("version", ""),
            _extract_license(primary),
            cpe,
            _extract_patched_cves(primary),
            cpe_group,
        )

    for comp in no_cpe:
        name = comp.get("name", "unknown")
        component_dict[name] = (
            comp.get("version", ""),
            _extract_license(comp),
            "unknown",
            _extract_patched_cves(comp),
            "",
        )

    sorted_names = sorted(component_dict.keys())

    out_path = TMP_SBOM_DIR / "sbom_packages.csv"
    with out_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["pkgname", "version", "licenses", "cpe", "patched_cves", "cpe_group"])
        for name in sorted_names:
            version, licenses, cpe, patched_cves, cpe_group = component_dict[name]
            writer.writerow([name, version, licenses, cpe, patched_cves, cpe_group])

    with_cves = sum(1 for v in component_dict.values() if v[3])
    in_groups = sum(1 for v in component_dict.values() if v[4])
    print(f"\nPackage metadata extracted: {len(components)} components → {len(sorted_names)} unique entries")
    print(f"  With patched CVEs: {with_cves}")
    print(f"  In CPE groups: {in_groups}")
    print(f"Written to: {out_path}")
    return out_path


def generate_dependency_tree():
    """Generate an interactive HTML dependency tree from the SBOM in TMP_SBOM_DIR."""
    sbom_files = list(TMP_SBOM_DIR.glob("*SBOM*.json"))
    if not sbom_files:
        print("ERROR: No SBOM JSON file found in /tmp/SBOM.")
        sys.exit(1)
    sbom_path = sbom_files[0]

    dep_map, all_packages = load_dependencies(sbom_path)
    dep_map, all_packages = filter_dependencies(dep_map, all_packages, trim=True)

    out_path = TMP_SBOM_DIR / "package_dependency_tree.html"
    generate_html(dep_map, all_packages, out_path)

    print(f"Dependency tree: {len(all_packages)} packages → {out_path}")
    return out_path


def generate_dependency_graph():
    """Generate an interactive directed graph HTML from the SBOM in TMP_SBOM_DIR."""
    sbom_files = list(TMP_SBOM_DIR.glob("*SBOM*.json"))
    if not sbom_files:
        print("ERROR: No SBOM JSON file found in /tmp/SBOM.")
        sys.exit(1)
    sbom_path = sbom_files[0]

    dependencies = load_dep_graph(sbom_path)
    G = build_graph(dependencies, trim=True)

    out_path = TMP_SBOM_DIR / "package_dependency_graph.html"
    create_visualization(G, out_path, trim=True)

    print(f"Dependency graph: {G.number_of_nodes()} nodes, {G.number_of_edges()} edges → {out_path}")
    return out_path


def setup_project_files(project_dir: str) -> None:
    """Create project directories and copy files from /tmp/SBOM."""
    proj_dir  = VMS_PROJECTS_DIR / project_dir
    asset_dir = VMS_ASSETS_DIR / project_dir / "depends"

    # Create project directory and copy linux_components.json
    proj_dir.mkdir(parents=True, exist_ok=True)
    src = TMP_SBOM_DIR / "linux_components.json"
    if src.exists():
        shutil.copy2(src, proj_dir / "linux_components.json")
        print(f"Copied linux_components.json → {proj_dir}")
    else:
        print(f"WARNING: linux_components.json not found in {TMP_SBOM_DIR}")

    # Create assets/depends directory and copy HTML files
    asset_dir.mkdir(parents=True, exist_ok=True)
    html_files = list(TMP_SBOM_DIR.glob("*.html"))
    for html_file in html_files:
        shutil.copy2(html_file, asset_dir / html_file.name)
        print(f"Copied {html_file.name} → {asset_dir}")


def setup_project_database(dbname: str, project_name: str, alias: str) -> None:
    """Create project DB, create tables, load packages.csv, register in admindb."""

    # Create the database (requires autocommit — CREATE DATABASE can't run in a transaction)
    with psycopg.connect(ADMIN_DATABASE_URL, autocommit=True) as conn:
        conn.execute(f"CREATE DATABASE {dbname}")
        conn.execute(f"GRANT ALL PRIVILEGES ON DATABASE {dbname} TO ositech")
    print(f"\nDatabase '{dbname}' created and privileges granted to ositech.")

    project_db_url = f"{DB_URL_ROOT}{dbname}"

    # Create tables
    with psycopg.connect(project_db_url) as conn:
        conn.execute("""
            CREATE TABLE packages (
                pkgname  text    NOT NULL PRIMARY KEY,
                version  text,
                licenses text,
                cpe      text,
                flag     integer,
                comment  text
            )
        """)
        conn.execute("""
            CREATE TABLE cpe_groups (
                pkgname  text    NOT NULL PRIMARY KEY,
                cpe_group text
            )
        """)     
        conn.execute("""
            CREATE TABLE patched_cves (
                pkgname  text    NOT NULL PRIMARY KEY,
                patched_cves text
            )
        """)                   
        conn.execute("""
            CREATE TABLE cves (
                cveid        text,
                pkgname      text,
                basescore    double precision,
                baseseverity text,
                attackvector text,
                lastchanged  text,
                state        text,
                reason       integer,
                comment      text,
                CONSTRAINT cves_pkgname_fkey FOREIGN KEY (pkgname) REFERENCES packages(pkgname)
            )
        """)
        conn.commit()
    print("Tables 'packages' and 'cves' created.")

    # Load sbom_packages.csv into packages, patched_cves, and cpe_groups tables
    sbom_csv = TMP_SBOM_DIR / "sbom_packages.csv"
    with sbom_csv.open(encoding="utf-8") as f:
        rows = list(csv.DictReader(f))

    pkg_count = cve_count = grp_count = 0
    with psycopg.connect(project_db_url) as conn:
        for row in rows:
            pkgname      = row["pkgname"]
            version      = row["version"]
            licenses     = row["licenses"]
            cpe          = row["cpe"]
            patched_cves = row["patched_cves"]
            cpe_group    = row["cpe_group"]

            conn.execute(
                "INSERT INTO packages (pkgname, version, licenses, cpe, flag, comment) "
                "VALUES (%s, %s, %s, %s, %s, %s)",
                (pkgname, version, licenses, cpe, 0, "")
            )
            pkg_count += 1

            if patched_cves and pkgname != "linux":
                conn.execute(
                    "INSERT INTO patched_cves (pkgname, patched_cves) VALUES (%s, %s)",
                    (pkgname, patched_cves)
                )
                cve_count += 1

            if cpe_group and pkgname != "linux":
                conn.execute(
                    "INSERT INTO cpe_groups (pkgname, cpe_group) VALUES (%s, %s)",
                    (pkgname, cpe_group)
                )
                grp_count += 1

        conn.commit()

    print(f"Packages loaded: {pkg_count} rows")
    print(f"Patched CVEs loaded: {cve_count} rows")
    print(f"CPE groups loaded: {grp_count} rows")

    # Register project in admindb
    with psycopg.connect(ADMIN_DATABASE_URL) as conn:
        conn.execute(
            "INSERT INTO projects (dbname, name, alias) VALUES (%s, %s, %s)",
            (dbname, project_name, alias)
        )
        conn.commit()
    print(f"Project registered in admindb: dbname='{dbname}', name='{project_name}', alias='{alias}'")

    print(f"\nProject '{project_name}' installed successfully.")


def main():
    parser = argparse.ArgumentParser(description="Install a VMS project from a SBOM tar archive.")
    parser.add_argument("tarfile", help="Path to the project tar.gz file (e.g. ExplorerII-SBOM.tar.gz)")
    args = parser.parse_args()

    tarfile_path = args.tarfile
    if not Path(tarfile_path).exists():
        print(f"ERROR: File not found: {tarfile_path}")
        sys.exit(1)
    if not tarfile_path.endswith(".tar.gz"):
        print("ERROR: File must end with .tar.gz")
        sys.exit(1)

    # Step 1a — Check reflex is not running
    check_reflex_not_running()

    # Step 1b — Inspect tar for SBOM file and extract project_name
    project_name = find_sbom_name_in_tar(tarfile_path)

    # Step 1c — Load project list and check for duplicate project_name
    project_list = get_project_list()
    existing_names  = [row[1] for row in project_list]
    existing_aliases = [row[2] for row in project_list]
    existing_dbnames = [row[0] for row in project_list]

    if project_name in existing_names:
        print(f"ERROR: Project '{project_name}' is already installed!")
        sys.exit(1)

    # Step 1d — Display installed projects
    list_installed_projects(project_list)
    print(f"\nProject to install: {project_name}")

    # Step 1e — Prompt for alias, check for duplicate
    alias = prompt_alias()
    if alias in existing_aliases:
        print(f"ERROR: Project alias '{alias}' is already installed!")
        sys.exit(1)

    # Step 1f — Prompt for database name, check for duplicate
    dbname = prompt_dbname()
    if dbname in existing_dbnames:
        print(f"ERROR: Project database '{dbname}' already exists!")
        sys.exit(1)

    # Step 1g — Derive project directory name
    project_dir = alias.replace(" ", "_")
    print(f"Project directory name: {project_dir}")

    # Step 1h — Extract tar.gz to /tmp/SBOM
    extract_tar(tarfile_path)

    # Step 2 — Extract package metadata from SBOM to packages.csv
    extract_packages_from_sbom()

    # Step 3 — Generate interactive dependency tree HTML
    generate_dependency_tree()

    # Step 4 — Generate interactive directed dependency graph HTML
    generate_dependency_graph()

    # Step 5 — Set up project directories and copy files
    setup_project_files(project_dir)

    # Step 6 — Create project database, populate tables, register project
    setup_project_database(dbname, project_name, alias)


if __name__ == "__main__":
    main()
