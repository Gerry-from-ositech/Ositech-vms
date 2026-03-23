#!/usr/bin/env python3
"""VMS Project Manager — manage installed VMS projects."""

import shutil
import subprocess
import sys
from pathlib import Path

import psycopg
from tabulate import tabulate

DB_URL_ROOT = "postgresql://ositech:Ositech430@localhost/"
ADMIN_DATABASE_URL = f"{DB_URL_ROOT}admindb"

SCRIPT_DIR = Path(__file__).parent
VMS_PROJECTS_DIR = (SCRIPT_DIR / "../../vms/projects").resolve()


def check_reflex_not_running():
    result = subprocess.run(["pgrep", "-f", "reflex"], capture_output=True)
    if result.returncode == 0:
        print("WARNING: Reflex is currently running. Please stop it before managing a project.")
        sys.exit(1)


def get_project_list() -> list:
    """Return all rows from admindb.projects as a list of (dbname, name, alias)."""
    with psycopg.connect(ADMIN_DATABASE_URL) as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT dbname, name, alias FROM projects ORDER BY alias")
            return cur.fetchall()


def list_installed_projects(rows: list) -> None:
    data = [[row[2], row[0], row[1]] for row in rows]  # alias, dbname, name
    headers = ["Alias", "DBname", "Project Name"]
    print(tabulate(data, headers=headers, tablefmt="grid"))


def prompt_alias(existing_aliases: list) -> tuple[str, str, str]:
    """Prompt for alias; return (alias, dbname, project_dir) on valid entry."""
    while True:
        alias = input("\nEnter Project Alias (or 'q' to quit): ").strip()
        if alias.lower() == "q" or not alias:
            print("Goodbye.")
            sys.exit(0)
        if alias not in existing_aliases:
            print(f"ERROR: Alias '{alias}' not found. Please enter an alias from the table above.")
        else:
            return alias


def get_project_dbname(rows: list, alias: str) -> str:
    for row in rows:
        if row[2] == alias:
            return row[0]
    return None


def show_menu() -> str:
    print("\nOptions:")
    print("  1. Delete CVEs and NVD responses")
    print("  q. Quit")
    return input("\nSelect option: ").strip().lower()


def delete_cves_and_nvd(alias: str, dbname: str) -> None:
    project_dir = alias.replace(" ", "_")

    # Delete nvd_response subdirectory if it exists
    nvd_path = VMS_PROJECTS_DIR / project_dir / "nvd_response"
    if nvd_path.exists():
        shutil.rmtree(nvd_path)
        print(f"Deleted NVD response directory: {nvd_path}")
    else:
        print(f"NVD response directory not found (skipping): {nvd_path}")

    # Clear all records from the cves table
    project_db_url = f"{DB_URL_ROOT}{dbname}"
    with psycopg.connect(project_db_url) as conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM cves")
            count = cur.rowcount
        conn.commit()

    print(f"CVEs table cleared: {count} record(s) removed.")


def main():
    check_reflex_not_running()

    project_list = get_project_list()
    if not project_list:
        print("No projects installed.")
        sys.exit(0)

    print("\nInstalled Projects:")
    list_installed_projects(project_list)

    existing_aliases = [row[2] for row in project_list]
    alias = prompt_alias(existing_aliases)
    dbname = get_project_dbname(project_list, alias)
    project_dir = alias.replace(" ", "_")

    print(f"\nSelected project: {alias}  (db: {dbname}, dir: {project_dir})")

    while True:
        choice = show_menu()
        if choice == "q":
            print("Goodbye.")
            break
        elif choice == "1":
            delete_cves_and_nvd(alias, dbname)
        else:
            print(f"Unknown option: '{choice}'")


if __name__ == "__main__":
    main()
