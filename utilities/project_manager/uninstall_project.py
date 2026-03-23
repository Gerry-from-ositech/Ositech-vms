#!/usr/bin/env python3
"""VMS Project Uninstaller — removes a project's database, file system directories, and admindb record."""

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
VMS_ASSETS_DIR   = (SCRIPT_DIR / "../../vms/assets/projects").resolve()


def check_reflex_not_running():
    result = subprocess.run(["pgrep", "-f", "reflex"], capture_output=True)
    if result.returncode == 0:
        print("WARNING: Reflex is currently running. Please stop it before uninstalling a project.")
        sys.exit(1)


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


def prompt_uninstall_alias(aliases: list) -> str:
    while True:
        alias = input("Enter Alias of project to uninstall (or 'q' to abort): ").strip()
        if alias.lower() == "q" or not alias:
            print("Uninstall aborted.")
            sys.exit(0)
        if alias in aliases:
            return alias
        print(f"ERROR: '{alias}' is not a valid project alias. Please try again.")


def confirm_uninstall(name: str) -> None:
    print("WARNING: This will permanently remove the project database and all project files!")
    answer = input(f"Are you sure you want to uninstall Project: '{name}'? (Y/N): ").strip()
    if answer.upper() != "Y":
        print("Uninstall aborted.")
        sys.exit(0)


def drop_project_database(dbname: str) -> None:
    with psycopg.connect(ADMIN_DATABASE_URL, autocommit=True) as conn:
        conn.execute(f"DROP DATABASE {dbname} WITH (FORCE)")
    print(f"Database '{dbname}' dropped.")


def remove_project_dirs(project_dir: str) -> None:
    proj_path  = VMS_PROJECTS_DIR / project_dir
    asset_path = VMS_ASSETS_DIR / project_dir

    if proj_path.exists():
        shutil.rmtree(proj_path)
        print(f"Removed project directory: {proj_path}")
    else:
        print(f"WARNING: Project directory not found (skipping): {proj_path}")

    if asset_path.exists():
        shutil.rmtree(asset_path)
        print(f"Removed assets directory: {asset_path}")
    else:
        print(f"WARNING: Assets directory not found (skipping): {asset_path}")


def remove_project_record(dbname: str, name: str, alias: str) -> None:
    with psycopg.connect(ADMIN_DATABASE_URL) as conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM projects WHERE alias = %s", (alias,))
        conn.commit()
    print(f"Project record removed from admindb: alias='{alias}', db='{dbname}', name='{name}'.")


def main():
    check_reflex_not_running()

    project_list = get_project_list()
    list_installed_projects(project_list)

    alias = prompt_uninstall_alias([row[2] for row in project_list])

    row = next(r for r in project_list if r[2] == alias)
    dbname = row[0]
    name   = row[1]

    confirm_uninstall(name)

    project_dir = alias.replace(" ", "_")

    print(f"\nUninstalling project: alias='{alias}', db='{dbname}', dir='{project_dir}'")
    drop_project_database(dbname)
    remove_project_dirs(project_dir)
    remove_project_record(dbname, name, alias)
    print("\nProject uninstalled successfully.")


if __name__ == "__main__":
    main()
