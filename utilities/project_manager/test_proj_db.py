#!/usr/bin/env python3
"""VMS Project DB Tester — interactive SQL SELECT tool for project databases."""

import csv
import io
import readline  # noqa: F401 — enables arrow-key/backspace editing in input()
import subprocess
import sys

import psycopg
from tabulate import tabulate

DB_URL_ROOT = "postgresql://ositech:Ositech430@localhost/"
ADMIN_DATABASE_URL = f"{DB_URL_ROOT}admindb"


def check_reflex_not_running():
    result = subprocess.run(["pgrep", "-f", "reflex"], capture_output=True)
    if result.returncode == 0:
        print("WARNING: Reflex is currently running. Please stop it before testing a project.")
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


def prompt_alias(existing_aliases: list) -> tuple:
    """Prompt for alias, validate it, and return (alias, dbname)."""
    while True:
        alias = input("Enter project alias (or 'q' to quit): ").strip()
        if alias.lower() == "q" or not alias:
            print("Aborted.")
            sys.exit(0)
        if alias in existing_aliases:
            return alias
        print(f"ERROR: Alias '{alias}' not found. Try again.")


def print_results(rows: list, col_names: list, use_csv: bool) -> None:
    if not rows:
        print("(no rows returned)")
        return
    if use_csv:
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(col_names)
        writer.writerows(rows)
        print(buf.getvalue(), end="")
    else:
        print(tabulate(rows, headers=col_names, tablefmt="grid"))
    print(f"({len(rows)} row{'s' if len(rows) != 1 else ''})")


def run_select_menu(conn: psycopg.Connection, project_name: str) -> None:
    """Interactive SQL SELECT menu."""
    tables = ["packages", "patched_cves", "cpe_groups", "cves"]
    use_csv = False

    print(f"\nConnected to project: {project_name}")
    while True:
        fmt_label = "CSV" if use_csv else "grid table"
        print(f"\n--- SQL SELECT Menu --- [output: {fmt_label}]")
        print("  1. Execute SQL SELECT query")
        print("  2. Toggle output format (grid table / CSV)")
        print("  3. Remove 'linux' package from packages table")
        print("  4. Show all tables and their columns")
        print("  5. Look up CVE ID")
        print("  6. Reverse match: patched_cves → cves")
        print("  q. Quit")
        choice = input("Choice: ").strip().lower()

        if choice == "q":
            break
        elif choice == "2":
            use_csv = not use_csv
            print(f"Output format set to: {'CSV' if use_csv else 'grid table'}")
        elif choice == "1":
            print(f"Available tables: {', '.join(tables)}")
            query = input("Enter SELECT query (or blank to cancel): ").strip()
            if not query:
                continue
            if not query.upper().startswith("SELECT"):
                print("ERROR: Only SELECT queries are allowed.")
                continue
            try:
                with conn.cursor() as cur:
                    cur.execute(query)
                    rows = cur.fetchall()
                    col_names = [desc[0] for desc in cur.description]
                print_results(rows, col_names, use_csv)
            except Exception as e:
                print(f"ERROR: {e}")
                conn.rollback()
        elif choice == "3":
            try:
                with conn.cursor() as cur:
                    cur.execute("SELECT pkgname, version, licenses, cpe, flag, comment FROM packages WHERE pkgname = 'linux'")
                    rows = cur.fetchall()
                    col_names = [desc[0] for desc in cur.description]
                if not rows:
                    print("'linux' package not found in packages table.")
                else:
                    print("\nRow to be deleted:")
                    print(tabulate(rows, headers=col_names, tablefmt="grid"))
                    confirm = input("Confirm delete? (y/n): ").strip().lower()
                    if confirm == "y":
                        with conn.cursor() as cur:
                            cur.execute("DELETE FROM packages WHERE pkgname = 'linux'")
                        conn.commit()
                        print("'linux' package deleted.")
                    else:
                        print("Delete cancelled.")
            except Exception as e:
                print(f"ERROR: {e}")
                conn.rollback()
        elif choice == "4":
            try:
                with conn.cursor() as cur:
                    cur.execute("""
                        SELECT table_name
                        FROM information_schema.tables
                        WHERE table_schema = 'public'
                        ORDER BY table_name
                    """)
                    table_names = [row[0] for row in cur.fetchall()]

                    schema_rows = []
                    for tname in table_names:
                        cur.execute("""
                            SELECT column_name, data_type
                            FROM information_schema.columns
                            WHERE table_schema = 'public' AND table_name = %s
                            ORDER BY ordinal_position
                        """, (tname,))
                        cols = cur.fetchall()
                        cur.execute("SELECT count(*) FROM " + tname)
                        row_count = cur.fetchone()[0]
                        for i, (col_name, data_type) in enumerate(cols):
                            schema_rows.append([
                                tname if i == 0 else "",
                                col_name,
                                data_type,
                                row_count if i == 0 else "",
                            ])

                print(tabulate(schema_rows, headers=["Table", "Column", "Type", "Rows"], tablefmt="grid"))
            except Exception as e:
                print(f"ERROR: {e}")
                conn.rollback()
        elif choice == "5":
            cveid = input("Enter CVE ID (or blank to cancel): ").strip()
            if not cveid:
                continue
            try:
                with conn.cursor() as cur:
                    cur.execute(
                        "SELECT cveid, pkgname, basescore, baseseverity, attackvector, "
                        "lastchanged, state, reason, comment FROM cves WHERE cveid = %s",
                        (cveid,)
                    )
                    cve_rows = cur.fetchall()
                    cve_cols = [desc[0] for desc in cur.description]

                if not cve_rows:
                    print(f"'{cveid}' not found in cves table.")
                else:
                    print(f"\nFound in cves ({len(cve_rows)} row{'s' if len(cve_rows) != 1 else ''}):")
                    print(tabulate(cve_rows, headers=cve_cols, tablefmt="grid"))

                    # Check each distinct pkgname against patched_cves
                    pkgnames = sorted({row[1] for row in cve_rows})
                    for pkgname in pkgnames:
                        with conn.cursor() as cur:
                            cur.execute(
                                "SELECT pkgname, patched_cves FROM patched_cves WHERE pkgname = %s",
                                (pkgname,)
                            )
                            pc_row = cur.fetchone()

                        if pc_row is None:
                            print(f"\npatched_cves: '{pkgname}' has no entry.")
                        else:
                            patched_list = pc_row[1]
                            if cveid in [v.strip() for v in patched_list.split(",")]:
                                status = f"PATCHED — '{cveid}' found in patched_cves for '{pkgname}'"
                            else:
                                status = f"NOT patched — '{cveid}' not in patched_cves list for '{pkgname}'"
                            print(f"\npatched_cves entry for '{pkgname}':")
                            print(tabulate([[pc_row[0], pc_row[1]]], headers=["pkgname", "patched_cves"], tablefmt="grid"))
                            print(status)
            except Exception as e:
                print(f"ERROR: {e}")
                conn.rollback()
        elif choice == "6":
            try:
                with conn.cursor() as cur:
                    cur.execute("SELECT pkgname, patched_cves FROM patched_cves ORDER BY pkgname")
                    pc_rows = cur.fetchall()

                if not pc_rows:
                    print("patched_cves table is empty.")
                else:
                    match_rows = []
                    cve_cols = ["pkgname (patched)", "cveid", "pkgname (cves)", "basescore",
                                "baseseverity", "attackvector", "lastchanged", "state", "reason", "comment"]
                    checked = 0
                    for pkgname, patched_str in pc_rows:
                        for cveid in [v.strip() for v in patched_str.split(",") if v.strip()]:
                            checked += 1
                            with conn.cursor() as cur:
                                cur.execute(
                                    "SELECT cveid, pkgname, basescore, baseseverity, attackvector, "
                                    "lastchanged, state, reason, comment FROM cves WHERE cveid = %s",
                                    (cveid,)
                                )
                                hits = cur.fetchall()
                            if hits:
                                print(f"  MATCH   [{pkgname}] {cveid}")
                            else:
                                print(f"  no match [{pkgname}] {cveid}")
                            for hit in hits:
                                match_rows.append((pkgname,) + hit)

                    print(f"\nChecked {checked} CVE IDs across {len(pc_rows)} patched_cves entries.")
                    if match_rows:
                        print(f"Matches found: {len(match_rows)}\n")
                        print(tabulate(match_rows, headers=cve_cols, tablefmt="grid"))
                    else:
                        print("No matching CVE IDs found in cves table.")
            except Exception as e:
                print(f"ERROR: {e}")
                conn.rollback()
        else:
            print("Invalid choice.")


def main():
    check_reflex_not_running()

    project_list = get_project_list()
    if not project_list:
        print("No projects installed.")
        sys.exit(0)

    list_installed_projects(project_list)

    alias_to_row = {row[2]: row for row in project_list}
    existing_aliases = list(alias_to_row.keys())

    alias = prompt_alias(existing_aliases)
    dbname, project_name, _ = alias_to_row[alias]

    project_db_url = f"{DB_URL_ROOT}{dbname}"
    print(f"\nOpening database '{dbname}'...")

    with psycopg.connect(project_db_url) as conn:
        run_select_menu(conn, project_name)

    print("Database connection closed. Goodbye.")


if __name__ == "__main__":
    main()
