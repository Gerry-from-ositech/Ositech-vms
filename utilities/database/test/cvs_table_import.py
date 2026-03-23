# Insert records from cvs files for database Tables "packages" or "cves"
# (auto-detects table from filename)
# Dry run - database is not changed
# python3 csv_importer.py data/cves_2025.csv --dry-run
# 
# Actual insert
# python3 csv_importer.py data/packages_2025.csv

import argparse
import csv
import os
import sys
import psycopg


def check_table_exists_and_count(cur, table_name):
    """
    Checks if a table exists in the 'public' schema and returns its row count.
    Returns: (exists: bool, row_count: int or None)
    """
    cur.execute("""
        SELECT EXISTS (
            SELECT FROM information_schema.tables 
            WHERE table_schema = 'public' AND table_name = %s
        )
    """, (table_name,))
    exists = cur.fetchone()[0]

    if exists:
        cur.execute(f"SELECT COUNT(*) FROM {table_name}")
        count = cur.fetchone()[0]
        print(f"✅ Table '{table_name}' exists with {count} rows.")
        return True, count
    else:
        print(f"⚠️ Table '{table_name}' does not exist.")
        return False, None


def handle_insert_error(conn, error, row_id):
    """
    Displays error and prompts user to abort or continue.
    Rolls back transaction if user chooses to abort.
    """
    print(f"\n❌ Error inserting row {row_id}: {error}")
    choice = input("Abort and roll back transaction? [Y/N]: ").strip().lower()
    if choice == 'y':
        conn.rollback()
        print("🧹 Transaction rolled back. Exiting.")
        sys.exit(1)
    else:
        print("⚠️ Continuing despite error...")


def insert_packages(csv_path, conn, dry_run=False):
    """
    Inserts records from a CSV file into the 'packages' table.
    """
    with conn.cursor() as cur:
        exists, _ = check_table_exists_and_count(cur, "packages")
        if not exists:
            print("Skipping insert: 'packages' table not found.")
            return

        count = 0
        with open(csv_path, newline='', encoding='utf-8') as csvfile:
            reader = csv.DictReader(csvfile)
            for row in reader:
                try:
                    data = (
                        row['pkgname'],
                        row['version'],
                        row['licenses'],
                        row['cpe'],
                        int(row['flag']) if row['flag'] else None,
                        row['comment']
                    )
                    if dry_run:
                        print(f"[DRY RUN] Would insert: {data}")
                    else:
                        cur.execute("""
                            INSERT INTO packages (pkgname, version, licenses, cpe, flag, comment)
                            VALUES (%s, %s, %s, %s, %s, %s)
                            ON CONFLICT (pkgname) DO NOTHING
                        """, data)
                    count += 1
                except Exception as e:
                    handle_insert_error(conn, e, row.get('pkgname'))
        print(f"\n✅ {count} records processed for 'packages'")


def insert_cves(csv_path, conn, dry_run=False):
    """
    Inserts records from a CSV file into the 'cves' table.
    """
    insert_query = """
        INSERT INTO cves (
            cveid, pkgname, basescore, baseseverity,
            attackvector, lastchanged, state, reason, comment
        ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
    """

    with conn.cursor() as cur:
        exists, _ = check_table_exists_and_count(cur, "cves")
        if not exists:
            print("Skipping insert: 'cves' table not found.")
            return

        count = 0
        with open(csv_path, newline='', encoding='utf-8') as csvfile:
            reader = csv.DictReader(csvfile)
            for row in reader:
                try:
                    data = (
                        row['cveid'],
                        row['pkgname'],
                        float(row['basescore']) if row['basescore'] else None,
                        row['baseseverity'],
                        row['attackvector'],
                        row['lastchanged'],
                        row['state'],
                        int(row['reason']) if row['reason'] else None,
                        row['comment']
                    )
                    if dry_run:
                        print(f"[DRY RUN] Would insert: {data}")
                    else:
                        cur.execute(insert_query, data)
                    count += 1
                except Exception as e:
                    handle_insert_error(conn, e, row.get('cveid'))
        print(f"\n✅ {count} records processed for 'cves'")


def detect_table_from_filename(filename):
    """
    Determines which table to insert into based on filename.
    Returns: 'cves', 'packages', or None
    """
    lower_name = filename.lower()
    if 'cve' in lower_name:
        return 'cves'
    elif 'package' in lower_name:
        return 'packages'
    else:
        return None


def main():
    parser = argparse.ArgumentParser(description="Insert CSV data into PostgreSQL tables (packages, cves).")
    parser.add_argument("csvfile", help="Path to the CSV file. For packages or cves")
    parser.add_argument("dbName", help="The SQL database name, is project dependent: Exp: exp2db = ExplorerII project.")
    parser.add_argument("--dry-run", action="store_true", help="Print rows without inserting. Database is not changed.")

    args = parser.parse_args()

    if not os.path.isfile(args.csvfile):
        raise FileNotFoundError(f"The file '{args.csvfile}' does not exist or is not a valid file.")

    table = detect_table_from_filename(args.csvfile)
    if not table:
        print("❌ Unable to determine target table from filename. Must contain 'cve' or 'package'.")
        sys.exit(1)

    with psycopg.connect(f"dbname={args.dbName} user=ositech password=Ositech430 host=localhost") as conn:
        if table == "cves":
            insert_cves(args.csvfile, conn, dry_run=args.dry_run)
        elif table == "packages":
            insert_packages(args.csvfile, conn, dry_run=args.dry_run)
        conn.commit()


if __name__ == "__main__":
    main()







