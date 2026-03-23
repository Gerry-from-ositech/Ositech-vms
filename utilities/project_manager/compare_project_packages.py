#!/usr/bin/env python3
"""Compare the packages table between two VMS project databases."""

import argparse
import csv
import subprocess
import sys

import psycopg
from tabulate import tabulate

DB_URL_ROOT = "postgresql://ositech:Ositech430@localhost/"


def check_reflex_not_running() -> None:
    result = subprocess.run(["pgrep", "-f", "reflex"], capture_output=True)
    if result.returncode == 0:
        print("WARNING: Reflex is currently running. Please stop it before running this utility.")
        sys.exit(1)


def fetch_packages(dbname: str) -> list:
    """Fetch pkgname, version, licenses, cpe from the packages table."""
    url = f"{DB_URL_ROOT}{dbname}"
    try:
        with psycopg.connect(url) as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT pkgname, version, licenses, cpe FROM packages")
                rows = cur.fetchall()
    except Exception as e:
        print(f"ERROR: Cannot connect to database '{dbname}': {e}")
        sys.exit(1)
    return [
        {"pkgname": r[0], "version": r[1], "licenses": r[2], "cpe": r[3]}
        for r in rows
    ]


def is_valid_cpe(cpe) -> bool:
    return bool(cpe) and cpe.lower() != "unknown"


def split_packages(packages: list) -> tuple:
    """Return (with_cpes, without_cpes), each sorted ascending by pkgname."""
    with_cpes = sorted(
        [p for p in packages if is_valid_cpe(p["cpe"])],
        key=lambda p: p["pkgname"]
    )
    without_cpes = sorted(
        [p for p in packages if not is_valid_cpe(p["cpe"])],
        key=lambda p: p["pkgname"]
    )
    return with_cpes, without_cpes


def fmt_record(rec: dict, highlight_fields: set = None) -> str:
    """Format a record as one line; fields in highlight_fields are wrapped in [...]."""
    if highlight_fields is None:
        highlight_fields = set()

    def wrap(field: str) -> str:
        val = rec.get(field) or ""
        return f"[{val}]" if field in highlight_fields else val

    return (
        f"pkgname={wrap('pkgname')}  "
        f"version={wrap('version')}  "
        f"licenses={wrap('licenses')}  "
        f"cpe={wrap('cpe')}"
    )


def compare_lists(list1: list, list2: list, db1: str, db2: str) -> None:
    """Print all differences between two package lists."""
    map1 = {p["pkgname"]: p for p in list1}
    map2 = {p["pkgname"]: p for p in list2}

    all_pkgs = sorted(set(map1) | set(map2))

    diffs = []
    for pkgname in all_pkgs:
        in1 = pkgname in map1
        in2 = pkgname in map2

        if in1 and not in2:
            diffs.append(("only_in_1", map1[pkgname]))
        elif in2 and not in1:
            diffs.append(("only_in_2", map2[pkgname]))
        else:
            r1, r2 = map1[pkgname], map2[pkgname]
            diff_fields = {
                f for f in ("version", "licenses", "cpe")
                if (r1.get(f) or "") != (r2.get(f) or "")
            }
            if diff_fields:
                diffs.append(("differs", r1, r2, diff_fields))

    if not diffs:
        print("  No differences found.")
        return

    print(f"  {len(diffs)} difference(s):\n")

    for entry in diffs:
        kind = entry[0]
        if kind == "only_in_1":
            print(f"  ONLY IN [{db1}]:")
            print(f"    {fmt_record(entry[1])}")
        elif kind == "only_in_2":
            print(f"  ONLY IN [{db2}]:")
            print(f"    {fmt_record(entry[1])}")
        elif kind == "differs":
            r1, r2, diff_fields = entry[1], entry[2], entry[3]
            print(f"  DIFFERS  pkgname={r1['pkgname']}")
            print(f"    {db1}: {fmt_record(r1, diff_fields)}")
            print(f"    {db2}: {fmt_record(r2, diff_fields)}")
        print()


def make_diff_csv(with1: list, no1: list, with2: list, no2: list,
                  db1: str, db2: str) -> None:
    """Write package_diff.csv combining diffs from both with-CPE and without-CPE lists."""
    src1 = "ours"      # db1 (test2db position)
    src2 = "Vigelis"   # db2 (exp2db position)

    rows = []
    for lst1, lst2 in [(with1, with2), (no1, no2)]:
        map1 = {p["pkgname"]: p for p in lst1}
        map2 = {p["pkgname"]: p for p in lst2}

        for pkgname in sorted(set(map1) | set(map2)):
            in1 = pkgname in map1
            in2 = pkgname in map2

            if in1 and not in2:
                p = map1[pkgname]
                rows.append([p["pkgname"], p["version"], p["licenses"], p["cpe"], src1])
            elif in2 and not in1:
                p = map2[pkgname]
                rows.append([p["pkgname"], p["version"], p["licenses"], p["cpe"], src2])
            else:
                r1, r2 = map1[pkgname], map2[pkgname]
                diff_fields = {
                    f for f in ("version", "licenses", "cpe")
                    if (r1.get(f) or "") != (r2.get(f) or "")
                }
                if diff_fields:
                    rows.append([r1["pkgname"], r1["version"], r1["licenses"], r1["cpe"], src1])
                    rows.append([r2["pkgname"], r2["version"], r2["licenses"], r2["cpe"], src2])

    out_path = "package_diff.csv"
    with open(out_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["pkgname", "version", "license", "cpe", "source"])
        writer.writerows(rows)

    print(f"  Written {len(rows)} rows to {out_path}")


def print_summary(db1: str, db2: str,
                  with1: list, no1: list,
                  with2: list, no2: list) -> None:
    data = [
        [db1, len(with1), len(no1), len(with1) + len(no1)],
        [db2, len(with2), len(no2), len(with2) + len(no2)],
    ]
    headers = ["Database", "With CPE", "Without CPE", "Total"]
    print(tabulate(data, headers=headers, tablefmt="grid"))


def main():
    parser = argparse.ArgumentParser(
        description="Compare the packages table between two VMS project databases."
    )
    parser.add_argument(
        "name1db", nargs="?", default="test2db",
        help="First project database name (default: test2db)"
    )
    parser.add_argument(
        "name2db", nargs="?", default="exp2db",
        help="Second project database name (default: exp2db)"
    )
    args = parser.parse_args()

    db1, db2 = args.name1db, args.name2db

    check_reflex_not_running()

    print(f"\nComparing packages: [{db1}] vs [{db2}]\n")

    pkgs1 = fetch_packages(db1)
    pkgs2 = fetch_packages(db2)

    with1, no1 = split_packages(pkgs1)
    with2, no2 = split_packages(pkgs2)

    print_summary(db1, db2, with1, no1, with2, no2)

    while True:
        print("\nOptions:")
        print("  1  Compare packages WITH valid CPEs")
        print("  2  Compare packages WITHOUT valid CPEs")
        print("  3  Make diff file (package_diff.csv)")
        print("  q  Quit")
        choice = input("\nSelect option: ").strip().lower()

        if choice == "q":
            print("Exiting.")
            break
        elif choice == "1":
            print(f"\n--- Differences in packages WITH CPEs ({db1} vs {db2}) ---\n")
            compare_lists(with1, with2, db1, db2)
        elif choice == "2":
            print(f"\n--- Differences in packages WITHOUT CPEs ({db1} vs {db2}) ---\n")
            compare_lists(no1, no2, db1, db2)
        elif choice == "3":
            print()
            make_diff_csv(with1, no1, with2, no2, db1, db2)
        else:
            print("  Invalid choice. Enter 1, 2, 3, or q.")


if __name__ == "__main__":
    main()
