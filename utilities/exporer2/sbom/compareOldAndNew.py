#!/usr/bin/env python3
"""
Compare two CSV files and show the differences between them.
Reads currentDBpackages.csv and packageDBdata.csv and analyzes their contents.
"""

import csv
import sys
from pathlib import Path
from typing import Dict, List, Set, Tuple


def read_csv_file(filename: str) -> Tuple[List[str], List[Dict[str, str]]]:
    """
    Read a CSV file and return headers and rows.

    Args:
        filename: Path to the CSV file

    Returns:
        Tuple of (headers, rows) where rows is a list of dictionaries
    """
    filepath = Path(filename)

    if not filepath.exists():
        print(f"Error: File '{filename}' not found.")
        sys.exit(1)

    try:
        with open(filepath, 'r', encoding='utf-8') as f:
            reader = csv.DictReader(f)
            headers = reader.fieldnames or []
            rows = list(reader)
            return headers, rows
    except Exception as e:
        print(f"Error reading '{filename}': {e}")
        sys.exit(1)


def compare_csv_files(file1: str, file2: str):
    """
    Compare two CSV files and display the differences.

    Args:
        file1: Path to the first CSV file (current DB packages)
        file2: Path to the second CSV file (package DB data)
    """
    print(f"Comparing '{file1}' vs '{file2}'")
    print("=" * 80)

    # Read both files
    headers1, rows1 = read_csv_file(file1)
    headers2, rows2 = read_csv_file(file2)

    # Basic statistics
    print(f"\n📊 BASIC STATISTICS:")
    print(f"  {file1}: {len(rows1)} rows, {len(headers1)} columns")
    print(f"  {file2}: {len(rows2)} rows, {len(headers2)} columns")

    # Compare headers
    print(f"\n📋 COLUMN COMPARISON:")
    headers1_set = set(headers1)
    headers2_set = set(headers2)

    if headers1_set == headers2_set:
        print(f"  ✓ Both files have the same columns: {', '.join(headers1)}")
    else:
        print(f"  ✗ Column differences detected!")
        only_in_file1 = headers1_set - headers2_set
        only_in_file2 = headers2_set - headers1_set
        common_headers = headers1_set & headers2_set

        if only_in_file1:
            print(f"  Columns only in {file1}: {', '.join(only_in_file1)}")
        if only_in_file2:
            print(f"  Columns only in {file2}: {', '.join(only_in_file2)}")
        print(f"  Common columns: {', '.join(sorted(common_headers))}")

    # Determine the key column(s) for comparison
    # Try common identifiers
    common_headers = headers1_set & headers2_set
    key_column = None
    for possible_key in ['pkgname', 'name', 'package', 'id']:
        if possible_key in common_headers:
            key_column = possible_key
            break

    if not key_column and common_headers:
        key_column = sorted(common_headers)[0]

    if not key_column:
        print("\n⚠️  No common columns found. Cannot perform detailed comparison.")
        return

    print(f"\n🔑 Using '{key_column}' as the primary key for comparison")

    # Create dictionaries keyed by the primary column
    dict1 = {row[key_column]: row for row in rows1 if key_column in row}
    dict2 = {row[key_column]: row for row in rows2 if key_column in row}

    keys1 = set(dict1.keys())
    keys2 = set(dict2.keys())

    # Find differences
    only_in_file1 = keys1 - keys2
    only_in_file2 = keys2 - keys1
    common_keys = keys1 & keys2

    print(f"\n🔍 ROW COMPARISON:")
    print(f"  Rows only in {file1}: {len(only_in_file1)}")
    print(f"  Rows only in {file2}: {len(only_in_file2)}")
    print(f"  Common rows: {len(common_keys)}")

    # Show rows only in file1
    if only_in_file1:
        print(f"\n➕ Rows only in {file1} ({len(only_in_file1)} total):")
        for key in sorted(only_in_file1):
            print(f"  - {key}")

    # Show rows only in file2
    if only_in_file2:
        print(f"\n➕ Rows only in {file2} ({len(only_in_file2)} total):")
        for key in sorted(only_in_file2):
            print(f"  - {key}")

    # Compare common rows for differences
    differences = []
    for key in common_keys:
        row1 = dict1[key]
        row2 = dict2[key]

        row_diffs = []
        for col in common_headers:
            if col in row1 and col in row2:
                val1 = row1[col]
                val2 = row2[col]
                if val1 != val2:
                    row_diffs.append({
                        'column': col,
                        'file1_value': val1,
                        'file2_value': val2
                    })

        if row_diffs:
            differences.append({
                'key': key,
                'diffs': row_diffs
            })

    if differences:
        print(f"\n⚠️  VALUE DIFFERENCES in common rows: {len(differences)}")
        print(f"\nShowing all rows with differences:")
        for diff_item in differences:
            print(f"\n  {key_column}: {diff_item['key']}")
            for diff in diff_item['diffs']:
                print(f"    Column '{diff['column']}':")
                print(f"      {file1}: '{diff['file1_value']}'")
                print(f"      {file2}: '{diff['file2_value']}'")
    else:
        print(f"\n✓ All common rows have identical values")

    # Summary
    print(f"\n{'=' * 80}")
    print(f"SUMMARY:")
    if len(rows1) == len(rows2) and not only_in_file1 and not only_in_file2 and not differences:
        print(f"  ✓ Files are identical!")
    else:
        print(f"  ✗ Files have differences:")
        if only_in_file1:
            print(f"    - {len(only_in_file1)} rows only in {file1}")
        if only_in_file2:
            print(f"    - {len(only_in_file2)} rows only in {file2}")
        if differences:
            print(f"    - {len(differences)} rows have different values")


def main():
    """Main entry point for the script."""
    file1 = "currentDBpackages.csv"
    file2 = "packageDBdata.csv"

    print("CSV File Comparison Tool")
    print("=" * 80)

    compare_csv_files(file1, file2)


if __name__ == "__main__":
    main()
