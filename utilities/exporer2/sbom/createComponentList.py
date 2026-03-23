#!/usr/bin/env python3
"""
Create component_list.csv from packageDBdata.csv

This script reads packageDBdata.csv and extracts vendor, product, and version
information from the CPE field, creating a new CSV file with three columns:
vendor, product, version.

Only rows with valid CPE identifiers are processed (cpe != 'unknown').

Input: packageDBdata.csv
Output: component_list.csv
"""

import csv
import sys
from pathlib import Path


def parse_cpe(cpe_string):
    """
    Parse a CPE 2.3 string to extract vendor, product, and version.

    CPE 2.3 format: cpe:2.3:part:vendor:product:version:update:edition:language:sw_edition:target_sw:target_hw:other

    Args:
        cpe_string: CPE identifier string

    Returns:
        Tuple of (vendor, product, version) or None if parsing fails
    """
    if not cpe_string or cpe_string == 'unknown':
        return None

    # Remove leading/trailing whitespace
    cpe_string = cpe_string.strip()

    # Check if it's CPE 2.3 format
    if not cpe_string.startswith('cpe:2.3:'):
        return None

    # Split the CPE string by colon
    parts = cpe_string.split(':')

    # CPE 2.3 format has at least 6 parts: cpe:2.3:part:vendor:product:version
    if len(parts) < 6:
        return None

    # Extract the fields
    # parts[0] = 'cpe'
    # parts[1] = '2.3'
    # parts[2] = part (a=application, h=hardware, o=operating system)
    # parts[3] = vendor
    # parts[4] = product
    # parts[5] = version

    vendor = parts[3]
    product = parts[4]
    version = parts[5]

    # Replace wildcard '*' with empty string or 'any'
    if vendor == '*':
        vendor = ''
    if product == '*':
        product = ''
    if version == '*':
        version = ''

    # Replace CPE encoding characters
    # CPE uses backslash encoding for special characters
    # Decode common patterns
    vendor = vendor.replace('\\:', ':').replace('\\\\', '\\')
    product = product.replace('\\:', ':').replace('\\\\', '\\')
    version = version.replace('\\:', ':').replace('\\\\', '\\')

    return (vendor, product, version)


def create_component_list(input_file='packageDBdata.csv', output_file='component_list.csv', verbose=False):
    """
    Create component_list.csv from packageDBdata.csv

    Args:
        input_file: Path to input CSV file
        output_file: Path to output CSV file
        verbose: Enable verbose output

    Returns:
        Number of components processed
    """
    input_path = Path(input_file)

    # Check if input file exists
    if not input_path.exists():
        print(f"Error: Input file '{input_file}' not found.")
        sys.exit(1)

    # Read input CSV and extract component data
    component_data = []
    skipped_count = 0
    unknown_count = 0

    if verbose:
        print(f"Reading input file: {input_file}")

    try:
        with open(input_path, 'r', encoding='utf-8') as f:
            reader = csv.DictReader(f)

            # Verify 'cpe' column exists
            if 'cpe' not in reader.fieldnames:
                print(f"Error: 'cpe' column not found in {input_file}")
                sys.exit(1)

            for row_num, row in enumerate(reader, start=2):  # Start at 2 (after header)
                cpe = row.get('cpe', '').strip()

                # Skip rows with unknown CPE
                if not cpe or cpe == 'unknown':
                    unknown_count += 1
                    continue

                # Parse CPE
                parsed = parse_cpe(cpe)

                if parsed is None:
                    if verbose:
                        print(f"Warning: Could not parse CPE on row {row_num}: {cpe}")
                    skipped_count += 1
                    continue

                vendor, product, version = parsed

                # Add to component data
                component_data.append({
                    'vendor': vendor,
                    'product': product,
                    'version': version
                })

    except Exception as e:
        print(f"Error reading input file: {e}")
        sys.exit(1)

    # Write output CSV
    if verbose:
        print(f"\nWriting output file: {output_file}")

    try:
        with open(output_file, 'w', newline='', encoding='utf-8') as f:
            fieldnames = ['vendor', 'product', 'version']
            writer = csv.DictWriter(f, fieldnames=fieldnames)

            writer.writeheader()
            writer.writerows(component_data)

        print(f"Successfully created {output_file}")
        print(f"  Total components: {len(component_data)}")
        if verbose:
            print(f"  Skipped (unknown CPE): {unknown_count}")
            print(f"  Skipped (parse error): {skipped_count}")

    except Exception as e:
        print(f"Error writing output file: {e}")
        sys.exit(1)

    return len(component_data)


def main():
    """Main entry point."""
    import argparse

    parser = argparse.ArgumentParser(
        description="Create component_list.csv from packageDBdata.csv by extracting vendor, product, and version from CPE fields"
    )
    parser.add_argument(
        '-i', '--input',
        default='packageDBdata.csv',
        help='Input CSV file (default: packageDBdata.csv)'
    )
    parser.add_argument(
        '-o', '--output',
        default='component_list.csv',
        help='Output CSV file (default: component_list.csv)'
    )
    parser.add_argument(
        '-v', '--verbose',
        action='store_true',
        help='Enable verbose output'
    )

    args = parser.parse_args()

    if args.verbose:
        print("Component List Generator")
        print("=" * 80)
        print(f"Input:  {args.input}")
        print(f"Output: {args.output}")
        print("=" * 80)
        print()

    try:
        create_component_list(args.input, args.output, args.verbose)
    except Exception as e:
        print(f"\nError: {e}")
        import traceback
        if args.verbose:
            traceback.print_exc()
        sys.exit(1)


if __name__ == "__main__":
    main()
