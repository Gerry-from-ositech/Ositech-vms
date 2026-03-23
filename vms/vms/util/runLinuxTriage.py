#!/usr/bin/env python3
"""
runLinuxTriage.py - Standalone utility for interactive Linux CVE triage

This module provides single-step navigation through unfixed Linux CVEs,
displaying full NVD CVE details for manual review.

Usage:
    python -m vms.util.runLinuxTriage
    or
    python vms/util/runLinuxTriage.py
"""

import os
import sys
import json
import asyncio
from pprint import pprint
from typing import List, Dict, Any, Optional

# Import database functions
from ..db import select_from_db, set_project_db, get_project_engine, update_db
from .. import projConfig

# Import CVE scanning functionality
from ..cvescan.nvdRespCves import NvdRespCves
# Note: TriageLinux import happens dynamically when needed

# Import configuration
try:
    from .triage_config import config as triage_config
except ImportError:
    # Default config if file doesn't exist
    triage_config = {
        "show_detail": None,
        "display_width": 100,
        "display_depth": None,
        "show_position": True,
        "auto_uppercase": True,
        "field_filters": {}
    }


class LinuxTriageSession:
    """Interactive session for triaging Linux CVEs"""

    def __init__(self, project_path: str = None, config: Optional[Dict] = None):
        """
        Initialize the triage session.

        Args:
            project_path: Path to project directory (defaults to proj_file_path)
            config: Optional configuration dictionary (defaults to triage_config)
        """
        self.project_path = project_path or projConfig.proj_file_path
        self.nvd_json_path = os.path.join(self.project_path, "nvd_response", "linux.json")

        # Use provided config or default
        self.config = config or triage_config

        # Verify the JSON file exists
        if not os.path.exists(self.nvd_json_path):
            raise FileNotFoundError(f"NVD response file not found: {self.nvd_json_path}")

        # Load NVD data
        print(f"Loading NVD data from: {self.nvd_json_path}")
        self.nvd_cves = NvdRespCves(self.nvd_json_path)
        print(f"Loaded {len(self.nvd_cves.cves)} CVEs from NVD response")

        # Show display mode
        if self.config.get("show_detail"):
            print(f"Display mode: Filtered (showing {len(self.config['show_detail'])} fields)")
        else:
            print(f"Display mode: Full (showing all fields)")

        # Load unfixed CVEs from database
        self.db_cves = self._load_unfixed_cves()
        print(f"Found {len(self.db_cves)} unfixed Linux CVEs in database")

        # Import TriageLinux here after proj_file_path is already set
        from ..cvescan.triageLinuxCves import TriageLinux

        # Create TriageLinux object for automated triage
        self.triage_linux = TriageLinux()
        print("TriageLinux initialized for automated component matching")

        # Current position in CVE list
        self.current_index = 0

    def _load_unfixed_cves(self) -> List[str]:
        """
        Load all CVE IDs for Linux package with state = 'Unfixed' from database.

        Returns:
            List of CVE IDs
        """
        select_args = {
            'table': 'cves',
            'cols': 'cveid',
            'where': "pkgname eq 'linux' AND state eq 'Unfixed'",
            'sortby': 'cveid ASC'
        }

        try:
            results = select_from_db(select_args, engine=get_project_engine())
            cve_ids = [row['cveid'] for row in results if row.get('cveid')]
            return cve_ids
        except Exception as e:
            print(f"Error loading CVEs from database: {e}")
            return []

    def find_cve_in_nvd(self, cve_id: str) -> Dict[str, Any]:
        """
        Find CVE details in NVD response data.

        Args:
            cve_id: CVE identifier (e.g., 'CVE-2024-1234')

        Returns:
            CVE object from NVD data, or None if not found
        """
        for cve_entry in self.nvd_cves.cves:
            if cve_entry.get('cve', {}).get('id') == cve_id:
                return cve_entry
        return None

    def filter_metrics_to_newest(self, metrics: Dict[str, Any]) -> Dict[str, Any]:
        """
        Filter metrics dictionary to show only the most recent CVSS version.

        CVSS version priority (newest to oldest):
        - cvssMetricV40, cvssMetricV4_0
        - cvssMetricV31, cvssMetricV3_1
        - cvssMetricV30, cvssMetricV3_0, cvssMetricV3
        - cvssMetricV2

        Args:
            metrics: Full metrics dictionary

        Returns:
            Filtered metrics with only the newest version
        """
        if not metrics:
            return metrics

        # Define version priority (highest to lowest)
        version_priority = [
            'cvssMetricV40', 'cvssMetricV4_0',
            'cvssMetricV31', 'cvssMetricV3_1',
            'cvssMetricV30', 'cvssMetricV3_0', 'cvssMetricV3',
            'cvssMetricV2'
        ]

        # Find the newest available version
        for version_key in version_priority:
            if version_key in metrics and metrics[version_key]:
                return {version_key: metrics[version_key]}

        # If no known version found, return original
        return metrics

    def filter_cve_data(self, cve_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Filter CVE data based on config show_detail settings.

        Supports wildcards:
        - "metrics*" - Show only the most recent CVSS version

        Args:
            cve_data: Full CVE data object

        Returns:
            Filtered CVE data containing only specified fields
        """
        show_detail = self.config.get("show_detail")

        if not show_detail:
            # No filtering - return full data
            return cve_data

        # Extract the cve object
        cve_obj = cve_data.get('cve', {})

        # Build filtered cve object with only requested fields
        filtered_cve = {}

        for field in show_detail:
            # Handle wildcard patterns
            if field == 'metrics*':
                # Special handling for metrics* - show newest version only
                if 'metrics' in cve_obj:
                    filtered_metrics = self.filter_metrics_to_newest(cve_obj['metrics'])
                    filtered_cve['metrics'] = filtered_metrics
            elif field in cve_obj:
                value = cve_obj[field]

                # Apply field filters if configured
                field_filters = self.config.get("field_filters", {})
                if field in field_filters and callable(field_filters[field]):
                    try:
                        value = field_filters[field](value)
                    except Exception as e:
                        print(f"Warning: Filter for '{field}' failed: {e}")

                filtered_cve[field] = value

        return {'cve': filtered_cve}

    async def display_cve(self, cve_id: str):
        """
        Display CVE details using pprint (filtered by config if specified).
        Automatically runs triage and displays results.

        Args:
            cve_id: CVE identifier to display
        """
        print("\n" + "=" * 80)
        print(f"CVE ID: {cve_id}")
        if self.config.get("show_position", True):
            print(f"Position: {self.current_index + 1} of {len(self.db_cves)}")
        print("=" * 80)

        cve_data = self.find_cve_in_nvd(cve_id)

        if cve_data:
            # Filter data based on config
            filtered_data = self.filter_cve_data(cve_data)

            # Determine header text
            if self.config.get("show_detail"):
                fields = ", ".join(self.config["show_detail"])
                print(f"\nCVE Details from NVD (showing: {fields}):")
            else:
                print("\nFull CVE Details from NVD:")

            print("-" * 80)

            # Display with config settings
            width = self.config.get("display_width", 100)
            depth = self.config.get("display_depth", None)
            pprint(filtered_data, width=width, depth=depth, sort_dicts=False)
        else:
            print(f"\nWARNING: CVE {cve_id} not found in NVD response data!")

        print("\n" + "=" * 80)

        # Automatically run triage and display results (no database update)
        await self.auto_triage_display(cve_id)

    async def auto_triage_display(self, cve_id: str) -> None:
        """
        Automatically run triage and display results (no database update).

        Args:
            cve_id: CVE identifier to triage
        """
        try:
            # Check if CVE has been modified in NVD
            cve_nvd_data = self.find_cve_in_nvd(cve_id)
            if cve_nvd_data:
                nvd_last_modified = cve_nvd_data.get('cve', {}).get('lastModified')

                # Get database record (column name is 'lastchanged' in database)
                select_args = {
                    'table': 'cves',
                    'cols': 'lastchanged',
                    'where': f"cveid eq '{cve_id}' AND pkgname eq 'linux'"
                }
                db_records = select_from_db(select_args, engine=get_project_engine())

                if db_records and len(db_records) > 0:
                    db_last_changed = db_records[0].get('lastchanged')
                    
                    # Compare modification dates (string comparison works for ISO 8601 format)
                    if nvd_last_modified and db_last_changed:
                        if nvd_last_modified > db_last_changed:
                            print(f"\n⚠ Modified: {nvd_last_modified} (DB: {db_last_changed})")

            print(f"\n[Auto-triage: {cve_id}...] ", end='', flush=True)

            # Call the async triage method
            result = await self.triage_linux.triage(cve_id)

            if result:
                # Component match found - would be filtered
                comment = f"N/A the package or package option is not used - {result}"
                print(f"\n✓ Triage Result: Component match found")
                print(f"  Component: {result}")
                print(f"  Status: Would be FILTERED as '{comment}'")
            else:
                # No component match - keep as Unfixed
                print(f"No component match, CVE remains UNFIXED")

        except Exception as e:
            print(f"\n  Error during auto-triage: {e}")

    async def triage_and_update_cve(self, cve_id: str) -> None:
        """
        Triage a CVE using TriageLinux and update database if applicable.

        Args:
            cve_id: CVE identifier to triage
        """
        try:
            print(f"\n[Triaging {cve_id}...] ", end='', flush=True)

            # Call the async triage method
            result = await self.triage_linux.triage(cve_id)

            if result:
                # Component match found - filter the CVE
                comment = f"N/A the package or package option is not used - {result}"

                print(f"\n✓ Component match found: {result}")
                print(f"  Recommendation: Filter as '{comment}'")

                # Get database access mode from config (default to "prompt")
                db_access = self.config.get("db_access", "prompt")

                # Handle different database access modes
                if db_access == "dry_run":
                    # Dry run mode - display what would be done without updating database
                    print(f"\n  [DRY RUN MODE] Database would be updated as follows:")
                    print(f"    Table: cves")
                    print(f"    Set: state='Filtered', reason=1, comment='{comment}'")
                    print(f"    Where: cveid eq '{cve_id}' AND pkgname eq 'linux'")
                    print(f"  [DRY RUN MODE] No changes made to database")
                    return

                elif db_access == "prompt":
                    # Prompt mode - ask user for confirmation
                    response = input("\n  Update database as Filtered? (y/n): ").strip().lower()
                    if response not in ['y', 'yes']:
                        print("  Skipped database update")
                        return

                elif db_access == "run":
                    # Run mode - proceed without prompting
                    print(f"  Proceeding with database update...")

                else:
                    # Invalid mode - default to prompt
                    print(f"  Warning: Invalid db_access mode '{db_access}', defaulting to 'prompt'")
                    response = input("\n  Update database as Filtered? (y/n): ").strip().lower()
                    if response not in ['y', 'yes']:
                        print("  Skipped database update")
                        return

                print(f"  Updating CVE to Filtered state...")

                # Update database
                update_args = {
                    'table': 'cves',
                    'set': {
                        'state': 'Filtered',
                        'reason': 1,
                        'comment': comment
                    },
                    'where': f"cveid eq '{cve_id}' AND pkgname eq 'linux'"
                }

                rows_updated = update_db(update_args, engine=get_project_engine())

                if rows_updated > 0:
                    print(f"  ✓ CVE updated: state='Filtered', reason={update_args['set']['reason']}, comment='{comment}'")
                    print(f"  ✓ Database updated successfully ({rows_updated} row(s) affected)")
                else:
                    print(f"  Warning: No rows updated (CVE may not exist in database)")
            else:
                # No component match - keep as Unfixed
                print(f" No component match found, keeping as Unfixed")

        except Exception as e:
            print(f"\nError during triage: {e}")
            import traceback
            traceback.print_exc()

    async def run_triage_to_end(self) -> None:
        """
        Run triage from current CVE to end of list.
        Respects db_access configuration mode.
        """
        if not self.db_cves:
            print("No CVEs to triage")
            return

        start_index = self.current_index
        total_cves = len(self.db_cves)

        print(f"\n{'='*80}")
        print(f"Running triage from position {start_index + 1} to {total_cves}")
        print(f"Database access mode: {self.config.get('db_access', 'prompt')}")
        print(f"{'='*80}\n")

        # Confirm if in prompt or run mode
        db_access = self.config.get("db_access", "prompt")
        if db_access in ["prompt", "run"]:
            response = input(f"This will triage {total_cves - start_index} CVEs. Continue? (y/n): ").strip().lower()
            if response not in ['y', 'yes']:
                print("Cancelled by user")
                return

        processed = 0
        filtered = 0
        modified = 0

        # Process CVEs from current position to end
        # Note: As CVEs get filtered, the list shrinks, so we always process at current_index
        while self.current_index < len(self.db_cves):
            cve_id = self.db_cves[self.current_index]
            original_count = len(self.db_cves)

            print(f"\n[{processed + 1}/{total_cves - start_index}] Processing {cve_id}...")

            # Check if CVE has been modified in NVD
            cve_nvd_data = self.find_cve_in_nvd(cve_id)
            if cve_nvd_data:
                nvd_last_modified = cve_nvd_data.get('cve', {}).get('lastModified')

                # Get database record (column name is 'lastchanged' in database)
                select_args = {
                    'table': 'cves',
                    'cols': 'lastchanged',
                    'where': f"cveid eq '{cve_id}' AND pkgname eq 'linux'"
                }
                db_records = select_from_db(select_args, engine=get_project_engine())

                if db_records and len(db_records) > 0:
                    db_last_changed = db_records[0].get('lastchanged')

                    # Compare modification dates (string comparison works for ISO 8601 format)
                    if nvd_last_modified and db_last_changed:
                        if nvd_last_modified > db_last_changed:
                            modified += 1
                            print(f"  ⚠ Modified: {nvd_last_modified} (DB: {db_last_changed})")

            # Triage this CVE
            await self.triage_and_update_cve(cve_id)

            processed += 1

            # Reload the CVE list to get updated data from database
            self.db_cves = self._load_unfixed_cves()
            new_count = len(self.db_cves)

            # Check if CVE was filtered (list got smaller after reload)
            if new_count < original_count:
                filtered += 1
                # CVE was removed, don't increment index (next CVE is now at same index)
            else:
                # CVE was not filtered, move to next
                self.current_index += 1

        # Summary
        print(f"\n{'='*80}")
        print(f"Triage Complete")
        print(f"  Total processed: {processed}")
        print(f"  Filtered: {filtered}")
        print(f"  Modified (NVD newer): {modified}")
        print(f"  Remaining unfixed: {len(self.db_cves)}")
        print(f"{'='*80}\n")

    def show_navigation_help(self):
        """Display navigation commands."""
        print("\nNavigation Commands:")
        print("  n, next    - Next CVE")
        print("  p, prev    - Previous CVE")
        print("  g <num>    - Go to CVE number (1-based)")
        print("  f, find    - Search for CVE by ID")
        print("  t, triage  - Auto-triage current CVE (check component match)")
        print("  r, run     - Run triage from current CVE to end (db_access controlled)")
        print("  s          - Show current position")
        print("  l          - List all CVE IDs")
        print("  h, help    - Show this help")
        print("  q, quit    - Exit")
        print()

    def list_all_cves(self):
        """Display list of all CVE IDs with numbering."""
        print("\nAll Unfixed Linux CVEs:")
        print("-" * 80)
        for i, cve_id in enumerate(self.db_cves, 1):
            marker = " --> " if i == self.current_index + 1 else "     "
            print(f"{marker}{i:4d}. {cve_id}")
        print("-" * 80)
        print(f"Total: {len(self.db_cves)} CVEs")

    async def search_cve(self): 
        """
        Search for a CVE by ID Search in NVD data and display its details.
        Prompts user for CVE ID input.
        """
        try:
            cve_id = input("\nEnter CVE ID (e.g., CVE-2024-1234): ").strip()

            # Auto-uppercase if configured
            if self.config.get("auto_uppercase", True):
                cve_id = cve_id.upper()

            if not cve_id:
                print("No CVE ID entered.")
                return

            # Validate format (basic check)
            if not cve_id.startswith('CVE-'):
                print("Invalid format. CVE ID should start with 'CVE-'")
                return

            # Search in NVD data
            cve_data = self.find_cve_in_nvd(cve_id)

            if not cve_data:
                print(f"\nCVE {cve_id} not found in NVD response data.")
                print("This CVE may not exist or may not be in the linux.json file.")
                return

            # Check if it's in the unfixed list
            in_unfixed = cve_id in self.db_cves
            if in_unfixed:
                position = self.db_cves.index(cve_id) + 1
                print(f"\n✓ CVE found in unfixed list (Position: {position} of {len(self.db_cves)})")
            else:
                print(f"\n✓ CVE found in NVD data (not in unfixed list - may be Fixed/Filtered/Ignored)")

            # Filter data based on config
            filtered_data = self.filter_cve_data(cve_data)

            # Display the CVE details
            print("\n" + "=" * 80)
            print(f"CVE ID: {cve_id}")
            if in_unfixed:
                print(f"Status: Unfixed (Position: {position} of {len(self.db_cves)})")
            else:
                print(f"Status: Not in unfixed list")
            print("=" * 80)

            # Determine header text
            if self.config.get("show_detail"):
                fields = ", ".join(self.config["show_detail"])
                print(f"\nCVE Details from NVD (showing: {fields}):")
            else:
                print("\nFull CVE Details from NVD:")

            print("-" * 80)

            # Display with config settings
            width = self.config.get("display_width", 100)
            depth = self.config.get("display_depth", None)
            pprint(filtered_data, width=width, depth=depth, sort_dicts=False)

            print("\n" + "=" * 80)

            # Automatically run triage and display results (no database update)
            await self.auto_triage_display(cve_id)

            # Ask if user wants to jump to this CVE (if it's in unfixed list)
            if in_unfixed:
                response = input(f"\nJump to this CVE? (y/n): ").strip().lower()
                if response in ['y', 'yes']:
                    self.current_index = self.db_cves.index(cve_id)
                    print(f"Jumped to position {self.current_index + 1}")

        except KeyboardInterrupt:
            print("\nSearch cancelled.")
        except Exception as e:
            print(f"Error during search: {e}")

    async def run(self):
        """Run the interactive triage session."""
        if not self.db_cves:
            print("No unfixed Linux CVEs found in database.")
            return

        print("\n" + "=" * 80)
        print("Linux CVE Triage Session")
        print("=" * 80)
        self.show_navigation_help()

        # Display first CVE
        await self.display_cve(self.db_cves[self.current_index])

        # Interactive loop
        while True:
            try:
                command = input("\nCommand [n/p/g/f/t/r/s/l/h/q]: ").strip().lower()

                if not command:
                    continue

                # Parse command
                parts = command.split()
                cmd = parts[0]

                if cmd in ['q', 'quit', 'exit']:
                    print("Exiting triage session.")
                    break

                elif cmd in ['n', 'next']:
                    if self.current_index < len(self.db_cves) - 1:
                        self.current_index += 1
                        await self.display_cve(self.db_cves[self.current_index])
                    else:
                        print("Already at last CVE.")

                elif cmd in ['p', 'prev', 'previous']:
                    if self.current_index > 0:
                        self.current_index -= 1
                        await self.display_cve(self.db_cves[self.current_index])
                    else:
                        print("Already at first CVE.")

                elif cmd in ['g', 'goto']:
                    if len(parts) < 2:
                        print("Usage: g <number>")
                        continue
                    try:
                        target = int(parts[1])
                        if 1 <= target <= len(self.db_cves):
                            self.current_index = target - 1
                            await self.display_cve(self.db_cves[self.current_index])
                        else:
                            print(f"Number must be between 1 and {len(self.db_cves)}")
                    except ValueError:
                        print("Invalid number")

                elif cmd in ['f', 'find', 'search']:
                    await self.search_cve()

                elif cmd in ['t', 'triage']:
                    if self.db_cves:
                        current_cve = self.db_cves[self.current_index]
                        await self.triage_and_update_cve(current_cve)
                        # Re-check position if CVE was removed
                        if current_cve not in self.db_cves:
                            # CVE was filtered, adjust position
                            if self.current_index >= len(self.db_cves):
                                self.current_index = max(0, len(self.db_cves) - 1)
                            # Display next CVE if available
                            if self.db_cves:
                                print(f"\nMoving to next CVE...")
                                await self.display_cve(self.db_cves[self.current_index])
                            else:
                                print("\nNo more unfixed CVEs!")
                    else:
                        print("No CVEs available for triage")

                elif cmd in ['r', 'run']:
                    await self.run_triage_to_end()
                    # After running to end, reload CVE list and adjust position
                    if self.db_cves:
                        if self.current_index >= len(self.db_cves):
                            self.current_index = max(0, len(self.db_cves) - 1)
                        if self.db_cves:
                            await self.display_cve(self.db_cves[self.current_index])
                    else:
                        print("\nNo more unfixed CVEs!")

                elif cmd in ['s', 'status', 'show']:
                    print(f"\nCurrent position: {self.current_index + 1} of {len(self.db_cves)}")
                    print(f"Current CVE: {self.db_cves[self.current_index]}")

                elif cmd in ['l', 'list']:
                    self.list_all_cves()

                elif cmd in ['h', 'help']:
                    self.show_navigation_help()

                elif cmd in ['d', 'redisplay']:
                    await self.display_cve(self.db_cves[self.current_index])

                else:
                    print(f"Unknown command: {command}")
                    print("Type 'h' for help")

            except KeyboardInterrupt:
                print("\n\nInterrupted. Type 'q' to quit.")
            except Exception as e:
                print(f"Error: {e}")


def main():
    """Main entry point for standalone execution."""
    import argparse

    parser = argparse.ArgumentParser(
        description='Interactive Linux CVE Triage Tool',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Use project alias
  python -m vms.util.runLinuxTriage --project Test1
  python -m vms.util.runLinuxTriage --project "Explorer II"

  # Use default project from projConfig
  python -m vms.util.runLinuxTriage
        """
    )

    parser.add_argument(
        '--project', '-p',
        help='Project alias (e.g., "Test1", "Explorer II") - will lookup database and path automatically'
    )

    args = parser.parse_args()

    # Setup project from alias if specified
    project_path = None
    if args.project:
        proj_alias = args.project
        print(f"Setting up project: {proj_alias}")

        # Convert alias to directory name (replace spaces with underscores)
        proj_dir = proj_alias.replace(' ', '_')

        # Derive full path to project directory using relative path from util directory
        # Current file is in vms/util/, so projects are at ../../projects/{proj_dir}/
        current_dir = os.path.dirname(os.path.abspath(__file__))
        project_path = os.path.normpath(os.path.join(current_dir, '..', '..', 'projects', proj_dir))

        # Ensure trailing slash for consistency with other modules
        if not project_path.endswith('/'):
            project_path = project_path + '/'

        # Set this in projConfig.proj_file_path so other modules use the same project dir
        from .. import projConfig
        projConfig.proj_file_path = project_path
        print(f"Project path: {project_path}")

        # Query the projects table to get the database name
        from ..db import select_from_db, set_project_db, admin_engine

        select_args = {
            'table': 'projects',
            'cols': 'dbname',
            'where': f"alias eq '{proj_alias}'"
        }

        try:
            results = select_from_db(select_args, engine=admin_engine)
            if results and len(results) > 0:
                dbname = results[0].get('dbname')
                if dbname:
                    print(f"Project database: {dbname}")
                    set_project_db(dbname)
                else:
                    print(f"Error: No database name found for project '{proj_alias}'")
                    sys.exit(1)
            else:
                print(f"Error: Project '{proj_alias}' not found in projects table")
                sys.exit(1)
        except Exception as e:
            print(f"Error querying projects table: {e}")
            sys.exit(1)

    # Create and run triage session
    try:
        session = LinuxTriageSession(project_path=project_path)
        asyncio.run(session.run())
    except FileNotFoundError as e:
        print(f"Error: {e}")
        sys.exit(1)
    except Exception as e:
        print(f"Unexpected error: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)


if __name__ == "__main__":
    main()
