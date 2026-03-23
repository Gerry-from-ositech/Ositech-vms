"""
CVE Service Module

This module provides business logic for CVE data operations,
including retrieval, filtering, searching, and state updates.
"""

from typing import List, Dict, Any, Optional, Tuple
from ..db import (
    get_project_engine,
    get_pkg_cves_with_state,
    get_active_packages,
    update_db
)


class CVEService:
    """Service for CVE data operations and triage."""

    def __init__(self, engine=None):
        """
        Initialize CVEService with optional custom database engine.

        Args:
            engine: SQLAlchemy engine to use (defaults to project_engine)
        """
        self.engine = engine if engine is not None else get_project_engine()

    def get_packages_with_cves(self) -> List[str]:
        """
        Get sorted list of package names that have CVEs.

        Returns:
            List of package names sorted alphabetically
        """
        try:
            packages_dict = get_active_packages(engine=self.engine)
            # Sort package names
            package_names = sorted(packages_dict.keys())
            return package_names
        except Exception as e:
            print(f"[ERROR] CVEService.get_packages_with_cves: {str(e)}")
            return []

    def get_cves_by_package_and_state(self, package: str,
                                     state: str) -> List[Dict[str, Any]]:
        """
        Get CVEs for a package filtered by state (Unfixed/Filtered/Fixed).

        Args:
            package: Package name
            state: CVE state filter

        Returns:
            List of CVE dictionaries with cveid, basescore, baseseverity,
            attackvector, comment fields
        """
        try:
            # Get CVEs from database (returns list of tuples)
            cve_list = get_pkg_cves_with_state(package, state, engine=self.engine)

            # Convert list of tuples to list of dicts
            cve_dicts = [
                {
                    "cveid": cve[0],
                    "basescore": cve[1],
                    "baseseverity": cve[2],
                    "attackvector": cve[3],
                    "comment": cve[4]
                }
                for cve in cve_list
            ]

            return cve_dicts
        except Exception as e:
            print(f"[ERROR] CVEService.get_cves_by_package_and_state: {str(e)}")
            return []

    def search_cve_by_id(self, cve_id: str,
                         cve_data: List[Dict]) -> Tuple[int, str]:
        """
        Search for CVE in dataset (case-insensitive).

        Args:
            cve_id: CVE ID to search for
            cve_data: List of CVE dictionaries to search in

        Returns:
            Tuple of (index, message) where index is -1 if not found
        """
        search_id = cve_id.strip().upper()

        if not search_id:
            return (-1, "")

        # Search in CVE data
        for index, cve in enumerate(cve_data):
            cveid = cve.get("cveid", "").upper()
            if search_id in cveid or cveid == search_id:
                return (index, f"Found: {cve.get('cveid', '')}")

        # Not found
        return (-1, f"{search_id} not found in current list")

    def update_cve_state(self, cve_id: str, package: str,
                        new_state: str, reason: int = 0, comment: str = "") -> bool:
        """
        Update CVE state, reason, and comment in the database.

        Args:
            cve_id: CVE ID
            package: Package name
            new_state: New state (e.g., 'Filtered', 'Fixed', 'Unfixed')
            reason: Reason code (1=Not Applicable, 2=Low Risk, 3=Other)
            comment: Optional comment

        Returns:
            True if successful, False otherwise
        """
        try:
            result = update_db({
                'table': 'cves',
                'set': {'state': new_state, 'reason': reason, 'comment': comment},
                'where': f"cveid eq '{cve_id}' AND pkgname eq '{package}'"
            }, engine=self.engine)

            return result > 0
        except Exception as e:
            print(f"[ERROR] CVEService.update_cve_state: {str(e)}")
            return False

    def update_cve_comment(self, cve_id: str, package: str,
                          comment: str) -> bool:
        """
        Update CVE comment only (preserve state).

        Args:
            cve_id: CVE ID
            package: Package name
            comment: Comment to update

        Returns:
            True if successful, False otherwise
        """
        try:
            result = update_db({
                'table': 'cves',
                'set': {'comment': comment},
                'where': f"cveid eq '{cve_id}' AND pkgname eq '{package}'"
            }, engine=self.engine)

            return result > 0
        except Exception as e:
            print(f"[ERROR] CVEService.update_cve_comment: {str(e)}")
            return False

    def get_package_version(self, package: str) -> str:
        """
        Get version for a specific package.

        Args:
            package: Package name

        Returns:
            Package version string, or empty string if not found
        """
        try:
            packages_dict = get_active_packages(engine=self.engine)
            return packages_dict.get(package, "")
        except Exception as e:
            print(f"[ERROR] CVEService.get_package_version: {str(e)}")
            return ""
