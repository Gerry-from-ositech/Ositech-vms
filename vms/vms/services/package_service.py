"""
Package Service Module

This module provides business logic for package operations,
including retrieving active packages and formatting package lists.
"""

from typing import Dict, List
from ..db import get_project_engine, get_active_packages


class PackageService:
    """Service for package operations."""

    def __init__(self, engine=None):
        """
        Initialize PackageService with optional custom database engine.

        Args:
            engine: SQLAlchemy engine to use (defaults to project_engine)
        """
        self.engine = engine if engine is not None else get_project_engine()

    def get_active_packages(self) -> Dict[str, str]:
        """
        Get packages with CVEs.

        Returns:
            Dictionary mapping package names to versions
        """
        try:
            packages_dict = get_active_packages(engine=self.engine)
            return packages_dict
        except Exception as e:
            print(f"[ERROR] PackageService.get_active_packages: {str(e)}")
            return {}

    def get_package_list_for_display(self) -> List[str]:
        """
        Get formatted package list for UI dropdowns.

        Returns:
            List of formatted package strings like "packagename (vX.Y.Z)"
        """
        try:
            packages_dict = self.get_active_packages()

            # Format as "packagename (vX.Y.Z)"
            package_list = [
                f"{pkg} (v{version})"
                for pkg, version in sorted(packages_dict.items())
            ]

            return package_list
        except Exception as e:
            print(f"[ERROR] PackageService.get_package_list_for_display: {str(e)}")
            return []
