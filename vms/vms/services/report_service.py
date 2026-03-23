"""
Report Service Module

This module provides business logic for statistics calculation and report generation,
including CVE statistics and HTML vulnerability reports.
"""

from typing import Dict, Any
from ..db import (
    get_project_engine,
    get_cves_stats,
    format_cves_stats_report,
    CveStats
)
from ..make_report_html import make_html_report
from .. import projConfig
from datetime import datetime
import os


class ReportService:
    """Service for statistics and report generation."""

    def __init__(self, engine=None):
        """
        Initialize ReportService with optional custom database engine.

        Args:
            engine: SQLAlchemy engine to use (defaults to project_engine)
        """
        self.engine = engine if engine is not None else get_project_engine()
        print(f"[DEBUG] ReportService DB engine = {self.engine}")

    def generate_stats_report(self, include_scan_time: bool = True) -> str:
        """
        Generate formatted CVE statistics report.

        Args:
            include_scan_time: Whether to include last scan time in report

        Returns:
            Formatted statistics report string
        """
        try:
            # Get statistics from database
            stats = get_cves_stats(engine=self.engine)

            # Format report with current date
            current_date = datetime.now().strftime("%Y-%m-%d")

            # Read last scan time if requested
            last_scan = 'Unknown'
            if include_scan_time:
                last_scan = self.get_last_scan_time()

            # Generate formatted report
            report = format_cves_stats_report(stats, current_date, last_scan)

            return report
        except Exception as e:
            print(f"[ERROR] ReportService.generate_stats_report: {str(e)}")
            return f"Error getting CVE statistics: {str(e)}\n"

    def get_cve_stats(self) -> CveStats:
        """
        Get CVE statistics object directly.

        Returns:
            CveStats object containing statistics data
        """
        try:
            stats = get_cves_stats(engine=self.engine)
            return stats
        except Exception as e:
            print(f"[ERROR] ReportService.get_cve_stats: {str(e)}")
            return None

    def create_html_report(self, project_dir: str,
                          project_name: str) -> Dict[str, Any]:
        """
        Generate HTML vulnerability report.

        Args:
            project_dir: Project directory path
            project_name: Project name for URL construction

        Returns:
            Dictionary with keys:
                - success (bool): True if successful
                - filename (str): Report filename
                - url (str): URL to access the report
                - error (str): Error message if failed
                - report_path (str): Full path to report file
        """
        try:
            # Generate the HTML report
            report_path = make_html_report(
                proj_file_path=f"{project_dir}/",
                engine=self.engine
            )

            # Extract just the project name from path if needed
            if project_name.startswith('proj-'):
                project_name = project_name[5:]

            # Extract report filename
            report_filename = os.path.basename(report_path)

            # Build URL - Reflex serves .web/public/ as root
            report_url = f"/projects/{project_name}/reports/{report_filename}"

            return {
                'success': True,
                'filename': report_filename,
                'url': report_url,
                'report_path': report_path,
                'error': ''
            }
        except Exception as e:
            print(f"[ERROR] ReportService.create_html_report: {str(e)}")
            return {
                'success': False,
                'filename': '',
                'url': '',
                'report_path': '',
                'error': str(e)
            }

    def get_last_scan_time(self, scan_time_file: str = 'current_scan_time') -> str:
        """
        Read last scan time from file.

        Args:
            scan_time_file: Path to scan time file

        Returns:
            Last scan time string, or 'Unknown' if file doesn't exist
        """
        fn = f'{projConfig.proj_file_path}{scan_time_file}'
        try:
            if os.path.exists(fn):
                with open(fn) as fp:
                    return fp.read().strip()
            return 'Unknown'
        except Exception as e:
            print(f"[ERROR] ReportService.get_last_scan_time: {str(e)}")
            return 'Unknown'
