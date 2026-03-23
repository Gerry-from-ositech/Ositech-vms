"""
CVE Scanner integration for Reflex VMS application.
Provides async scanning functions that integrate cvescan modules with command system.
"""
from typing import Dict, Any
from .cvescan import vulnerabilityScanner, packageScanner
from . import projConfig
import os


async def scan_for_cves(params: Dict[str, Any], update_status):
    """
    Backend function for CVE scanning with three modes:

    Mode 1 - Scan all packages:
        params = {'pkgs': 'all'}

    Mode 2 - Scan specific package:
        params = {'pkgs': 'package_name'}

    Mode 3 - Scan with custom CPE:
        params = {'pkgs': 'pkg_name', 'cpe': 'cpe_string', 'version': 'x.y.z'}

    Args:
        params: Dict with scanning parameters
        update_status: Callback function for status updates (from commands.put_status)

    Returns:
        Dict with scan results:
        - Mode 1/2: {"new_cve_count": int}
        - Mode 3: {"numOfCves": int}
        - Error: {"Failed": "error message"}
    """

    # Validate proj_file_path is configured
    if not projConfig.proj_file_path:
        update_status("ERROR: Project not configured (proj_file_path not set)")
        return {"Failed": "Project configuration missing"}

    # Ensure project directory exists
    if not os.path.exists(projConfig.proj_file_path):
        update_status(f"Creating project directory: {projConfig.proj_file_path}")
        os.makedirs(projConfig.proj_file_path, exist_ok=True)

    # Validate params
    if 'pkgs' not in params:
        return {"Failed": "Invalid parameters: 'pkgs' field required"}

    try:
        # Mode 3: Custom CPE scan
        if 'cpe' in params and params['cpe']:
            if 'version' not in params:
                return {"Failed": "Invalid parameters: 'version' required with 'cpe'"}

            pkg_name = params['pkgs']
            cpe = params['cpe']
            version = params['version']

            update_status(f"Starting custom CPE scan for {pkg_name}")
            scanner = packageScanner.PackageVulnScanner(
                pkg_name, cpe, version, update_status
            )
            count = await scanner.ScanPackage()

            if count is False:  # Failed scan
                return {"Failed": f"Scan failed for {pkg_name}"}

            update_status(f"{count} CVEs found for {pkg_name} Ver. {version}")
            return {"numOfCves": count}

        # Mode 1 or 2: VulnScanner
        else:
            pkg_name = params['pkgs']

            if pkg_name.lower() == 'all':
                update_status("Starting scan of all packages...")
            else:
                update_status(f"Starting scan of package: {pkg_name}")

            scanner = vulnerabilityScanner.VulnScanner(pkg_name, update_status)
            count = await scanner.PerformScan()

            if count == -1:  # Error indicator
                return {"Failed": "Scan failed - check logs"}

            return {"new_cve_count": count}

    except Exception as e:
        error_msg = f"Exception during scan or analyze: {str(e)}"
        update_status(error_msg)
        return {"Failed": error_msg}
