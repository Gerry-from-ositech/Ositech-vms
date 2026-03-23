"""
Command execution system for long-running tasks.

Provides a 3-command sequence pattern:
1. command_start(name, params) - Initiates task execution
2. command_status() - Returns status messages from Queue
3. command_result() - Returns final task result

Tasks run asynchronously in the background and communicate via Queue.
Frontend polls command_status() at 1-second intervals for real-time updates.
"""

import asyncio
from queue import Queue
from typing import Dict, Any
from . import scanner

# Global state for command execution
_status_queue = Queue()
_task_result = {}
_task_running = False


def command_start(command_name: str, params: Dict[str, Any]) -> Dict[str, Any]:
    """
    Start command execution.

    Args:
        command_name: Name of the command to execute
        params: Dict of command-specific parameters

    Returns:
        {'status': 'running'} - Task started successfully
        {'status': 'failed', 'error': '...'} - Invalid command/parameters
        {'status': 'completed', 'result': {...}} - Task completed immediately
    """
    global _task_running, _task_result

    # Clear previous state
    while not _status_queue.empty():
        _status_queue.get()
    _task_result = {}

    if command_name == 'scan_all_packages':
        # Real CVE scan of all packages
        _task_running = True
        scan_params = {'pkgs': 'all'}
        asyncio.create_task(run_cve_scan_task(scan_params))
        return {'status': 'running'}

    elif command_name == 'scan_single_package':
        # Short task simulation
        _task_running = True
        asyncio.create_task(simulate_short_scan_task())
        return {'status': 'running'}

    elif command_name == 'scan_package_version':
        # Package version scan task using PackageVulnScanner
        _task_running = True
        asyncio.create_task(run_package_version_scan_task(params))
        return {'status': 'running'}

    elif command_name == 'scan_for_cves':
        # CVE scanning task
        _task_running = True
        asyncio.create_task(run_cve_scan_task(params))
        return {'status': 'running'}

    elif command_name == 'get_scan_history':
        # Get scan history (synchronous, returns immediately)
        _task_running = True
        asyncio.create_task(run_scan_history_task(params))
        return {'status': 'running'}

    else:
        return {'status': 'failed', 'error': f'Unknown command: {command_name}'}


def command_status() -> str:
    """
    Get next status message from queue.

    Returns:
        '' - No message available
        'message\\n' - Status message with trailing newline
        'completed' or 'failed' - Signals task completion/failure
    """
    if _status_queue.empty():
        return ''
    return _status_queue.get()


def command_result() -> Dict[str, Any]:
    """
    Get final result from completed task.

    Returns:
        Dict with task-specific result data
    """
    global _task_running
    _task_running = False
    return _task_result.copy()


def put_status(message: str):
    """
    Task puts status message in queue for frontend polling.
    Automatically adds trailing newline if not present.

    Args:
        message: Status message to send to frontend
    """
    if not message.endswith('\n'):
        message += '\n'
    _status_queue.put(message)


async def simulate_long_scan_task():
    """
    Simulate long-running task: Scan all packages (1+ minute).

    - Reads active packages from database
    - Processes each with random delays (0.5-2 seconds)
    - Sends frequent status updates
    - Limits to 30 packages for reasonable runtime
    """
    global _task_result

    try:
        put_status("Starting scan of all packages...")
        await asyncio.sleep(1)

        # Import here to avoid circular imports
        from .db import get_active_packages, project_engine

        put_status("Reading active packages from database...")
        await asyncio.sleep(2)

        # Get active packages - returns dict {pkgname: version}
        packages = get_active_packages(engine=project_engine)
        total_packages = len(packages)

        put_status(f"Found {total_packages} active packages with CVEs")
        await asyncio.sleep(1)

        # Process packages with random delays
        import random

        # Convert dict to list and limit to 30 packages for reasonable execution time
        package_list = list(packages.items())[:30]
        packages_to_process = len(package_list)

        for i, (pkgname, version) in enumerate(package_list, 1):
            # Send status update for each package
            put_status(f"[{i}/{packages_to_process}] {pkgname} (v{version})")

            # Random delay between 0.5-2 seconds to simulate processing
            delay = random.uniform(0.5, 2.0)
            await asyncio.sleep(delay)

        # Task completed successfully
        put_status("Scan completed successfully")
        _task_result = {
            'status': 'success',
            'packages_scanned': packages_to_process,
            'total_packages': total_packages
        }
        put_status("completed")

    except Exception as e:
        # Task failed with error
        put_status(f"Error during scan: {str(e)}")
        _task_result = {'status': 'error', 'error': str(e)}
        put_status("failed")


async def simulate_short_scan_task():
    """
    Simulate short task: Quick package count (< 5 seconds).

    - Reads package count from database
    - Minimal processing
    - Returns immediately
    """
    global _task_result

    try:
        put_status("Performing quick package count...")
        await asyncio.sleep(1)

        # Import here to avoid circular imports
        from .db import get_active_packages, project_engine

        # Get active packages
        packages = get_active_packages(engine=project_engine)
        total_packages = len(packages)

        await asyncio.sleep(1)

        # Task completed successfully
        _task_result = {
            'status': 'success',
            'total_packages': total_packages
        }
        put_status("completed")

    except Exception as e:
        # Task failed with error
        _task_result = {'status': 'error', 'error': str(e)}
        put_status("failed")


async def run_package_version_scan_task(params: Dict[str, Any]):
    """
    Run CVE scan for a specific package version using PackageVulnScanner.

    Expected params:
        pkgName: Package name
        cpe: Modified CPE string with custom version
        version: Version string
    """
    global _task_result

    try:
        pkg_name = params.get('pkgName', '')
        cpe = params.get('cpe', '')
        version = params.get('version', '')

        if not pkg_name or not cpe or not version:
            error_msg = "Missing required parameters: pkgName, cpe, and version"
            put_status(error_msg)
            _task_result = {'status': 'error', 'error': error_msg}
            put_status("failed")
            return

        # Import PackageVulnScanner
        from .cvescan.packageScanner import PackageVulnScanner

        # Create scanner instance with parameters
        scanner = PackageVulnScanner(pkg_name, cpe, version, put_status)

        # Run the scan (async method)
        num_cves = await scanner.ScanPackage()

        if num_cves is False:
            # Scan failed - error messages already sent via put_status
            _task_result = {'status': 'error', 'error': 'Scan failed'}
            # Note: put_status("failed") is already called in ScanPackage
        else:
            # Scan completed successfully
            result_msg = f"{num_cves} CVEs found for {pkg_name} Ver: {version}"
            put_status(result_msg)
            _task_result = {
                'status': 'success',
                'result': result_msg,
                'num_cves': num_cves
            }
            # Note: put_status("completed") is already called in ScanPackage

    except Exception as e:
        error_msg = f"Error during package version scan: {str(e)}"
        put_status(error_msg)
        _task_result = {'status': 'error', 'error': error_msg}
        put_status("failed")


async def run_cve_scan_task(params: Dict[str, Any]):
    """
    Execute CVE scan task.

    Args:
        params: Scanning parameters from frontend
    """
    global _task_result

    try:
        # Call scanner with status callback
        result = await scanner.scan_for_cves(params, put_status)

        # Check for failure
        if "Failed" in result:
            put_status(f"Scan failed: {result['Failed']}")
            _task_result = {'status': 'error', 'error': result['Failed']}
            put_status("failed")
        else:
            # Success - report results
            if "new_cve_count" in result:
                count = result['new_cve_count']
                put_status(f"Scan completed: {count} new CVEs found")
            elif "numOfCves" in result:
                count = result['numOfCves']
                put_status(f"Package scan completed: {count} CVEs found")

            _task_result = {'status': 'success', **result}
            put_status("completed")

    except Exception as e:
        put_status(f"Error during CVE scan: {str(e)}")
        _task_result = {'status': 'error', 'error': str(e)}
        put_status("failed")


async def run_scan_history_task(params: Dict[str, Any]):
    """
    Execute scan history retrieval task.

    Args:
        params: Parameters with 'type' = 'All' or 'Last'
    """
    global _task_result

    try:
        # Import scanHistory module
        from .cvescan.scanHistory import formatScanData

        # Get the type parameter
        history_type = params.get('type', 'Last')

        # Call formatScanData with appropriate parameter
        if history_type == 'All':
            put_status("Retrieving all scan history...")
            history_text = formatScanData(all=True)
        else:
            put_status("Retrieving last scan history...")
            history_text = formatScanData(all=False)

        # Send the formatted history to output
        put_status(history_text)

        # Task completed successfully
        _task_result = {'status': 'success'}
        put_status("completed")

    except Exception as e:
        put_status(f"Error retrieving scan history: {str(e)}")
        _task_result = {'status': 'error', 'error': str(e)}
        put_status("failed")
