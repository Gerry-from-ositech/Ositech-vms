"""Welcome to Reflex! This file outlines the steps to create a basic app."""

import reflex as rx
from typing import List, Dict, Any, Optional
from dotenv import load_dotenv
from rxconfig import config
from . import projConfig
from .db import select_from_db, set_project_db, admin_engine, get_project_engine, get_cves_stats, format_cves_stats_report, delete_from_db, insert_into_db, get_active_packages, get_pkg_cves_with_state
from .make_report_html import make_html_report
from datetime import datetime
import os
import asyncio

load_dotenv(".env")  

# Hardcoded default Admin user
defaultAdminUser = {
    'userId': 'gsutton',
    'email': 'gsutton@ositech.com',
    'role': 'Admin'
}

# Module-level cache for HTML report (shared across sessions for Route Over File pattern)
_report_html_cache: str = ""


class State(rx.State):
    """The app state."""

    # Projects list from admin database (projects table)
    projects_info: List[Dict[str, Any]] = []

    # Backend connection status
    backend_available: bool = False
    backend_error: str = ""

    # Login state
    is_logged_in: bool = False
    login_input: str = ""
    message: str = ""

    # User data
    current_user: Optional[Dict[str, Any]] = None
    user_project_aliases: List[str] = []
    available_projects: List[Dict[str, Any]] = []
    project_names: List[str] = []
    highlighted_project_index: int = 0  # For keyboard navigation

    # Registered session data
    registered_user_email: str = ""
    registered_role: str = ""
    registered_project: str = ""
    registered_project_name: str = ""
    registered_dbname: str = ""
    registered_userid: str = ""
    project_dir: str = ""
    
    # Navigation menu expansion state
    admin_expanded: bool = False
    cve_status_expanded: bool = False
    scan_history_expanded: bool = False
    scan_vuln_expanded: bool = False

    # Output window text
    output_text: str = ""
    preserve_output: bool = False  # Flag to preserve output when returning from triage

    # Command execution state
    command_running: bool = False
    command_polling: bool = False
    poll_count: int = 0
    max_polls: int = 120  # 2-minute timeout (120 seconds × 1 second interval)
    show_spinner: bool = False

    # User Management modal state
    show_user_management_modal: bool = False
    new_user_id: str = ""
    selected_projects: List[str] = []
    all_users: List[Dict[str, Any]] = []

    # Triage page state
    package_options: List[str] = []
    selected_package: str = ""
    cve_state: str = ""
    cve_data: List[Dict[str, Any]] = []
    original_cve_data: List[Dict[str, Any]] = []
    search_cve_input: str = ""
    search_result_message: str = ""
    active_row_index: int = -1

    # CVE Detail Modal state
    show_cve_detail_modal: bool = False
    modal_cve_id: str = ""
    modal_score: str = ""
    modal_severity: str = ""
    modal_attack_vector: str = ""
    modal_comment: str = ""
    modal_state: str = ""
    modal_package: str = ""
    modal_package_version: str = ""
    modal_filter_selection: str = ""
    modal_new_state: str = ""
    modal_save_enabled: bool = False
    modal_file_path_input: str = ""
    modal_reason: int = 0

    # Dynamic HTML content for report viewer (Route Over File pattern)
    dynamic_html: str = ""

    @rx.var
    def is_file_path_valid(self) -> bool:
        """
        Validate file path for linux package:
        - Must contain at least one '/' but not as first character
        - Must end with '.c' or '.h'
        """
        path = self.modal_file_path_input
        if not path:
            return False

        # Check if path contains '/' but not as first character
        slash_index = path.find('/')
        if slash_index <= 0:  # -1 (not found) or 0 (first char)
            return False

        # Check if path ends with .c or .h
        if not (path.endswith('.c') or path.endswith('.h')):
            return False

        return True

    @rx.var
    def is_lookup_button_disabled(self) -> bool:
        """Inverse of is_file_path_valid for button disabled state."""
        return not self.is_file_path_valid

    # Scan Single Package Modal state
    show_scan_single_package_modal: bool = False
    scan_package_options: List[str] = []
    selected_scan_package: str = ""
    scan_button_enabled: bool = False

    # Scan Package Version Modal state
    show_scan_package_version_modal: bool = False
    scan_version_package_options: List[str] = []
    selected_scan_version_package: str = ""
    scan_version_input: str = ""
    scan_version_button_enabled: bool = False

    def load_projects(self):
        """Load projects from admindb on page load. Acts as backend connection test."""
        try:
            # Fetch projects from admindb (projects table)
            from .services import UserService
            user_service = UserService()
            self.projects_info = user_service.get_projects()
            self.backend_available = True
            self.backend_error = ""
        except Exception as e:
            self.backend_available = False
            self.backend_error = f"Backend not available: {str(e)}"
            self.projects_info = []
            print(f"[DEBUG] load_projects: Error loading projects: {str(e)}")

    def handle_login(self):
        """Handle user login attempt."""
        entered_userid = self.login_input.strip()
        print(f"[DEBUG] handle_login: Entered user ID = '{entered_userid}'")

        if not entered_userid:
            self.message = "Please enter a User ID"
            return

        # Check if it's the hardcoded admin user
        if entered_userid == 'gsutton':
            print(f"[DEBUG] handle_login: Admin user detected")
            self.current_user = defaultAdminUser.copy()
            self.is_logged_in = True
            self.message = f"Welcome, {entered_userid}!"
            # Admin can access all projects
            self.available_projects = self.projects_info
            self.project_names = [proj.get('name', '') for proj in self.projects_info]
            self.highlighted_project_index = 0  # Reset to first project

        else:
            # Query database for user
            try:
                from .services import UserService
                user_service = UserService()
                user_data = user_service.authenticate_user(entered_userid)
                print(f"[DEBUG] handle_login: User data = {user_data}")

                if user_data:
                    # User found
                    print(f"[DEBUG] handle_login: User found - data = {user_data}")
                    self.current_user = user_data
                    self.is_logged_in = True
                    self.message = f"Welcome, {entered_userid}!"

                    # Parse project aliases from CSV field
                    project_csv = user_data.get('project', '')
                    print(f"[DEBUG] handle_login: User project CSV = '{project_csv}'")
                    if project_csv:
                        self.user_project_aliases = [alias.strip() for alias in project_csv.split(',')]
                        print(f"[DEBUG] handle_login: User project aliases = {self.user_project_aliases}")

                        # Filter projects by aliases
                        self.available_projects = [
                            proj for proj in self.projects_info
                            if proj.get('alias') in self.user_project_aliases
                        ]
                        self.project_names = [proj.get('name', '') for proj in self.available_projects]
                        self.highlighted_project_index = 0  # Reset to first project

                    else:
                        self.available_projects = []
                        self.project_names = []
                        print(f"[DEBUG] handle_login: User has no projects assigned")
                else:
                    # User not found
                    print(f"[DEBUG] handle_login: User not found in database")
                    self.message = "Invalid User ID, try again"
                    self.login_input = ""

            except Exception as e:
                print(f"[DEBUG] handle_login: Database error - {str(e)}")
                self.message = f"Error accessing database: {str(e)}"
                self.login_input = ""

    def handle_login_keydown(self, key: str):
        """Handle key press in login input field - submit on Enter."""
        if key == "Enter":
            self.handle_login()

    async def handle_project_list_keydown(self, key: str):
        """Handle keyboard navigation in project list."""
        print(f"[DEBUG] handle_project_list_keydown: key = '{key}'")

        if key == "ArrowDown":
            # Move down in list
            if self.highlighted_project_index < len(self.project_names) - 1:
                self.highlighted_project_index += 1
        elif key == "ArrowUp":
            # Move up in list
            if self.highlighted_project_index > 0:
                self.highlighted_project_index -= 1
        elif key == "Enter":
            # Select currently highlighted project
            print(f"[DEBUG] Enter pressed, selecting project at index {self.highlighted_project_index}")
            result = self.handle_project_select(self.highlighted_project_index)
            if result:
                yield result

    def handle_project_select(self, project_index: int):
        """Handle project selection and test DB connection."""

        if project_index < 0 or project_index >= len(self.available_projects):
            self.message = "Invalid project selection"
            print(f"[DEBUG] handle_project_select: Invalid index")
            return

        project_data = self.available_projects[project_index]
        project_alias = project_data.get('alias', '')
        project_dbname = project_data.get('dbname', '')
        project_name = project_data.get('name', '')

        # Test DB connection
        from .db import test_project_connection

        try:
            connection_ok = test_project_connection(project_dbname)
            if connection_ok:
                user_email = self.current_user.get('email', '') if self.current_user else ''
                user_role = self.current_user.get('role', '') if self.current_user else ''
                userid = self.current_user.get('userId', '') if self.current_user else self.current_user.get('userid', '')

                print(f"ready to register: user_mail: {user_email}, role: {user_role}, project: {project_alias}, dbname: {project_dbname}")

                # Register user and navigate to home page
                return self.register_user(user_email, user_role, project_alias, project_name, project_dbname, userid)
            else:
                self.message = f"Error: Could not connect to database '{project_dbname}'"
                print(f"[DEBUG] handle_project_select: Connection failed")

        except Exception as e:
            self.message = f"Error connecting to project database: {str(e)}"
            print(f"[DEBUG] handle_project_select: Exception during connection test - {str(e)}")

    def register_user(self, user_mail: str, role: str, project: str, project_name: str, dbname: str, userid: str):
        """Register user session data with the backend."""
        self.registered_user_email = user_mail
        self.registered_role = role
        self.registered_project = project
        self.registered_project_name = project_name
        self.registered_dbname = dbname
        self.registered_userid = userid
        
        self.project_dir = project.replace(" ","_")
        set_project_db(dbname)

        # Set absolute path to project directory at Reflex root
        projConfig.proj_file_path = os.path.join(projConfig._reflex_root, "projects", self.project_dir) + "/"

        print(f"[DEBUG] register_user: Registered session - email={user_mail}, role={role}, project={project}, project_name={project_name},dbname={dbname}, userid={userid}, proj_dir = {projConfig.proj_file_path}")

        # Navigate to home page
        return rx.redirect("/home")

    def toggle_admin(self):
        """Toggle Admin menu expansion."""
        self.admin_expanded = not self.admin_expanded

    def toggle_cve_status(self):
        """Toggle Show CVE Status menu expansion."""
        self.cve_status_expanded = not self.cve_status_expanded

    def toggle_scan_history(self):
        """Toggle Scan History menu expansion."""
        self.scan_history_expanded = not self.scan_history_expanded

    def toggle_scan_vuln(self):
        """Toggle Scan Vulnerabilities menu expansion."""
        self.scan_vuln_expanded = not self.scan_vuln_expanded

    def append_output(self, message: str):
        """Append message to output window."""
        self.output_text += message

    def clear_output(self):
        """Clear output window text."""
        self.output_text = ""

    def logout(self):
        """Logout user and return to login page."""
        # Clear all session data
        self.registered_user_email = ""
        self.registered_role = ""
        self.registered_project = ""
        self.registered_project_name = ""
        self.registered_dbname = ""
        self.registered_userid = ""
        self.is_logged_in = False
        self.current_user = None
        self.output_text = ""
        self.admin_expanded = False
        self.cve_status_expanded = False
        self.scan_history_expanded = False
        self.scan_vuln_expanded = False

        print(f"[DEBUG] logout: User logged out, session cleared")
        # Navigate back to login page
        return rx.redirect("/")

    # Menu item handlers
    def menu_manage_users(self):
        """Handle Manage Users menu click - opens user management modal."""
        self.load_all_users()
        self.new_user_id = ""
        self.selected_projects = []
        self.show_user_management_modal = True

    def menu_clear_scan_history(self):
        """Handle Clear Scan History menu click - prunes history to keep only last scan."""
        try:
            from .cvescan.scanHistory import clearScanData

            print(f"[DEBUG] menu_clear_scan_history: Clearing scan history for project")
            clearScanData()
            self.append_output("✓ Scan history cleared - kept most recent scan only\n")

        except Exception as e:
            error_msg = f"Error clearing scan history: {str(e)}"
            print(f"[DEBUG] menu_clear_scan_history: {error_msg}")
            self.append_output(f"✗ {error_msg}\n")

    def load_all_users(self):
        """Load all users from the database."""
        try:
            print(f"[DEBUG] load_all_users: Loading users from database")
            from .services import UserService
            user_service = UserService()
            self.all_users = user_service.get_all_users()
            print(f"[DEBUG] load_all_users: Loaded {len(self.all_users)} users")
            for user in self.all_users:
                print(f"[DEBUG] load_all_users: User - {user}")
        except Exception as e:
            print(f"[DEBUG] load_all_users: Error loading users: {str(e)}")
            import traceback
            traceback.print_exc()
            self.all_users = []

    def close_user_management_modal(self):
        """Close the user management modal."""
        self.show_user_management_modal = False
        self.new_user_id = ""
        self.selected_projects = []

    def toggle_project_selection(self, project_alias: str):
        """Toggle project selection in the checkbox list."""
        if project_alias in self.selected_projects:
            self.selected_projects.remove(project_alias)
        else:
            self.selected_projects.append(project_alias)

    def create_user(self):
        """Create a new user with selected projects."""
        userid = self.new_user_id.strip()
        if not userid:
            print(f"[DEBUG] create_user: No userid provided")
            return

        # Validate userid length
        if len(userid) > 20:
            print(f"[DEBUG] create_user: User ID exceeds 20 characters")
            self.append_output(f"Error: User ID must be 20 characters or less\n")
            return

        try:
            # Generate email and role
            email = f"{userid}@ositech.com"
            role = "user"

            print(f"[DEBUG] create_user: Creating user - userid={userid}, email={email}, role={role}, projects={self.selected_projects}")

            # Create user via service
            from .services import UserService
            user_service = UserService()
            result = user_service.create_user(userid, email, role, self.selected_projects)

            print(f"[DEBUG] create_user: Insert result = {result}")

            # Reload users list
            self.load_all_users()
            print(f"[DEBUG] create_user: Users list reloaded, count = {len(self.all_users)}")

            # Clear form
            self.new_user_id = ""
            self.selected_projects = []

            print(f"[DEBUG] create_user: User '{userid}' created successfully")
            self.append_output(f"User '{userid}' created successfully\n")

        except Exception as e:
            error_msg = f"Error creating user: {str(e)}"
            print(f"[DEBUG] create_user: {error_msg}")
            import traceback
            traceback.print_exc()
            self.append_output(f"{error_msg}\n")

    def delete_user(self, userid: str):
        """Delete a single user by userid."""
        try:
            print(f"[DEBUG] delete_user: Deleting user '{userid}'")
            from .services import UserService
            user_service = UserService()
            rows_deleted = user_service.delete_user(userid)

            print(f"[DEBUG] delete_user: {rows_deleted} rows deleted")

            # Reload users list
            self.load_all_users()

            print(f"[DEBUG] delete_user: User '{userid}' deleted successfully")
            self.append_output(f"User '{userid}' deleted\n")
        except Exception as e:
            error_msg = f"Error deleting user: {str(e)}"
            print(f"[DEBUG] delete_user: {error_msg}")
            import traceback
            traceback.print_exc()
            self.append_output(f"{error_msg}\n")

    def clear_all_users(self):
        """Delete all users from the database."""
        try:
            print(f"[DEBUG] clear_all_users: Deleting all users")
            from .services import UserService
            user_service = UserService()
            rows_deleted = user_service.delete_all_users()

            print(f"[DEBUG] clear_all_users: {rows_deleted} rows deleted")

            # Reload users list
            self.load_all_users()

            print(f"[DEBUG] clear_all_users: All users deleted successfully")
            self.append_output(f"All users cleared ({rows_deleted} deleted)\n")
        except Exception as e:
            error_msg = f"Error deleting all users: {str(e)}"
            print(f"[DEBUG] clear_all_users: {error_msg}")
            import traceback
            traceback.print_exc()
            self.append_output(f"{error_msg}\n")

    def load_home_page(self):
        """Load home page and auto-display CVE statistics."""
        print(f"[DEBUG] load_home_page called, preserve_output={self.preserve_output}")

        # Check if we should preserve existing output (returning from triage)
        if self.preserve_output:
            self.preserve_output = False  # Reset flag
            print(f"[DEBUG] load_home_page: Preserving existing output")
            return

        # Auto-display CVE stats when home page loads fresh
        report = self.show_cve_stats()
        self.output_text = report

    def menu_show_stats(self):
        """Handle Show stats menu click."""
        print(f"[DEBUG] menu_show_stats called")
        report = self.show_cve_stats()
        self.append_output(report)
        yield
        # Auto-scroll to show complete stats
        yield rx.call_script("requestAnimationFrame(function() { requestAnimationFrame(function() { const el = document.getElementById('output-area'); if (el) el.scrollTop = el.scrollHeight; }); });")

    def show_cve_stats(self):
        """Get and display comprehensive CVE statistics."""
        try:
            # Generate stats report via service
            from .services import ReportService
            report_service = ReportService()
            report = report_service.generate_stats_report(include_scan_time=True)

            return report  # display in output window on Home page
        except Exception as e:
            return f"Error getting CVE statistics: {str(e)}\n"

    async def menu_show_scan_history_last(self):
        """Handle Show Last scan history menu click."""
        async for _ in self.start_command_task('get_scan_history', {'type': 'Last'}):
            yield _

    async def menu_show_scan_history_all(self):
        """Handle Show All scan history menu click."""
        async for _ in self.start_command_task('get_scan_history', {'type': 'All'}):
            yield _

    def menu_show_dependencies(self):
        """Handle Show dependencies menu click - open dependency graph in new tab."""
        print(f"\n{'='*60}")
        print(f"[DEBUG] menu_show_dependencies START")
        print(f"[DEBUG] project_dir: {self.project_dir}")
        print(f"{'='*60}\n")

        try:
            # Extract project name
            project_name = self.project_dir.rstrip('/').split('/')[-1]
            if project_name.startswith('proj-'):
                project_name = project_name[5:]

            # Static dependency graph file - copied from assets/ to .web/public/ at Reflex startup
            # File location: assets/projects/{project}/depends/dependency_graph.html
            # Served from: .web/public/projects/{project}/depends/dependency_graph.html
            depends_url = f"/projects/{project_name}/depends/dependency_graph.html"

            self.append_output(f"✓ Opening dependency graph...\n")
            print(f"[DEBUG] Opening dependency graph: {depends_url}")

            # Open in new tab
            yield rx.call_script(f"window.open('{depends_url}', '_blank')")
            print(f"[DEBUG] window.open() sent")

        except Exception as e:
            error_msg = f"Error opening dependency graph: {str(e)}"
            self.append_output(f"✗ {error_msg}\n")
            print(f"[DEBUG] ERROR: {error_msg}")
            import traceback
            traceback.print_exc()

    def menu_test_load_report(self):
        """TEST: Try to load the most recent report file from assets."""
        print(f"\n{'='*60}")
        print(f"[DEBUG] TEST: menu_test_load_report START")
        print(f"{'='*60}\n")

        try:
            # Extract project name
            project_name = self.project_dir.rstrip('/').split('/')[-1]
            if project_name.startswith('proj-'):
                project_name = project_name[5:]

            # Find the most recent report in .web/public (where they are served from)
            reports_dir = f".web/public/projects/{project_name}/reports"

            if not os.path.exists(reports_dir):
                self.output_text = f"TEST: No reports directory found at {reports_dir}\n"
                return

            # Get all HTML report files
            import glob
            report_files = glob.glob(f"{reports_dir}/vulnReport_*.html")

            if not report_files:
                self.output_text = f"TEST: No reports found in {reports_dir}\n"
                return

            # Get the most recent file
            latest_report = max(report_files, key=os.path.getmtime)
            report_filename = os.path.basename(latest_report)

            # URL - .web/public/ is served as root
            test_url = f"/projects/{project_name}/reports/{report_filename}"

            self.output_text = f"TEST: Attempting to load latest report...\n"
            self.output_text += f"File: {report_filename}\n"
            self.output_text += f"URL: {test_url}\n"

            print(f"[DEBUG] TEST: Opening URL: {test_url}")
            yield rx.call_script(f"setTimeout(() => window.open('{test_url}', '_blank'), 500)")
            print(f"[DEBUG] TEST: window.open() sent (with 500ms delay)")

        except Exception as e:
            error_msg = f"Error loading report: {str(e)}"
            self.output_text = f"✗ {error_msg}\n"
            print(f"[DEBUG] TEST ERROR: {error_msg}")
            import traceback
            traceback.print_exc()

    def menu_create_full_report(self):
        """Handle Create full report menu click - generates HTML vulnerability report."""
        print(f"\n{'='*60}")
        print(f"[DEBUG] menu_create_full_report START")
        print(f"[DEBUG] project_dir: {self.project_dir}")
        print(f"{'='*60}\n")

        try:
            # Generate the HTML report via service
            from .services import ReportService
            report_service = ReportService()

            # Extract project name
            project_name = self.project_dir.rstrip('/').split('/')[-1]

            print("[DEBUG] Starting report generation...")
            result = report_service.create_html_report(self.project_dir, project_name)

            if result['success']:
                print(f"[DEBUG] Report created at: {result['report_path']}")

                # Send window.open command with minimal delay
                print(f"[DEBUG] Opening report: {result['url']}")
                yield rx.call_script(f"setTimeout(() => window.open('{result['url']}', '_blank'), 100)")
                print("[DEBUG] window.open() sent (with 100ms delay)")

                # Update output AFTER sending window.open command
                self.output_text += (
                    f"✓ Successfully created HTML report\n"
                    f"\nReport will open in new tab momentarily...\n"
                )

                print(f"\n{'='*60}")
                print(f"[DEBUG] menu_create_full_report COMPLETED")
                print(f"{'='*60}\n")
            else:
                # Report generation failed
                self.output_text = f"✗ {result['error']}\n"
                print(f"[DEBUG] menu_create_full_report ERROR: {result['error']}")

        except Exception as e:
            error_msg = f"Error generating report: {str(e)}"
            self.output_text = f"✗ {error_msg}\n"
            print(f"\n{'='*60}")
            print(f"[DEBUG] menu_create_full_report ERROR")
            print(f"[DEBUG] Error: {error_msg}")
            print(f"{'='*60}\n")
            import traceback
            traceback.print_exc()

    def show_cve_report(self):
        """
        Generate CVE report in memory and open in new browser tab.
        Uses the 'Route Over File' pattern to avoid stale file issues.
        """
        global _report_html_cache
        from .make_report import make_cve_report

        print(f"\n{'='*60}")
        print(f"[DEBUG] show_cve_report START")
        print(f"{'='*60}\n")

        try:
            # Generate HTML report in memory and store in module-level cache
            _report_html_cache = make_cve_report()
            print(f"[DEBUG] Generated HTML report: {len(_report_html_cache)} characters")

            self.output_text = "✓ Report generated - opening in new tab...\n"

            print(f"[DEBUG] show_cve_report COMPLETED")
            # Open the report viewer in a new tab
            return rx.redirect("/report-viewer", is_external=True)

        except Exception as e:
            error_msg = f"Error generating report: {str(e)}"
            self.output_text = f"✗ {error_msg}\n"
            print(f"[DEBUG] show_cve_report ERROR: {error_msg}")
            import traceback
            traceback.print_exc()

    def load_report_viewer(self):
        """Load cached HTML report into state for the report viewer page."""
        global _report_html_cache
        self.dynamic_html = _report_html_cache
        print(f"[DEBUG] load_report_viewer: Loaded {len(self.dynamic_html)} characters")

    def menu_triage_cves(self):
        """Handle Triage CVEs menu click - navigate to triage page."""
        return rx.redirect("/triage")

    async def start_command_task(self, command_name: str, params: Dict[str, Any]):
        """
        Start a command and begin polling for status.
        Uses async generator pattern for real-time UI updates.

        Args:
            command_name: Name of command to execute
            params: Dict of command-specific parameters
        """
        from .commands import command_start

        # Start command
        result = command_start(command_name, params)

        if result['status'] == 'failed':
            # Command failed to start
            self.append_output(f"✗ Command failed: {result.get('error', 'Unknown error')}\n")
            return

        elif result['status'] == 'completed':
            # Command completed immediately
            self.append_output(f"✓ Command completed immediately\n")
            if 'result' in result:
                self.append_output(f"Result: {result['result']}\n")
            return

        # Command is running
        self.command_running = True
        self.command_polling = True
        self.show_spinner = True
        self.poll_count = 0
        self.append_output(f"=== STARTING: {command_name} ===\n")
        yield

        # Call polling method
        async for _ in self.poll_command_status():
            yield _

    async def poll_command_status(self):
        """
        Poll for status messages from running command.
        Uses Reflex background task pattern with async context manager.
        Each state update in 'async with self' block sends update to frontend.
        """
        from .commands import command_status, command_result

        task_completed = False

        while True:
            # Check polling state
            async with self:
                if not self.command_polling or self.poll_count >= self.max_polls:
                    break

            # Drain all available messages from queue (outside context to avoid blocking)
            messages = []
            while True:
                status = command_status()
                if not status:
                    break
                messages.append(status)

            # Process messages and update state
            async with self:
                messages_processed = len(messages)

                for status in messages:
                    # Check for completion/failure
                    if status.startswith('completed'):
                        self.command_polling = False
                        self.append_output("=== TASK COMPLETED ===\n")
                        task_completed = True
                        yield rx.call_script("requestAnimationFrame(function() { requestAnimationFrame(function() { const el = document.getElementById('output-area'); if (el) el.scrollTop = el.scrollHeight; }); });")
                        break

                    elif status.startswith('failed'):
                        self.command_polling = False
                        self.append_output("=== TASK FAILED ===\n")
                        task_completed = True
                        yield rx.call_script("requestAnimationFrame(function() { requestAnimationFrame(function() { const el = document.getElementById('output-area'); if (el) el.scrollTop = el.scrollHeight; }); });")
                        break

                    else:
                        # Check if this is a keep-alive message
                        if status.startswith('...'):
                            # Task is running - reset timeout, don't send to output
                            self.poll_count = 0
                        else:
                            # Regular status message
                            self.append_output(status)

                # Only increment poll count if no messages were processed this cycle
                if messages_processed == 0:
                    self.poll_count += 1
                elif not task_completed:
                    # Scroll to bottom after processing messages
                    yield rx.call_script("requestAnimationFrame(function() { requestAnimationFrame(function() { const el = document.getElementById('output-area'); if (el) el.scrollTop = el.scrollHeight; }); });")

            # If task completed, get final result and cleanup
            if task_completed:
                break

            # Sleep before next polling cycle (outside context to avoid blocking)
            await asyncio.sleep(1)

        # Get final result and cleanup
        result = command_result()

        async with self:
            # Check for timeout
            if self.poll_count >= self.max_polls:
                self.command_polling = False
                self.append_output("*** TIMEOUT: Task did not complete within 2 minutes ***\n")

            # Display final result if available
            if result:
                if result.get('status') == 'success':
                    if len(result) > 1:
                        # Display result details
                        self.append_output("Result:\n")
                        for key, value in result.items():
                            if key != 'status':
                                self.append_output(f"  {key}: {value}\n")
                else:
                    self.append_output(f"✗ Error: {result.get('error', 'Unknown error')}\n")

            # Re-enable UI
            self.show_spinner = False
            self.command_running = False
            yield rx.call_script("requestAnimationFrame(function() { requestAnimationFrame(function() { const el = document.getElementById('output-area'); if (el) el.scrollTop = el.scrollHeight; }); });")

    async def get_command_result(self):
        """
        Retrieve final result from completed command.
        """
        from .commands import command_result

        result = command_result()

        if result:
            if result.get('status') == 'success':
                if  len(result) > 1:
                   # Display result details
                   self.append_output("Result:\n")
                   for key, value in result.items():
                       if key != 'status':
                           self.append_output(f"  {key}: {value}\n")
            else:
                self.append_output(f"✗ Error: {result.get('error', 'Unknown error')}\n")

        # Re-enable UI
        self.show_spinner = False
        self.command_running = False
        yield
        # Final scroll to show complete output
        yield rx.call_script("requestAnimationFrame(function() { requestAnimationFrame(function() { const el = document.getElementById('output-area'); if (el) el.scrollTop = el.scrollHeight; }); });")

    async def menu_scan_all_packages(self):
        """Handle Scan all Packages menu click - runs real CVE scanner on all packages."""
        async for _ in self.start_command_task('scan_all_packages', {}):
            yield _

    def open_scan_single_package_modal(self):
        """Open the scan single package modal and load package list."""
        try:
            # Get active packages with their versions
            packages_dict = get_active_packages(engine=get_project_engine())

            # Format as "packagename (vX.Y.Z)" with placeholder at the beginning
            self.scan_package_options = ["-- Select Package --"] + [
                f"{pkg} (v{version})" for pkg, version in sorted(packages_dict.items())
            ]

            # Reset selections to placeholder
            self.selected_scan_package = "-- Select Package --"
            self.scan_button_enabled = False

            # Show modal
            self.show_scan_single_package_modal = True

        except Exception as e:
            print(f"[ERROR] Failed to load packages for scan: {e}")
            self.output_text = f"Error loading packages: {str(e)}\n"

    def close_scan_single_package_modal(self):
        """Close the scan single package modal."""
        self.show_scan_single_package_modal = False
        self.selected_scan_package = "-- Select Package --"
        self.scan_button_enabled = False

    def select_scan_package(self, package: str):
        """Handle package selection from dropdown."""
        self.selected_scan_package = package
        # Enable button only if a real package is selected (not the placeholder)
        self.scan_button_enabled = bool(package) and package != "-- Select Package --"

    async def start_single_package_scan(self):
        """Start scanning the selected package."""
        if not self.selected_scan_package or self.selected_scan_package == "-- Select Package --":
            return

        # Extract package name from "packagename (vX.Y.Z)" format
        package_name = self.selected_scan_package.split(" (v")[0]

        # Disable controls during scan
        self.scan_button_enabled = False
        self.command_running = True

        # Start the scan using the command system
        async for _ in self.start_command_task('scan_for_cves', {'pkgs': package_name}):
            yield _

        # Re-enable controls after scan completes
        self.scan_button_enabled = self.selected_scan_package != "-- Select Package --"

    async def menu_scan_single_package(self):
        """Handle Scan single Package menu click - open modal."""
        self.open_scan_single_package_modal()
        yield

    def open_scan_package_version_modal(self):
        """Open the scan package version modal and load package list."""
        try:
            # Get active packages with their versions
            packages_dict = get_active_packages(engine=get_project_engine())

            # Format as "packagename (vX.Y.Z)" with placeholder at the beginning
            self.scan_version_package_options = ["-- Select Package --"] + [
                f"{pkg} (v{version})" for pkg, version in sorted(packages_dict.items())
            ]

            # Reset selections to placeholder
            self.selected_scan_version_package = "-- Select Package --"
            self.scan_version_input = ""
            self.scan_version_button_enabled = False

            # Show modal
            self.show_scan_package_version_modal = True

        except Exception as e:
            print(f"[ERROR] Failed to load packages for scan: {e}")
            self.output_text = f"Error loading packages: {str(e)}\n"

    def close_scan_package_version_modal(self):
        """Close the scan package version modal."""
        self.show_scan_package_version_modal = False
        self.selected_scan_version_package = "-- Select Package --"
        self.scan_version_input = ""
        self.scan_version_button_enabled = False

    def select_scan_version_package(self, package: str):
        """Handle package selection from dropdown and auto-fill version."""
        self.selected_scan_version_package = package

        # Enable button only if a real package is selected (not the placeholder)
        if package and package != "-- Select Package --":
            # Extract version from "packagename (vX.Y.Z)" format
            if " (v" in package:
                version = package.split(" (v")[1].rstrip(")")
                self.scan_version_input = version
            self.scan_version_button_enabled = True
        else:
            self.scan_version_input = ""
            self.scan_version_button_enabled = False

    async def start_package_version_scan(self):
        """Start scanning the selected package with specified version."""
        if not self.selected_scan_version_package or self.selected_scan_version_package == "-- Select Package --":
            return

        # Extract package name from "packagename (vX.Y.Z)" format
        package_name = self.selected_scan_version_package.split(" (v")[0]
        version = self.scan_version_input.strip()

        if not version:
            self.append_output("Error: Version cannot be empty\n")
            return

        # Get CPE for the package from database
        from .db import get_package_with_cpe, project_engine
        try:
            pkg_info = get_package_with_cpe(package_name, engine=project_engine)
            if not pkg_info or 'cpe' not in pkg_info:
                self.append_output(f"Error: No CPE found for package {package_name}\n")
                return

            original_cpe = pkg_info['cpe']
            if original_cpe == 'unknown':
                self.append_output(f"Error: Package {package_name} has unknown CPE\n")
                return

            # Split CPE and replace version part (substring[5])
            cpe_parts = original_cpe.split(':')
            if len(cpe_parts) < 6:
                self.append_output(f"Error: Invalid CPE format: {original_cpe}\n")
                return

            # Replace version (index 5) with user-provided version
            cpe_parts[5] = version
            modified_cpe = ':'.join(cpe_parts)

            self.append_output(f"Scanning {package_name} version {version}...\n")
            self.append_output(f"Using CPE: {modified_cpe}\n")

        except Exception as e:
            self.append_output(f"Error getting CPE for package: {str(e)}\n")
            return

        # Disable button during scan (but keep modal open)
        self.scan_version_button_enabled = False

        # Start the scan using the command system with package name, modified CPE, and version
        async for _ in self.start_command_task('scan_package_version', {
            'pkgName': package_name,
            'cpe': modified_cpe,
            'version': version
        }):
            yield _

        # Re-enable controls after scan completes
        self.scan_version_button_enabled = True

    async def menu_scan_package_version(self):
        """Handle Scan Package Version menu click - open modal."""
        self.open_scan_package_version_modal()
        yield

    # Triage page methods
    def load_triage_page(self):
        """Load triage page and initialize package list."""
        try:
            print(f"[DEBUG] load_triage_page: Loading packages")
            # Get packages with CVEs
            packages_dict = get_active_packages(engine=get_project_engine())
            # Convert to sorted list of package names
            self.package_options = sorted(packages_dict.keys())
            print(f"[DEBUG] load_triage_page: Loaded {len(self.package_options)} packages")

            # Reset state
            self.selected_package = ""
            self.cve_state = ""
            self.cve_data = []
            self.original_cve_data = []
            self.search_cve_input = ""
            self.search_result_message = ""
            self.active_row_index = -1
        except Exception as e:
            print(f"[DEBUG] load_triage_page: Error loading packages: {str(e)}")
            import traceback
            traceback.print_exc()
            self.package_options = []

    def close_triage_page(self):
        """Navigate back to home page and preserve output."""
        self.preserve_output = True
        return rx.redirect("/home")

    def handle_package_selection(self, package: str):
        """Handle package dropdown selection."""
        print(f"[DEBUG] handle_package_selection: Selected package = '{package}'")
        self.selected_package = package
        # Reset CVE state and data when package changes
        self.cve_state = ""
        self.cve_data = []
        self.original_cve_data = []
        self.search_cve_input = ""
        self.search_result_message = ""
        self.active_row_index = -1

    def handle_cve_state_change(self, state: str):
        """Handle CVE state radio button change."""
        print(f"[DEBUG] handle_cve_state_change: Selected state = '{state}', package = '{self.selected_package}'")
        self.cve_state = state
        self.search_cve_input = ""
        self.search_result_message = ""
        self.active_row_index = -1

        if not self.selected_package:
            print(f"[DEBUG] handle_cve_state_change: No package selected")
            return

        try:
            # Get CVEs for selected package and state via service
            from .services import CVEService
            cve_service = CVEService()
            self.cve_data = cve_service.get_cves_by_package_and_state(
                self.selected_package, state
            )
            print(f"[DEBUG] handle_cve_state_change: Retrieved {len(self.cve_data)} CVEs")

            # Store original order
            self.original_cve_data = self.cve_data.copy()
            print(f"[DEBUG] handle_cve_state_change: Loaded {len(self.cve_data)} CVEs")
        except Exception as e:
            print(f"[DEBUG] handle_cve_state_change: Error loading CVEs: {str(e)}")
            import traceback
            traceback.print_exc()
            self.cve_data = []
            self.original_cve_data = []

    def handle_search_cve(self):
        """Handle CVE search."""
        if not self.search_cve_input.strip():
            return

        # Search using service
        from .services import CVEService
        cve_service = CVEService()
        index, message = cve_service.search_cve_by_id(
            self.search_cve_input, self.cve_data
        )

        self.active_row_index = index
        self.search_result_message = message

        # Trigger scroll to row if found
        if index >= 0:
            yield rx.call_script(f"scrollToActiveRow({index})")

    def select_row(self, index: int):
        """Handle row selection."""
        print(f"[DEBUG] select_row: Selected index = {index}")
        self.active_row_index = index
        self.search_result_message = ""

    def handle_row_double_click(self, index: int):
        """Handle row double click - show CVE detail modal."""
        print(f"[DEBUG] handle_row_double_click: Double-clicked index = {index}")

        if index < 0 or index >= len(self.cve_data):
            print(f"[DEBUG] handle_row_double_click: Invalid index")
            return

        # Get CVE data for the clicked row
        cve = self.cve_data[index]

        # Get package version from package_options or database
        # For now, we'll need to get it from the database
        try:
            packages_dict = get_active_packages(engine=get_project_engine())
            package_version = packages_dict.get(self.selected_package, "")
        except:
            package_version = ""

        # Populate modal data
        self.modal_cve_id = cve.get("cveid", "")
        self.modal_score = cve.get("basescore", "")
        self.modal_severity = cve.get("baseseverity", "")
        self.modal_attack_vector = cve.get("attackvector", "")
        self.modal_comment = cve.get("comment", "")
        self.modal_state = self.cve_state
        self.modal_package = self.selected_package
        self.modal_package_version = package_version

        # Show modal
        self.show_cve_detail_modal = True
        print(f"[DEBUG] handle_row_double_click: Showing modal for {self.modal_cve_id}")

    def close_cve_detail_modal(self):
        """Close the CVE detail modal."""
        self.show_cve_detail_modal = False
        self.modal_cve_id = ""
        self.modal_score = ""
        self.modal_severity = ""
        self.modal_attack_vector = ""
        self.modal_comment = ""
        self.modal_state = ""
        self.modal_package = ""
        self.modal_package_version = ""
        self.modal_filter_selection = ""
        self.modal_new_state = ""
        self.modal_save_enabled = False
        self.modal_file_path_input = ""
        self.modal_reason = 0

    def skip_to_next_cve(self):
        """Skip to the next CVE in the table."""
        print(f"[DEBUG] skip_to_next_cve: Current active_row_index = {self.active_row_index}")

        # Calculate next index
        next_index = self.active_row_index + 1

        # Check if there's a next row
        if next_index >= len(self.cve_data):
            print(f"[DEBUG] skip_to_next_cve: No next row, closing modal")
            # No next row, close the modal
            self.close_cve_detail_modal()
            return

        # Update active row index
        self.active_row_index = next_index
        print(f"[DEBUG] skip_to_next_cve: New active_row_index = {self.active_row_index}")

        # Get the next CVE data
        cve = self.cve_data[next_index]

        # Get package version from package_options or database
        try:
            packages_dict = get_active_packages(engine=get_project_engine())
            package_version = packages_dict.get(self.selected_package, "")
        except:
            package_version = ""

        # Update modal data with next row's data
        self.modal_cve_id = cve.get("cveid", "")
        self.modal_score = cve.get("basescore", "")
        self.modal_severity = cve.get("baseseverity", "")
        self.modal_attack_vector = cve.get("attackvector", "")
        self.modal_comment = cve.get("comment", "")
        self.modal_state = self.cve_state
        self.modal_package = self.selected_package
        self.modal_package_version = package_version

        # Reset filter options and button states to defaults
        self.modal_filter_selection = ""
        self.modal_new_state = ""
        self.modal_save_enabled = False
        self.modal_file_path_input = ""
        self.modal_reason = 0

        print(f"[DEBUG] skip_to_next_cve: Loaded next CVE {self.modal_cve_id}")

        # Trigger scroll to the active row
        yield rx.call_script(f"scrollToActiveRow({next_index})")

    def handle_cve_id_click(self):
        """Handle CVE ID link click in modal."""
        print(f"[DEBUG] handle_cve_id_click: Clicked on {self.modal_cve_id}")
        # Future: Open external CVE database link or detailed view
        # For now, just log it
        if self.modal_cve_id:
            cve_url = f"https://nvd.nist.gov/vuln/detail/{self.modal_cve_id}"
            print(f"[DEBUG] handle_cve_id_click: Would open {cve_url}")
            # Open in new tab
            yield rx.call_script(f"window.open('{cve_url}', 'cve-details')")

    def clear_modal_comment(self):
        """Clear the modal comment text area and set focus."""
        print(f"[DEBUG] clear_modal_comment: Clearing comment")
        self.modal_comment = ""
        # Set focus to the comment textarea
        yield rx.call_script("document.getElementById('modal-comment-textarea')?.focus()")

    def handle_comment_double_click(self):
        """Handle double-click on comment textarea - open URL if comment starts with 'Patch: https:'."""
        print(f"[DEBUG] handle_comment_double_click: Comment = '{self.modal_comment}'")

        # Check if comment starts with "Patch: https:"
        if self.modal_comment.startswith("Patch: https:"):
            # Strip "Patch: " prefix and get the URL
            url = self.modal_comment[7:].strip()  # Remove "Patch: " (7 characters)
            print(f"[DEBUG] handle_comment_double_click: Opening URL = '{url}'")

            # Open URL in new tab
            yield rx.call_script(f"window.open('{url}', '_url_patch')")

    def handle_file_path_key_down(self, key: str):
        """Handle key press in file path input - trigger lookup on Enter."""
        print(f"[DEBUG] handle_file_path_key_down: Key pressed = '{key}'")

        # Check if Enter was pressed and file path is valid
        if key == "Enter" and self.is_file_path_valid:
            print(f"[DEBUG] handle_file_path_key_down: Enter pressed with valid path, triggering lookup")
            yield from self.handle_file_path_lookup()

    def handle_file_path_lookup(self):
        """Handle Lookup button click for file path input."""
        print(f"[DEBUG] handle_file_path_lookup: File path = '{self.modal_file_path_input}'")

        from .cvescan.lookup import lookupLinuxComponent

        # Call the lookup function with the file path
        result = lookupLinuxComponent(self.modal_file_path_input)

        if result != "":
            # File path not found in codebase - set N/A comment
            self.modal_comment = f"N/A the package or package option is not used - {result}"
            self.modal_new_state = "Filtered"
            self.modal_reason = 1
            self.modal_save_enabled = True
            # Set focus to comment textarea
            yield rx.call_script("document.getElementById('modal-comment-textarea')?.focus()")
            print(f"[DEBUG] handle_file_path_lookup: Component not found, result = '{result}'")
        else:
            # File path found in codebase - do nothing
            print(f"[DEBUG] handle_file_path_lookup: Component found in codebase")

    def handle_filter_option_change(self, option: str):
        """Handle filter option radio button changes."""
        print(f"[DEBUG] handle_filter_option_change: Selected option = '{option}'")
        self.modal_filter_selection = option
        self.modal_new_state = "Filtered"

        # Set comment and reason based on selection and enable Save button
        if option == "Set Not Applicable":
            self.modal_comment = "N/A the package or package option is not used"
            self.modal_reason = 1
            self.modal_save_enabled = True
            yield rx.call_script("document.getElementById('modal-comment-textarea')?.focus()")
        elif option == "Set Low Risk":
            self.modal_comment = "Low probability, low risk, exploit unlikely"
            self.modal_reason = 2
            self.modal_save_enabled = True
            yield rx.call_script("document.getElementById('modal-comment-textarea')?.focus()")
        elif option == "Other Reason":
            self.modal_reason = 3
            self.modal_save_enabled = True
            yield rx.call_script("document.getElementById('modal-comment-textarea')?.focus()")

        print(f"[DEBUG] handle_filter_option_change: new_state = '{self.modal_new_state}', save_enabled = {self.modal_save_enabled}")

    def handle_set_as_fixed(self):
        """Handle Set as Fixed button click."""
        print(f"[DEBUG] handle_set_as_fixed: Setting new_state to Fixed")
        self.modal_new_state = "Fixed"
        self.modal_save_enabled = True
        print(f"[DEBUG] handle_set_as_fixed: new_state = '{self.modal_new_state}', save_enabled = {self.modal_save_enabled}")

    def handle_set_as_unfixed(self):
        """Handle Set as Unfixed button click."""
        print(f"[DEBUG] handle_set_as_unfixed: Setting new_state to Unfixed")
        self.modal_comment = ""
        self.modal_new_state = "Unfixed"
        self.modal_save_enabled = True
        print(f"[DEBUG] handle_set_as_unfixed: new_state = '{self.modal_new_state}', save_enabled = {self.modal_save_enabled}")
        # Set focus to the comment textarea
        yield rx.call_script("document.getElementById('modal-comment-textarea')?.focus()")

    def save_cve_changes(self):
        """Handle Save button in CVE detail modal - update CVE state in database."""
        print(f"[DEBUG] save_cve_changes: Saving CVE {self.modal_cve_id} - new_state={self.modal_new_state}, comment={self.modal_comment}")

        try:
            # Update CVE state via service
            from .services import CVEService
            cve_service = CVEService()
            success = cve_service.update_cve_state(
                self.modal_cve_id,
                self.modal_package,
                self.modal_new_state,
                self.modal_reason,
                self.modal_comment
            )

            if success:
                print(f"[DEBUG] save_cve_changes: CVE updated successfully")

                # Success message
                self.append_output(f"✓ {self.modal_cve_id} updated to {self.modal_new_state}\n")

                # Remove the current row from the triage table
                if self.active_row_index >= 0 and self.active_row_index < len(self.cve_data):
                    del self.cve_data[self.active_row_index]
                    print(f"[DEBUG] save_cve_changes: Removed row at index {self.active_row_index}")

                # Check if there's a next row at the current index (after deletion)
                if self.active_row_index < len(self.cve_data):
                    # Load the next CVE data into modal
                    cve = self.cve_data[self.active_row_index]

                    # Get package version
                    try:
                        packages_dict = get_active_packages(engine=get_project_engine())
                        package_version = packages_dict.get(self.selected_package, "")
                    except:
                        package_version = ""

                    # Update modal data with next row's data
                    self.modal_cve_id = cve.get("cveid", "")
                    self.modal_score = cve.get("basescore", "")
                    self.modal_severity = cve.get("baseseverity", "")
                    self.modal_attack_vector = cve.get("attackvector", "")
                    self.modal_comment = cve.get("comment", "")
                    self.modal_state = self.cve_state
                    self.modal_package = self.selected_package
                    self.modal_package_version = package_version

                    # Reset filter options and button states to defaults
                    self.modal_filter_selection = ""
                    self.modal_new_state = ""
                    self.modal_save_enabled = False
                    self.modal_file_path_input = ""
                    self.modal_reason = 0

                    print(f"[DEBUG] save_cve_changes: Loaded next CVE {self.modal_cve_id}")

                    # Scroll to the active row
                    yield rx.call_script(f"scrollToActiveRow({self.active_row_index})")
                else:
                    # No more rows, close modal
                    print(f"[DEBUG] save_cve_changes: No more rows, closing modal")
                    self.close_cve_detail_modal()
                    yield
            else:
                print(f"[ERROR] save_cve_changes: Failed to update CVE")
                self.append_output(f"✗ Failed to update {self.modal_cve_id}\n")
                yield

        except Exception as e:
            error_msg = f"Error saving CVE changes: {str(e)}"
            print(f"[ERROR] save_cve_changes: {error_msg}")
            import traceback
            traceback.print_exc()
            self.append_output(f"✗ {error_msg}\n")
            yield

    def sort_by_score(self):
        """Sort CVE data by CVSS score (descending)."""
        print(f"[DEBUG] sort_by_score: Sorting by score")
        self.cve_data = sorted(
            self.cve_data,
            key=lambda x: float(x["basescore"]) if x["basescore"] else 0,
            reverse=True
        )
        self.active_row_index = -1

    def sort_by_severity(self):
        """Sort CVE data by severity (CRITICAL > HIGH > MEDIUM > LOW)."""
        print(f"[DEBUG] sort_by_severity: Sorting by severity")
        severity_order = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "": 0}
        self.cve_data = sorted(
            self.cve_data,
            key=lambda x: severity_order.get(x["baseseverity"], 0),
            reverse=True
        )
        self.active_row_index = -1

    def sort_by_vector(self):
        """Sort CVE data by attack vector."""
        print(f"[DEBUG] sort_by_vector: Sorting by attack vector")
        self.cve_data = sorted(
            self.cve_data,
            key=lambda x: x["attackvector"] if x["attackvector"] else ""
        )
        self.active_row_index = -1

    def reset_order(self):
        """Reset CVE data to original order."""
        print(f"[DEBUG] reset_order: Resetting to original order")
        self.cve_data = self.original_cve_data.copy()
        self.active_row_index = -1


def project_item(name: str, index: int) -> rx.Component:
    """Render a single project item."""
    return rx.box(
        rx.text(
            name,
            cursor="pointer",
            color="blue",
            _hover={"text_decoration": "underline"},
            on_click=lambda: State.handle_project_select(index),
        ),
        width="100%",
        text_align="center",
    )


def index() -> rx.Component:
    # Login Page (Index)
    return rx.container(
        rx.vstack(
            # Logo
            rx.image(
                src="/ositech-logo-192x192.png",
                alt="Ositech Logo",
                width="192px",
                height="192px",
            ),
            # App name and version
            rx.heading(
                "Vulnerability Managment System Ver. 1.0.0",
                size="8",
                weight="bold",
                as_="h1",
            ),
            # Message area - shows different messages based on state
            rx.cond(
                State.is_logged_in,
                rx.vstack(
                    rx.text("Select a project to continue", font_size="1.5em"),
                    rx.text(State.message, font_size="1.5em"),
                    spacing="2",
                    align="center",
                ),
                rx.text(State.message, color="red", font_size="1.5em"),
            ),
            # Conditional content based on login state
            rx.cond(
                State.is_logged_in,
                # Project selection list (shown after login)
                rx.vstack(
                    # Hidden input for keyboard navigation
                    rx.input(
                        type="text",
                        on_key_down=State.handle_project_list_keydown,
                        position="absolute",
                        opacity="0",
                        width="1px",
                        height="1px",
                        auto_focus=True,
                        read_only=True,
                    ),
                    # Project list
                    rx.vstack(
                        rx.foreach(
                            State.project_names,
                            lambda name, index: rx.box(
                                rx.text(
                                    name,
                                    font_size="1.5em",
                                    white_space="nowrap",
                                ),
                                cursor="pointer",
                                padding="8px 16px",
                                border_radius="4px",
                                background=rx.cond(
                                    State.highlighted_project_index == index,
                                    "#e3f2fd",  # Light blue background when highlighted
                                    "transparent"
                                ),
                                _hover={"background": "#e3f2fd"},
                                on_click=lambda: State.handle_project_select(index),
                            ),
                        ),
                        spacing="2",
                        align="start",
                        width="100%",
                    ),
                    spacing="0",
                    position="relative",
                ),
                # Login form (shown before login)
                rx.form(
                    rx.vstack(
                        rx.input(
                            placeholder="Enter User ID",
                            value=State.login_input,
                            on_change=State.set_login_input,
                            width="300px",
                            font_size="1.5em",
                            auto_focus=True,
                            name="username",
                            type="text",
                            autocomplete="username",
                        ),
                        rx.button(
                            "Login",
                            type="submit",
                            width="300px",
                        ),
                        spacing="4",
                        align="center",
                    ),
                    on_submit=State.handle_login,
                    width="100%",
                ),
            ),
            spacing="4",
            align="center",
            padding_top="30px",
        ),
        center_content=True,
    )


def user_management_modal() -> rx.Component:
    """User management modal dialog."""
    return rx.cond(
        State.show_user_management_modal,
        rx.box(
            # Modal overlay
            rx.box(
                # Modal content
                rx.box(
                    rx.vstack(
                        # Header
                        rx.heading(
                            "User Management",
                            size="7",
                            text_align="center",
                            margin_bottom="0px",
                            width="100%",
                        ),

                        # Create New User Section
                        rx.vstack(
                            rx.heading("Create New User", size="5", margin_bottom="0.5em"),
                            rx.text("User ID (max 20 characters)", font_weight="bold", font_size="0.9em"),
                            rx.input(
                                placeholder="Enter User ID",
                                value=State.new_user_id,
                                on_change=State.set_new_user_id,
                                max_length=20,
                                width="100%",
                            ),
                            rx.hstack(
                                rx.text("Select Projects", font_weight="bold", font_size="0.9em"),
                                rx.spacer(),
                                rx.button(
                                    "Create User",
                                    on_click=State.create_user,
                                    disabled=(State.new_user_id.strip() == "") | (State.selected_projects.length() == 0),
                                    background="#007bff",
                                    color="white",
                                    _hover={"background": "#0056b3"},
                                ),
                                width="100%",
                                align="center",
                            ),
                            # Project checkboxes
                            rx.vstack(
                                rx.foreach(
                                    State.projects_info,
                                    lambda proj: rx.hstack(
                                        rx.checkbox(
                                            on_change=lambda checked, alias=proj["alias"]: State.toggle_project_selection(alias),
                                        ),
                                        rx.text(proj["alias"]),
                                        spacing="2",
                                    ),
                                ),
                                align="start",
                                width="100%",
                                border="1px solid #ddd",
                                padding="10px",
                                border_radius="5px",
                                max_height="150px",
                                overflow_y="auto",
                            ),
                            width="100%",
                            spacing="3",
                            padding="1em",
                            background="#f8f9fa",
                            border_radius="8px",
                            margin_bottom="1.5em",
                        ),

                        # Existing Users Section
                        rx.vstack(
                            rx.hstack(
                                rx.heading(f"Existing Users ({State.all_users.length()})", size="5"),
                                rx.spacer(),
                                rx.button(
                                    "Clear All Users",
                                    on_click=State.clear_all_users,
                                    background="#dc3545",
                                    color="white",
                                    _hover={"background": "#c82333"},
                                    font_size="0.9em",
                                ),
                                width="100%",
                                align="center",
                            ),
                            rx.text("All users from the backend database", font_size="0.9em", color="#666"),
                            rx.box(
                                rx.foreach(
                                    State.all_users,
                                    lambda user: rx.box(
                                        rx.vstack(
                                            rx.hstack(
                                                rx.vstack(
                                                    rx.text(user["userid"], font_weight="bold"),
                                                    rx.text(user["email"], font_size="0.9em"),
                                                    rx.text(f"Role: {user['role']}", font_size="0.9em"),
                                                    rx.text(f"Projects: {user['project']}", font_size="0.9em"),
                                                    align="start",
                                                    spacing="1",
                                                ),
                                                rx.spacer(),
                                                rx.button(
                                                    "Delete",
                                                    on_click=State.delete_user(user["userid"]),
                                                    background="#dc3545",
                                                    color="white",
                                                    _hover={"background": "#c82333"},
                                                    font_size="0.85em",
                                                    padding="6px 12px",
                                                ),
                                                width="100%",
                                                align="center",
                                            ),
                                            padding="12px",
                                            border_bottom="1px solid #e0e0e0",
                                            width="100%",
                                        ),
                                    ),
                                ),
                                width="100%",
                                max_height="300px",
                                overflow_y="auto",
                                border="1px solid #ddd",
                                border_radius="5px",
                            ),
                            width="100%",
                            spacing="3",
                        ),

                        # Close button
                        rx.button(
                            "Close",
                            on_click=State.close_user_management_modal,
                            width="100%",
                            margin_top="1em",
                            background="#6c757d",
                            color="white",
                            _hover={"background": "#5a6268"},
                        ),

                        width="100%",
                        spacing="4",
                    ),
                    position="fixed",
                    top="50%",
                    left="50%",
                    transform="translate(-50%, -50%)",
                    background="white",
                    padding="2em",
                    border_radius="12px",
                    box_shadow="0 4px 6px rgba(0, 0, 0, 0.1)",
                    width="600px",
                    max_height="90vh",
                    overflow_y="auto",
                    z_index="1001",
                ),
                position="fixed",
                top="0",
                left="0",
                width="100vw",
                height="100vh",
                background="rgba(0, 0, 0, 0.5)",
                z_index="1000",
            ),
        ),
    )


def scan_single_package_modal() -> rx.Component:
    """Scan single package modal dialog with draggable functionality."""
    return rx.cond(
        State.show_scan_single_package_modal,
        rx.fragment(
            # Modal overlay (transparent but blocks interaction)
            rx.box(
                # Modal content (draggable)
                rx.box(
                    rx.vstack(
                        # Header with drag handle
                        rx.box(
                            rx.heading(
                                "Scan Single Package",
                                size="6",
                                text_align="center",
                                width="100%",
                                user_select="none",
                            ),
                            id="modal-drag-handle",
                            padding="0.5em 0",
                            border_bottom="2px solid #e0e0e0",
                            margin_bottom="1em",
                            cursor="move",
                            background="#f8f9fa",
                            border_radius="8px 8px 0 0",
                        ),

                        # Select Package label
                        rx.text(
                            "Select Package:",
                            font_weight="bold",
                            font_size="1em",
                            margin_bottom="0.5em",
                        ),

                        # Package dropdown
                        rx.select(
                            State.scan_package_options,
                            value=State.selected_scan_package,
                            on_change=State.select_scan_package,
                            width="100%",
                            disabled=State.command_running,
                        ),

                        # Button container
                        rx.hstack(
                            rx.button(
                                "Start Scan",
                                on_click=State.start_single_package_scan,
                                disabled=~State.scan_button_enabled | State.command_running,
                                background="#28a745",
                                color="white",
                                _hover={"background": "#218838"},
                                padding="0.5em 2em",
                            ),
                            rx.button(
                                "Cancel",
                                on_click=State.close_scan_single_package_modal,
                                disabled=State.command_running,
                                background="#6c757d",
                                color="white",
                                _hover={"background": "#5a6268"},
                                padding="0.5em 2em",
                            ),
                            spacing="4",
                            width="100%",
                            justify="center",
                            margin_top="1.5em",
                        ),

                        width="100%",
                        spacing="3",
                    ),
                    id="scan-package-modal-content",
                    position="fixed",
                    top="30%",
                    left="50%",
                    transform="translate(-50%, -30%)",
                    background="white",
                    padding="1.5em",
                    border_radius="12px",
                    box_shadow="0 8px 16px rgba(0, 0, 0, 0.3)",
                    width="500px",
                    z_index="1001",
                    border="2px solid #007bff",
                    on_mount=rx.call_script("""
                        (function() {
                            const modal = document.getElementById('scan-package-modal-content');
                            const handle = document.getElementById('modal-drag-handle');

                            if (!modal || !handle) {
                                console.log('Modal or handle not found');
                                return;
                            }

                            // Remove existing listeners if any
                            if (modal._dragHandlersAttached) {
                                return;
                            }
                            modal._dragHandlersAttached = true;

                            let isDragging = false;
                            let currentX = 0;
                            let currentY = 0;
                            let initialX = 0;
                            let initialY = 0;
                            let xOffset = 0;
                            let yOffset = 0;

                            const dragStart = function(e) {
                                initialX = e.clientX - xOffset;
                                initialY = e.clientY - yOffset;
                                isDragging = true;
                            };

                            const drag = function(e) {
                                if (isDragging) {
                                    e.preventDefault();
                                    currentX = e.clientX - initialX;
                                    currentY = e.clientY - initialY;
                                    xOffset = currentX;
                                    yOffset = currentY;
                                    setTranslate(currentX, currentY, modal);
                                }
                            };

                            const setTranslate = function(xPos, yPos, el) {
                                el.style.transform = 'translate(calc(-50% + ' + xPos + 'px), calc(-30% + ' + yPos + 'px))';
                            };

                            const dragEnd = function(e) {
                                initialX = currentX;
                                initialY = currentY;
                                isDragging = false;
                            };

                            handle.addEventListener('mousedown', dragStart, false);
                            document.addEventListener('mousemove', drag, false);
                            document.addEventListener('mouseup', dragEnd, false);
                        })();
                    """),
                ),
                position="fixed",
                top="0",
                left="0",
                width="100vw",
                height="100vh",
                z_index="1000",
                pointer_events="all",
            ),
        ),
    )


def scan_package_version_modal() -> rx.Component:
    """Scan package version modal dialog with draggable functionality."""
    return rx.cond(
        State.show_scan_package_version_modal,
        rx.fragment(
            # Modal overlay (transparent but blocks interaction)
            rx.box(
                # Modal content (draggable)
                rx.box(
                    rx.vstack(
                        # Header with drag handle
                        rx.box(
                            rx.heading(
                                "Scan Package Version",
                                size="6",
                                user_select="none",
                                margin="0",
                            ),
                            id="modal-version-drag-handle",
                            padding="0.5em 0",
                            border_bottom="2px solid #e0e0e0",
                            margin_bottom="1em",
                            cursor="move",
                            background="#f8f9fa",
                            border_radius="8px 8px 0 0",
                            display="flex",
                            justify_content="center",
                            align_items="center",
                            width="100%",
                        ),

                        # Two-column layout for dropdown and version input
                        rx.hstack(
                            # Left column - Package dropdown
                            rx.vstack(
                                rx.text(
                                    "Select Package:",
                                    font_weight="bold",
                                    font_size="1em",
                                    margin_bottom="0.5em",
                                ),
                                rx.select(
                                    State.scan_version_package_options,
                                    value=State.selected_scan_version_package,
                                    on_change=State.select_scan_version_package,
                                    width="100%",
                                    disabled=State.command_running,
                                ),
                                width="50%",
                                spacing="2",
                            ),

                            # Right column - Version input
                            rx.vstack(
                                rx.text(
                                    "Version:",
                                    font_weight="bold",
                                    font_size="1em",
                                    margin_bottom="0.5em",
                                ),
                                rx.input(
                                    id="version-input-field",
                                    placeholder="Enter version",
                                    value=State.scan_version_input,
                                    on_change=State.set_scan_version_input,
                                    width="100%",
                                    disabled=State.command_running,
                                ),
                                width="50%",
                                spacing="2",
                            ),

                            width="100%",
                            spacing="4",
                        ),

                        # Button container
                        rx.hstack(
                            rx.button(
                                "Start Scan",
                                on_click=State.start_package_version_scan,
                                disabled=~State.scan_version_button_enabled | State.command_running,
                                background="#28a745",
                                color="white",
                                _hover={"background": "#218838"},
                                padding="0.5em 2em",
                            ),
                            rx.button(
                                "Cancel",
                                on_click=State.close_scan_package_version_modal,
                                disabled=State.command_running,
                                background="#6c757d",
                                color="white",
                                _hover={"background": "#5a6268"},
                                padding="0.5em 2em",
                            ),
                            spacing="4",
                            width="100%",
                            justify="center",
                            margin_top="1.5em",
                        ),

                        width="100%",
                        spacing="3",
                    ),
                    id="scan-version-modal-content",
                    position="fixed",
                    top="30%",
                    left="50%",
                    transform="translate(-50%, -30%)",
                    background="white",
                    padding="1.5em",
                    border_radius="12px",
                    box_shadow="0 8px 16px rgba(0, 0, 0, 0.3)",
                    width="650px",
                    z_index="1001",
                    border="2px solid #007bff",
                    on_mount=rx.call_script("""
                        (function() {
                            const modal = document.getElementById('scan-version-modal-content');
                            const handle = document.getElementById('modal-version-drag-handle');

                            if (!modal || !handle) {
                                console.log('Modal or handle not found');
                                return;
                            }

                            // Remove existing listeners if any
                            if (modal._dragHandlersAttached) {
                                return;
                            }
                            modal._dragHandlersAttached = true;

                            let isDragging = false;
                            let currentX = 0;
      :                      let currentY = 0;
                            let initialX = 0;
                            let initialY = 0;
                            let xOffset = 0;
                            let yOffset = 0;

                            const dragStart = function(e) {
                                initialX = e.clientX - xOffset;
                                initialY = e.clientY - yOffset;
                                isDragging = true;
                            };

                            const drag = function(e) {
                                if (isDragging) {
                                    e.preventDefault();
                                    currentX = e.clientX - initialX;
      :                              currentY = e.clientY - initialY;
                                    xOffset = currentX;
                                    yOffset = currentY;
                                    setTranslate(currentX, currentY, modal);
                                }
                            };

                            const setTranslate = function(xPos, yPos, el) {
                                el.style.transform = 'translate(calc(-50% + ' + xPos + 'px), calc(-30% + ' + yPos + 'px))';
                            };

                            const dragEnd = function(e) {
                                initialX = currentX;
                                initialY = currentY;
                                isDragging = false;
                            };

                            handle.addEventListener('mousedown', dragStart, false);
                            document.addEventListener('mousemove', drag, false);
                            document.addEventListener('mouseup', dragEnd, false);

                            // Auto-focus and select version input when package is selected
                            setTimeout(function() {
                                const versionInput = document.getElementById('version-input-field');
                                if (versionInput) {
                                    let lastValue = '';
                                    let hasAutoSelected = false;

                                    // Check periodically for version auto-fill from package selection
                                    const checkInterval = setInterval(function() {
                                        // Only auto-select if value changed from empty to non-empty (package was selected)
                                        if (!hasAutoSelected && versionInput.value && lastValue === '') {
                                            versionInput.focus();
                                            versionInput.select();
                                            hasAutoSelected = true;
                                        }
                                        lastValue = versionInput.value;

                                        // Reset flag if input is cleared (user can select another package)
                                        if (!versionInput.value) {
                                            hasAutoSelected = false;
                                        }
                                    }, 100);
                                }
                            }, 100);
                        })();
                    """),
                ),
                position="fixed",
                top="0",
                left="0",
                width="100vw",
                height="100vh",
                z_index="1000",
                pointer_events="all",
            ),
        ),
    )


def home() -> rx.Component:
    """Home page with navigation menu, project header, and output area."""
    return rx.fragment(
        rx.script(src="/autoscroll.js"),
        user_management_modal(),
        scan_single_package_modal(),
        scan_package_version_modal(),
        rx.box(
        rx.hstack(
            # Left sidebar navigation menu
            rx.vstack(
                # Admin menu with sub-items (only show if role is Admin)
                rx.cond(
                    State.registered_role == "Admin",
                    rx.vstack(
                        rx.hstack(
                            rx.text("Admin", flex="1", font_size="20.6px", font_weight="bold"),
                            rx.cond(State.admin_expanded, rx.text("v", width="20px", font_size="20.6px"), rx.text(">", width="20px", font_size="20.6px")),
                            padding="10px 15px",
                            cursor=rx.cond(State.command_running, "not-allowed", "pointer"),
                            _hover=rx.cond(State.command_running, {}, {"background": "#f0f0f0"}),
                            border_bottom="1px solid #e0e0e0",
                            opacity=rx.cond(State.command_running, "0.5", "1"),
                            pointer_events=rx.cond(State.command_running, "none", "auto"),
                            on_click=State.toggle_admin,
                            width="100%",
                        ),
                        rx.cond(
                            State.admin_expanded,
                            rx.vstack(
                                rx.text(
                                    "Manage Users",
                                    padding="10px 15px 10px 35px",
                                    cursor=rx.cond(State.command_running, "not-allowed", "pointer"),
                                    _hover=rx.cond(State.command_running, {}, {"background": "#f0f0f0"}),
                                    font_size="18.84px",
                                    opacity=rx.cond(State.command_running, "0.5", "1"),
                                    pointer_events=rx.cond(State.command_running, "none", "auto"),
                                    on_click=State.menu_manage_users,
                                ),
                                rx.text(
                                    "Clear Scan History",
                                    padding="10px 15px 10px 35px",
                                    cursor=rx.cond(State.command_running, "not-allowed", "pointer"),
                                    _hover=rx.cond(State.command_running, {}, {"background": "#f0f0f0"}),
                                    font_size="18.84px",
                                    opacity=rx.cond(State.command_running, "0.5", "1"),
                                    pointer_events=rx.cond(State.command_running, "none", "auto"),
                                    on_click=State.menu_clear_scan_history,
                                ),
                                spacing="0",
                                width="100%",
                            ),
                        ),
                        spacing="0",
                        width="100%",
                    ),
                ),

                # Show CVE Status menu with sub-items
                rx.vstack(
                    rx.hstack(
                        rx.text("Show CVE Status", flex="1", font_size="20.6px", font_weight="bold"),
                        rx.cond(State.cve_status_expanded, rx.text("v", width="20px", font_size="20.6px"), rx.text(">", width="20px", font_size="20.6px")),
                        padding="10px 15px",
                        cursor=rx.cond(State.command_running, "not-allowed", "pointer"),
                        _hover=rx.cond(State.command_running, {}, {"background": "#f0f0f0"}),
                        border_bottom="1px solid #e0e0e0",
                        opacity=rx.cond(State.command_running, "0.5", "1"),
                        pointer_events=rx.cond(State.command_running, "none", "auto"),
                        on_click=State.toggle_cve_status,
                        width="100%",
                    ),
                    rx.cond(
                        State.cve_status_expanded,
                        rx.vstack(
                            rx.text(
                                "Show stats",
                                padding="10px 15px 10px 35px",
                                cursor=rx.cond(State.command_running, "not-allowed", "pointer"),
                                _hover=rx.cond(State.command_running, {}, {"background": "#f0f0f0"}),
                                font_size="18.84px",
                                opacity=rx.cond(State.command_running, "0.5", "1"),
                                pointer_events=rx.cond(State.command_running, "none", "auto"),
                                on_click=State.menu_show_stats,
                            ),
                            # Show scan history submenu
                            rx.vstack(
                                rx.hstack(
                                    rx.text("Show scan history", flex="1", font_size="18.84px"),
                                    rx.cond(State.scan_history_expanded, rx.text("v", width="20px", font_size="18.84px"), rx.text(">", width="20px", font_size="18.84px")),
                                    padding="10px 15px 10px 35px",
                                    cursor=rx.cond(State.command_running, "not-allowed", "pointer"),
                                    _hover=rx.cond(State.command_running, {}, {"background": "#f0f0f0"}),
                                    opacity=rx.cond(State.command_running, "0.5", "1"),
                                    pointer_events=rx.cond(State.command_running, "none", "auto"),
                                    on_click=State.toggle_scan_history,
                                    width="100%",
                                ),
                                rx.cond(
                                    State.scan_history_expanded,
                                    rx.vstack(
                                        rx.text(
                                            "Show Last",
                                            padding="10px 15px 10px 55px",
                                            cursor=rx.cond(State.command_running, "not-allowed", "pointer"),
                                            _hover=rx.cond(State.command_running, {}, {"background": "#f0f0f0"}),
                                            font_size="17.2px",
                                            opacity=rx.cond(State.command_running, "0.5", "1"),
                                            pointer_events=rx.cond(State.command_running, "none", "auto"),
                                            on_click=State.menu_show_scan_history_last,
                                        ),
                                        rx.text(
                                            "Show All",
                                            padding="10px 15px 10px 55px",
                                            cursor=rx.cond(State.command_running, "not-allowed", "pointer"),
                                            _hover=rx.cond(State.command_running, {}, {"background": "#f0f0f0"}),
                                            font_size="17.2px",
                                            opacity=rx.cond(State.command_running, "0.5", "1"),
                                            pointer_events=rx.cond(State.command_running, "none", "auto"),
                                            on_click=State.menu_show_scan_history_all,
                                        ),
                                        spacing="0",
                                        width="100%",
                                    ),
                                ),
                                spacing="0",
                                width="100%",
                            ),
                            rx.text(
                                "Show dependencies",
                                padding="10px 15px 10px 35px",
                                cursor=rx.cond(State.command_running, "not-allowed", "pointer"),
                                _hover=rx.cond(State.command_running, {}, {"background": "#f0f0f0"}),
                                font_size="18.84px",
                                opacity=rx.cond(State.command_running, "0.5", "1"),
                                pointer_events=rx.cond(State.command_running, "none", "auto"),
                                on_click=State.menu_show_dependencies,
                            ),
                            rx.text(
                                "Create full report",
                                padding="10px 15px 10px 35px",
                                cursor=rx.cond(State.command_running, "not-allowed", "pointer"),
                                _hover=rx.cond(State.command_running, {}, {"background": "#f0f0f0"}),
                                font_size="18.84px",
                                opacity=rx.cond(State.command_running, "0.5", "1"),
                                pointer_events=rx.cond(State.command_running, "none", "auto"),
                                # on_click=State.menu_create_full_report,  # Old: creates physical file
                                on_click=State.show_cve_report,  # New: Route Over File pattern
                            ),
                            spacing="0",
                            width="100%",
                        ),
                    ),
                    spacing="0",
                    width="100%",
                ),

                # Triage CVEs (no sub-items)
                rx.text(
                    "Triage CVEs",
                    padding="10px 15px",
                    cursor=rx.cond(State.command_running, "not-allowed", "pointer"),
                    _hover=rx.cond(State.command_running, {}, {"background": "#f0f0f0"}),
                    border_bottom="1px solid #e0e0e0",
                    font_size="20.6px",
                    font_weight="bold",
                    opacity=rx.cond(State.command_running, "0.5", "1"),
                    pointer_events=rx.cond(State.command_running, "none", "auto"),
                    on_click=State.menu_triage_cves,
                ),

                # Scan Vulnerabilities menu with sub-items
                rx.vstack(
                    rx.hstack(
                        rx.text("Scan Vulnerabilities", flex="1", font_size="20.6px", font_weight="bold"),
                        rx.cond(State.scan_vuln_expanded, rx.text("v", width="20px", font_size="20.6px"), rx.text(">", width="20px", font_size="20.6px")),
                        padding="10px 15px",
                        cursor=rx.cond(State.command_running, "not-allowed", "pointer"),
                        _hover=rx.cond(State.command_running, {}, {"background": "#f0f0f0"}),
                        border_bottom="1px solid #e0e0e0",
                        opacity=rx.cond(State.command_running, "0.5", "1"),
                        pointer_events=rx.cond(State.command_running, "none", "auto"),
                        on_click=State.toggle_scan_vuln,
                        width="100%",
                    ),
                    rx.cond(
                        State.scan_vuln_expanded,
                        rx.vstack(
                            rx.text(
                                "Scan all Packages",
                                padding="10px 15px 10px 35px",
                                cursor=rx.cond(State.command_running, "not-allowed", "pointer"),
                                _hover=rx.cond(State.command_running, {}, {"background": "#f0f0f0"}),
                                font_size="18.84px",
                                opacity=rx.cond(State.command_running, "0.5", "1"),
                                pointer_events=rx.cond(State.command_running, "none", "auto"),
                                on_click=State.menu_scan_all_packages,
                            ),
                            rx.text(
                                "Scan single Package",
                                padding="10px 15px 10px 35px",
                                cursor=rx.cond(State.command_running, "not-allowed", "pointer"),
                                _hover=rx.cond(State.command_running, {}, {"background": "#f0f0f0"}),
                                font_size="18.84px",
                                opacity=rx.cond(State.command_running, "0.5", "1"),
                                pointer_events=rx.cond(State.command_running, "none", "auto"),
                                on_click=State.menu_scan_single_package,
                            ),
                            rx.text(
                                "Scan Package Version",
                                padding="10px 15px 10px 35px",
                                cursor=rx.cond(State.command_running, "not-allowed", "pointer"),
                                _hover=rx.cond(State.command_running, {}, {"background": "#f0f0f0"}),
                                font_size="18.84px",
                                opacity=rx.cond(State.command_running, "0.5", "1"),
                                pointer_events=rx.cond(State.command_running, "none", "auto"),
                                on_click=State.menu_scan_package_version,
                            ),
                            spacing="0",
                            width="100%",
                        ),
                    ),
                    spacing="0",
                    width="100%",
                ),

                # Clear Output (no sub-items)
                rx.text(
                    "Clear Output",
                    padding="10px 15px",
                    cursor=rx.cond(State.command_running, "not-allowed", "pointer"),
                    _hover=rx.cond(State.command_running, {}, {"background": "#f0f0f0"}),
                    border_bottom="1px solid #e0e0e0",
                    font_size="20.6px",
                    font_weight="bold",
                    opacity=rx.cond(State.command_running, "0.5", "1"),
                    pointer_events=rx.cond(State.command_running, "none", "auto"),
                    on_click=State.clear_output,
                ),

                # Logout (no sub-items)
                rx.text(
                    "Logout",
                    padding="10px 15px",
                    cursor=rx.cond(State.command_running, "not-allowed", "pointer"),
                    _hover=rx.cond(State.command_running, {}, {"background": "#f0f0f0"}),
                    border_bottom="1px solid #e0e0e0",
                    font_size="20.6px",
                    font_weight="bold",
                    opacity=rx.cond(State.command_running, "0.5", "1"),
                    pointer_events=rx.cond(State.command_running, "none", "auto"),
                    on_click=State.logout,
                ),

                width="320px",
                background="#f8f9fa",
                border_right="1px solid #e0e0e0",
                spacing="0",
                align="stretch",
                min_height="100vh",
            ),
            # Right side: header and content
            rx.vstack(
                # Project name header with spinner
                rx.hstack(
                    rx.heading(
                        State.registered_project_name,
                        size="7",
                        color="#0066cc",
                    ),
                    rx.cond(
                        State.show_spinner,
                        rx.spinner(
                            size="3",
                            loading=True,
                            color="#0066cc",
                            width="48px",
                            height="48px",
                        ),
                        rx.fragment()
                    ),
                    spacing="3",
                    align="center",
                    justify="center",
                    padding="20px",
                    border_bottom="1px solid #e0e0e0",
                    width="100%",
                    flex_shrink="0",
                ),
                # Output/content area
                rx.box(
                    rx.text(
                        State.output_text,
                        white_space="pre-wrap",
                        font_family="monospace",
                    ),
                    id="output-area",
                    width="100%",
                    padding="20px",
                    margin="20px",
                    background="white",
                    overflow_y="auto",
                    border="1px solid #d0d0d0",
                    border_radius="8px",
                    flex="1",
                ),
                width="100%",
                height="100vh",
                spacing="0",
                align="stretch",
            ),
            spacing="0",
            width="100%",
            align="stretch",
        ),
        width="100vw",
        height="100vh",
        overflow="hidden",
        ),
    )


def unfixed_cve_modal() -> rx.Component:
    """Unfixed CVE modal dialog - draggable."""
    return rx.cond(
        (State.show_cve_detail_modal) & (State.modal_state == "Unfixed"),
        rx.box(
            # Modal overlay
            rx.box(
                # Modal content (draggable)
                rx.box(
                    # Drag bar / Title bar
                    rx.hstack(
                        # Left side: Package name (version)
                        rx.text(
                            f"{State.modal_package} ({State.modal_package_version})",
                            font_weight="bold",
                            font_size="1.1em",
                        ),
                        rx.spacer(),
                        # Right side: State - CVE ID X
                        rx.hstack(
                            rx.text(
                                f"{State.modal_state} - ",
                                font_weight="bold",
                            ),
                            rx.text(
                                State.modal_cve_id,
                                color="blue",
                                text_decoration="underline",
                                cursor="pointer",
                                on_click=State.handle_cve_id_click,
                                font_weight="bold",
                            ),
                            rx.text(
                                " ✕",
                                font_size="1.5em",
                                cursor="pointer",
                                on_click=State.close_cve_detail_modal,
                                margin_left="15px",
                                _hover={"color": "red"},
                            ),
                            align="center",
                            spacing="1",
                        ),
                        width="100%",
                        padding="12px 20px",
                        background="#f0f0f0",
                        border_bottom="2px solid #ccc",
                        cursor="move",
                        id="modal-drag-handle",
                        align="center",
                    ),

                    # Modal body content
                    rx.box(
                        rx.vstack(
                            # Row 1: Filter Options fieldset with radio buttons and Set as Fixed button
                            rx.hstack(
                                # Filter Options fieldset
                                rx.el.fieldset(
                                    rx.el.legend("Filter Options", style={"font-weight": "bold"}),
                                    rx.radio(
                                        ["Set Not Applicable", "Set Low Risk", "Other Reason"],
                                        value=State.modal_filter_selection,
                                        on_change=State.handle_filter_option_change,
                                        direction="row",
                                        spacing="3",
                                    ),
                                    style={
                                        "padding": "10px",
                                        "border": "1px solid #ccc",
                                        "border-radius": "5px",
                                    },
                                ),
                                rx.spacer(),
                                # Set as Fixed button
                                rx.button(
                                    "Set as Fixed",
                                    on_click=State.handle_set_as_fixed,
                                    background="#17a2b8",
                                    color="white",
                                    _hover={"background": "#138496"},
                                ),
                                width="100%",
                                align="center",
                            ),

                            # Row 2: Conditional file path input and Lookup button (only for linux package)
                            rx.cond(
                                State.modal_package == "linux",
                                rx.hstack(
                                    rx.input(
                                        placeholder="Enter file path...",
                                        value=State.modal_file_path_input,
                                        on_change=State.set_modal_file_path_input,
                                        on_key_down=State.handle_file_path_key_down,
                                        width="100%",
                                    ),
                                    rx.button(
                                        "Lookup",
                                        on_click=State.handle_file_path_lookup,
                                        disabled=State.is_lookup_button_disabled,
                                        width="100px",
                                    ),
                                    width="100%",
                                    spacing="3",
                                ),
                            ),

                            # Row 3: Comment label and Clear button
                            rx.hstack(
                                rx.text("Comment:", font_weight="bold"),
                                rx.spacer(),
                                rx.button(
                                    "Clear",
                                    on_click=State.clear_modal_comment,
                                    size="2",
                                    variant="soft",
                                ),
                                width="100%",
                                align="center",
                            ),

                            # Row 4: Multi-line comment textarea
                            rx.text_area(
                                placeholder="Enter your comment here...",
                                value=State.modal_comment,
                                on_change=State.set_modal_comment,
                                on_double_click=State.handle_comment_double_click,
                                id="modal-comment-textarea",
                                width="100%",
                                height="100px",
                            ),

                            width="100%",
                            spacing="3",
                        ),
                        padding="20px",
                        flex="1",
                        overflow_y="auto",
                    ),

                    # Bottom section with Save and Skip buttons
                    rx.box(
                        rx.hstack(
                            rx.spacer(),
                            rx.button(
                                "Save",
                                on_click=State.save_cve_changes,
                                disabled=~State.modal_save_enabled,
                                background="#28a745",
                                color="white",
                                _hover={"background": "#218838"},
                                width="70px",
                            ),
                            rx.button(
                                "Skip",
                                on_click=State.skip_to_next_cve,
                                background="#007bff",
                                color="white",
                                _hover={"background": "#0056b3"},
                                width="70px",
                            ),
                            width="100%",
                            spacing="3",
                        ),
                        padding="0 20px 20px 20px",
                    ),

                    id="cve-detail-modal",
                    position="fixed",
                    top="50%",
                    left="50%",
                    transform="translate(-50%, -50%)",
                    background="white",
                    border="2px solid #333",
                    border_radius="8px",
                    box_shadow="0 4px 20px rgba(0, 0, 0, 0.3)",
                    width="950px",
                    min_height="450px",
                    max_height="90vh",
                    z_index="2000",
                    display="flex",
                    flex_direction="column",
                ),
                position="fixed",
                top="0",
                left="0",
                width="100vw",
                height="100vh",
                background="rgba(0, 0, 0, 0.4)",
                z_index="1999",
            ),
        ),
    )


def filtered_cve_modal() -> rx.Component:
    """Filtered CVE modal dialog - draggable."""
    return rx.cond(
        (State.show_cve_detail_modal) & (State.modal_state == "Filtered"),
        rx.box(
            # Modal overlay
            rx.box(
                # Modal content (draggable)
                rx.box(
                    # Drag bar / Title bar
                    rx.hstack(
                        # Left side: Package name (version)
                        rx.text(
                            f"{State.modal_package} ({State.modal_package_version})",
                            font_weight="bold",
                            font_size="1.1em",
                        ),
                        rx.spacer(),
                        # Right side: State - CVE ID X
                        rx.hstack(
                            rx.text(
                                f"{State.modal_state} - ",
                                font_weight="bold",
                            ),
                            rx.text(
                                State.modal_cve_id,
                                color="blue",
                                text_decoration="underline",
                                cursor="pointer",
                                on_click=State.handle_cve_id_click,
                                font_weight="bold",
                            ),
                            rx.text(
                                " ✕",
                                font_size="1.5em",
                                cursor="pointer",
                                on_click=State.close_cve_detail_modal,
                                margin_left="15px",
                                _hover={"color": "red"},
                            ),
                            align="center",
                            spacing="1",
                        ),
                        width="100%",
                        padding="12px 20px",
                        background="#f0f0f0",
                        border_bottom="2px solid #ccc",
                        cursor="move",
                        id="modal-drag-handle",
                        align="center",
                    ),

                    # Modal body content
                    rx.box(
                        rx.vstack(
                            # Row 1: Set as Unfixed button (centered)
                            rx.hstack(
                                rx.spacer(),
                                rx.button(
                                    "Set as Unfixed",
                                    on_click=State.handle_set_as_unfixed,
                                    background="#17a2b8",
                                    color="white",
                                    _hover={"background": "#138496"},
                                ),
                                rx.spacer(),
                                width="100%",
                                align="center",
                            ),

                            # Row 2: Comment label and Clear button
                            rx.hstack(
                                rx.text("Comment:", font_weight="bold"),
                                rx.spacer(),
                                rx.button(
                                    "Clear",
                                    on_click=State.clear_modal_comment,
                                    size="2",
                                    variant="soft",
                                ),
                                width="100%",
                                align="center",
                            ),

                            # Row 3: Multi-line comment textarea
                            rx.text_area(
                                placeholder="Enter your comment here...",
                                value=State.modal_comment,
                                on_change=State.set_modal_comment,
                                id="modal-comment-textarea",
                                width="100%",
                                height="100px",
                            ),

                            width="100%",
                            spacing="3",
                        ),
                        padding="20px",
                        flex="1",
                        overflow_y="auto",
                    ),

                    # Bottom section with Save and Skip buttons
                    rx.box(
                        rx.hstack(
                            rx.spacer(),
                            rx.button(
                                "Save",
                                on_click=State.save_cve_changes,
                                disabled=~State.modal_save_enabled,
                                background="#28a745",
                                color="white",
                                _hover={"background": "#218838"},
                                width="70px",
                            ),
                            rx.button(
                                "Skip",
                                on_click=State.skip_to_next_cve,
                                background="#007bff",
                                color="white",
                                _hover={"background": "#0056b3"},
                                width="70px",
                            ),
                            width="100%",
                            spacing="3",
                        ),
                        padding="0 20px 20px 20px",
                    ),

                    id="cve-detail-modal",
                    position="fixed",
                    top="50%",
                    left="50%",
                    transform="translate(-50%, -50%)",
                    background="white",
                    border="2px solid #333",
                    border_radius="8px",
                    box_shadow="0 4px 20px rgba(0, 0, 0, 0.3)",
                    width="950px",
                    min_height="350px",
                    max_height="90vh",
                    z_index="2000",
                    display="flex",
                    flex_direction="column",
                ),
                position="fixed",
                top="0",
                left="0",
                width="100vw",
                height="100vh",
                background="rgba(0, 0, 0, 0.4)",
                z_index="1999",
            ),
        ),
    )


def fixed_cve_modal() -> rx.Component:
    """Fixed CVE modal dialog - draggable."""
    return rx.cond(
        (State.show_cve_detail_modal) & (State.modal_state == "Fixed"),
        rx.box(
            # Modal overlay
            rx.box(
                # Modal content (draggable)
                rx.box(
                    # Drag bar / Title bar
                    rx.hstack(
                        # Left side: Package name (version)
                        rx.text(
                            f"{State.modal_package} ({State.modal_package_version})",
                            font_weight="bold",
                            font_size="1.1em",
                        ),
                        rx.spacer(),
                        # Right side: State - CVE ID X
                        rx.hstack(
                            rx.text(
                                f"{State.modal_state} - ",
                                font_weight="bold",
                            ),
                            rx.text(
                                State.modal_cve_id,
                                color="blue",
                                text_decoration="underline",
                                cursor="pointer",
                                on_click=State.handle_cve_id_click,
                                font_weight="bold",
                            ),
                            rx.text(
                                " ✕",
                                font_size="1.5em",
                                cursor="pointer",
                                on_click=State.close_cve_detail_modal,
                                margin_left="15px",
                                _hover={"color": "red"},
                            ),
                            align="center",
                            spacing="1",
                        ),
                        width="100%",
                        padding="12px 20px",
                        background="#f0f0f0",
                        border_bottom="2px solid #ccc",
                        cursor="move",
                        id="modal-drag-handle",
                        align="center",
                    ),

                    # Modal body content
                    rx.box(
                        rx.vstack(
                            # Row 1: Filter Options fieldset with radio buttons and Set as Fixed button
                            rx.hstack(
                                # Filter Options fieldset
                                rx.el.fieldset(
                                    rx.el.legend("Filter Options", style={"font-weight": "bold"}),
                                    rx.radio(
                                        ["Set Not Applicable", "Set Low Risk", "Other Reason"],
                                        value=State.modal_filter_selection,
                                        on_change=State.handle_filter_option_change,
                                        direction="row",
                                        spacing="3",
                                    ),
                                    style={
                                        "padding": "10px",
                                        "border": "1px solid #ccc",
                                        "border-radius": "5px",
                                    },
                                ),
                                rx.spacer(),
                                # Set as Fixed button
                                rx.button(
                                    "Set as Fixed",
                                    on_click=State.handle_set_as_fixed,
                                    background="#17a2b8",
                                    color="white",
                                    _hover={"background": "#138496"},
                                ),
                                width="100%",
                                align="center",
                            ),

                            # Row 2: Conditional file path input and Lookup button (only for linux package)
                            rx.cond(
                                State.modal_package == "linux",
                                rx.hstack(
                                    rx.input(
                                        placeholder="Enter file path...",
                                        value=State.modal_file_path_input,
                                        on_change=State.set_modal_file_path_input,
                                        on_key_down=State.handle_file_path_key_down,
                                        width="100%",
                                    ),
                                    rx.button(
                                        "Lookup",
                                        on_click=State.handle_file_path_lookup,
                                        disabled=State.is_lookup_button_disabled,
                                        width="100px",
                                    ),
                                    width="100%",
                                    spacing="3",
                                ),
                            ),

                            # Row 3: Comment label and Clear button
                            rx.hstack(
                                rx.text("Comment:", font_weight="bold"),
                                rx.spacer(),
                                rx.button(
                                    "Clear",
                                    on_click=State.clear_modal_comment,
                                    size="2",
                                    variant="soft",
                                ),
                                width="100%",
                                align="center",
                            ),

                            # Row 4: Multi-line comment textarea
                            rx.text_area(
                                placeholder="Enter your comment here...",
                                value=State.modal_comment,
                                on_change=State.set_modal_comment,
                                id="modal-comment-textarea",
                                width="100%",
                                height="100px",
                            ),

                            width="100%",
                            spacing="3",
                        ),
                        padding="20px",
                        flex="1",
                        overflow_y="auto",
                    ),

                    # Bottom section with Save and Skip buttons
                    rx.box(
                        rx.hstack(
                            rx.spacer(),
                            rx.button(
                                "Save",
                                on_click=State.save_cve_changes,
                                disabled=~State.modal_save_enabled,
                                background="#28a745",
                                color="white",
                                _hover={"background": "#218838"},
                                width="70px",
                            ),
                            rx.button(
                                "Skip",
                                on_click=State.skip_to_next_cve,
                                background="#007bff",
                                color="white",
                                _hover={"background": "#0056b3"},
                                width="70px",
                            ),
                            width="100%",
                            spacing="3",
                        ),
                        padding="0 20px 20px 20px",
                    ),

                    id="cve-detail-modal",
                    position="fixed",
                    top="50%",
                    left="50%",
                    transform="translate(-50%, -50%)",
                    background="white",
                    border="2px solid #333",
                    border_radius="8px",
                    box_shadow="0 4px 20px rgba(0, 0, 0, 0.3)",
                    width="950px",
                    min_height="450px",
                    max_height="90vh",
                    z_index="2000",
                    display="flex",
                    flex_direction="column",
                ),
                position="fixed",
                top="0",
                left="0",
                width="100vw",
                height="100vh",
                background="rgba(0, 0, 0, 0.4)",
                z_index="1999",
            ),
        ),
    )


def triage_page() -> rx.Component:
    """CVE Triage System page."""
    return rx.fragment(
        # JavaScript for draggable modal
        rx.script("""
            // Make modal draggable
            function makeDraggable() {
                const modal = document.getElementById('cve-detail-modal');
                const dragHandle = document.getElementById('modal-drag-handle');

                if (!modal || !dragHandle) {
                    return;
                }

                let isDragging = false;
                let currentX;
                let currentY;
                let initialX;
                let initialY;
                let xOffset = 0;
                let yOffset = 0;

                dragHandle.addEventListener('mousedown', dragStart);
                document.addEventListener('mousemove', drag);
                document.addEventListener('mouseup', dragEnd);

                function dragStart(e) {
                    initialX = e.clientX - xOffset;
                    initialY = e.clientY - yOffset;

                    if (e.target === dragHandle || dragHandle.contains(e.target)) {
                        isDragging = true;
                    }
                }

                function drag(e) {
                    if (isDragging) {
                        e.preventDefault();

                        currentX = e.clientX - initialX;
                        currentY = e.clientY - initialY;

                        xOffset = currentX;
                        yOffset = currentY;

                        setTranslate(currentX, currentY, modal);
                    }
                }

                function dragEnd(e) {
                    initialX = currentX;
                    initialY = currentY;

                    isDragging = false;
                }

                function setTranslate(xPos, yPos, el) {
                    el.style.transform = `translate(calc(-50% + ${xPos}px), calc(-50% + ${yPos}px))`;
                }
            }

            // Initialize draggable on load and when modal appears
            document.addEventListener('DOMContentLoaded', function() {
                setTimeout(makeDraggable, 100);
            });

            // Re-initialize when modal is shown
            setInterval(makeDraggable, 500);
        """),
        # JavaScript for scrolling to active row
        rx.script("""
            function scrollToActiveRow(rowIndex) {
                console.log('Scrolling to row index:', rowIndex);
                const container = document.getElementById('cve-table-scroll-container');
                if (!container) {
                    console.error('Table container not found');
                    return;
                }

                const tbody = container.querySelector('tbody');
                if (!tbody) {
                    console.error('tbody not found');
                    return;
                }

                const rows = tbody.querySelectorAll('tr');
                console.log('Total rows:', rows.length);

                if (rowIndex >= 0 && rowIndex < rows.length) {
                    const targetRow = rows[rowIndex];
                    console.log('Target row found:', targetRow);

                    // Scroll the row into view
                    targetRow.scrollIntoView({
                        behavior: 'smooth',
                        block: 'center',
                        inline: 'nearest'
                    });
                } else {
                    console.error('Row index out of bounds:', rowIndex);
                }
            }
        """),
        # JavaScript to disable browser back button on triage page
        rx.script("""
            // Disable browser back button on triage page - aggressive approach
            (function() {
                let triagePage = true;

                // Function to lock history
                function lockHistory() {
                    history.pushState(null, null, location.href);
                }

                // Initial lock
                lockHistory();

                // Continuously push state every 100ms to prevent back navigation
                const intervalId = setInterval(function() {
                    if (window.location.pathname !== '/triage') {
                        clearInterval(intervalId);
                        triagePage = false;
                        return;
                    }
                    lockHistory();
                }, 100);

                // Handle popstate event
                window.addEventListener('popstate', function(event) {
                    if (triagePage && window.location.pathname === '/triage') {
                        lockHistory();
                        console.log('Back button disabled. Please use the "Back to Home" button.');
                    }
                });

                // Handle beforeunload as backup
                window.addEventListener('beforeunload', function(event) {
                    if (window.location.pathname === '/triage') {
                        lockHistory();
                    }
                });
            })();
        """),
        # CVE Detail Modals - conditional based on state
        unfixed_cve_modal(),
        filtered_cve_modal(),
        fixed_cve_modal(),
        rx.box(
        rx.vstack(
            # Top row: Back to Home button (left) and Title (center)
            rx.hstack(
                rx.button(
                    "Back to Home",
                    on_click=State.close_triage_page,
                    color_scheme="blue",
                    size="3",
                ),
                rx.heading(
                    "CVE Triage System",
                    size="8",
                    color="blue",
                    font_weight="bold",
                    style={"position": "absolute", "left": "50%", "transform": "translateX(-50%)"},
                ),
                width="100%",
                position="relative",
                margin_bottom="10px",
            ),

            # Project name (centered, larger bold font)
            rx.text(
                State.registered_project_name,
                font_size="28px",
                font_weight="bold",
                text_align="center",
                width="100%",
                margin_bottom="5px",
            ),

            # Horizontal ruler
            rx.divider(width="100%", margin_top="10px", margin_bottom="10px"),

            # Row with Package dropdown, CVE State fieldset, and Search components
            rx.hstack(
                # Package dropdown (left justified)
                rx.select(
                    State.package_options,
                    placeholder="Select Package",
                    value=State.selected_package,
                    on_change=State.handle_package_selection,
                    width="250px",
                    size="2",
                ),

                # CVE State fieldset with radio buttons
                rx.el.fieldset(
                    rx.el.legend("CVE State", style={"font-weight": "bold"}),
                    rx.radio(
                        ["Unfixed", "Filtered", "Fixed"],
                        value=State.cve_state,
                        on_change=State.handle_cve_state_change,
                        direction="row",
                        spacing="4",
                        disabled=rx.cond(State.selected_package == "", True, False),
                    ),
                    disabled=rx.cond(State.selected_package == "", True, False),
                    style={
                        "margin-left": "25px",
                        "padding": "10px",
                        "border": "1px solid #ccc",
                        "border-radius": "5px",
                    },
                ),

                # Spacer to push search components to the right
                rx.box(flex="1"),

                # Search input and button (right justified)
                rx.input(
                    placeholder="Enter CVE ID...",
                    value=State.search_cve_input,
                    on_change=State.set_search_cve_input,
                    width="200px",
                    disabled=rx.cond(State.cve_data.length() == 0, True, False),
                ),
                rx.button(
                    "Search",
                    on_click=State.handle_search_cve,
                    color_scheme="blue",
                    disabled=rx.cond(State.search_cve_input == "", True, False),
                ),

                width="100%",
                align="center",
                margin_bottom="20px",
            ),

            # Search result message (conditionally displayed)
            rx.cond(
                State.search_result_message != "",
                rx.text(
                    State.search_result_message,
                    font_size="16px",
                    font_weight="bold",
                    color=rx.cond(
                        State.search_result_message.contains("not found"),
                        "red",
                        "green"
                    ),
                    margin_bottom="10px",
                    text_align="center",
                ),
            ),

            # CVE List heading with row count
            rx.hstack(
                rx.heading(
                    "CVE List",
                    size="6",
                    font_weight="bold",
                ),
                rx.text(
                    f"Count: {State.cve_data.length()}",
                    font_size="18px",
                    font_weight="bold",
                    color="gray",
                    margin_left="15px",
                ),
                align="center",
                margin_bottom="10px",
            ),

            # Sort buttons row - aligned with table columns
            rx.hstack(
                # Spacer for CVE ID column (140px + borders/padding)
                rx.box(width="140px"),
                # Score button aligned with CVSS Score column (88px)
                rx.box(
                    rx.button("Score", on_click=State.sort_by_score, size="2", variant="soft"),
                    width="88px",
                    display="flex",
                    justify_content="center",
                    margin_right="20px",
                ),
                # Severity button aligned with Severity column (76px)
                rx.box(
                    rx.button("Severity", on_click=State.sort_by_severity, size="2", variant="soft"),
                    width="76px",
                    display="flex",
                    justify_content="center",
                ),
                # Vector button aligned with Attack Vector column (155px)
                rx.box(
                    rx.button("Vector", on_click=State.sort_by_vector, size="2", variant="soft"),
                    width="155px",
                    display="flex",
                    justify_content="center",
                ),
                # Reset Order button aligned with Comment column
                rx.box(
                    rx.button("Reset Order", on_click=State.reset_order, size="2", variant="soft", color_scheme="gray"),
                    display="flex",
                    justify_content="flex-start",
                    margin_left="10px",
                ),
                spacing="0",
                margin_bottom="10px",
                width="100%",
            ),

            # HTML Table with scrollable tbody
            rx.box(
                rx.box(
                    rx.el.table(
                        rx.el.thead(
                            rx.el.tr(
                                rx.el.th(
                                    "CVE ID",
                                    style={
                                        "border": "1px solid #d1d5db",
                                        "padding": "4px 16px",
                                        "text-align": "left",
                                        "font-weight": "bold",
                                        "width": "140px",
                                        "background-color": "blue",
                                        "color": "white",
                                        "position": "sticky",
                                        "top": "0",
                                        "z-index": "2",
                                    },
                                ),
                                rx.el.th(
                                    "CVSS Score",
                                    style={
                                        "border": "1px solid #d1d5db",
                                        "padding": "4px 16px",
                                        "text-align": "center",
                                        "font-weight": "bold",
                                        "width": "88px",
                                        "background-color": "blue",
                                        "color": "white",
                                        "position": "sticky",
                                        "top": "0",
                                        "z-index": "2",
                                    },
                                ),
                                rx.el.th(
                                    "Severity",
                                    style={
                                        "border": "1px solid #d1d5db",
                                        "padding": "4px 16px",
                                        "text-align": "center",
                                        "font-weight": "bold",
                                        "width": "76px",
                                        "background-color": "blue",
                                        "color": "white",
                                        "position": "sticky",
                                        "top": "0",
                                        "z-index": "2",
                                    },
                                ),
                                rx.el.th(
                                    "Attack Vector",
                                    style={
                                        "border": "1px solid #d1d5db",
                                        "padding": "4px 16px",
                                        "text-align": "center",
                                        "font-weight": "bold",
                                        "width": "155px",
                                        "background-color": "blue",
                                        "color": "white",
                                        "position": "sticky",
                                        "top": "0",
                                        "z-index": "2",
                                    },
                                ),
                                rx.el.th(
                                    "Comment",
                                    style={
                                        "border": "1px solid #d1d5db",
                                        "padding": "4px 16px",
                                        "text-align": "left",
                                        "font-weight": "bold",
                                        "background-color": "blue",
                                        "color": "white",
                                        "position": "sticky",
                                        "top": "0",
                                        "z-index": "2",
                                    },
                                ),
                            ),
                        ),
                        rx.el.tbody(
                            rx.cond(
                                State.cve_data.length() == 0,
                                rx.el.tr(
                                    rx.el.td(
                                        "Select a CVE State from above to display data",
                                        col_span=5,
                                        style={
                                            "border": "1px solid #d1d5db",
                                            "padding": "16px",
                                            "text-align": "center",
                                            "font-weight": "bold",
                                            "color": "#6b7280",
                                        },
                                    ),
                                ),
                                rx.foreach(
                                    State.cve_data,
                                    lambda row, index: rx.el.tr(
                                        rx.el.td(
                                            row["cveid"],
                                            style={
                                                "border": "1px solid #d1d5db",
                                                "padding": "4px 16px",
                                                "text-align": "left",
                                                "width": "140px",
                                                "white-space": "nowrap",
                                                "background-color": rx.cond(
                                                    State.active_row_index == index,
                                                    "#d3d3d3",  # Light grey for selected row
                                                    "white"
                                                ),
                                                "cursor": "pointer",
                                            },
                                        ),
                                        rx.el.td(
                                            row["basescore"],
                                            style={
                                                "border": "1px solid #d1d5db",
                                                "padding": "4px 16px",
                                                "text-align": "center",
                                                "width": "88px",
                                                "background-color": rx.cond(
                                                    State.active_row_index == index,
                                                    "#d3d3d3",  # Light grey for selected row
                                                    "white"
                                                ),
                                                "cursor": "pointer",
                                            },
                                        ),
                                        rx.el.td(
                                            row["baseseverity"],
                                            style={
                                                "border": "1px solid #d1d5db",
                                                "padding": "4px 16px",
                                                "text-align": "center",
                                                "width": "76px",
                                                "background-color": rx.cond(
                                                    State.active_row_index == index,
                                                    "#d3d3d3",  # Light grey for selected row
                                                    "white"
                                                ),
                                                "cursor": "pointer",
                                            },
                                        ),
                                        rx.el.td(
                                            row["attackvector"],
                                            style={
                                                "border": "1px solid #d1d5db",
                                                "padding": "4px 16px",
                                                "text-align": "center",
                                                "width": "155px",
                                                "background-color": rx.cond(
                                                    State.active_row_index == index,
                                                    "#d3d3d3",  # Light grey for selected row
                                                    "white"
                                                ),
                                                "cursor": "pointer",
                                            },
                                        ),
                                        rx.el.td(
                                            row["comment"],
                                            style={
                                                "border": "1px solid #d1d5db",
                                                "padding": "4px 16px",
                                                "text-align": "left",
                                                "background-color": rx.cond(
                                                    State.active_row_index == index,
                                                    "#d3d3d3",  # Light grey for selected row
                                                    "white"
                                                ),
                                                "cursor": "pointer",
                                            },
                                        ),
                                        on_click=State.select_row(index),
                                        on_double_click=State.handle_row_double_click(index),
                                        style={"cursor": "pointer"},
                                    ),
                                ),
                            ),
                        ),
                        style={
                            "width": "100%",
                            "border-collapse": "collapse",
                            "border-spacing": "0",
                        },
                    ),
                    id="cve-table-scroll-container",
                    style={
                        "overflow": "hidden",
                        "overflow-y": "scroll",
                        "height": "500px",
                    },
                ),
                width="100%",
            ),

            spacing="0",
            width="100%",
            padding="5px",
        ),
        padding="5px",
        ),
    )


def report_viewer() -> rx.Component:
    """
    Report viewer page - displays dynamic HTML content.
    Uses the 'Route Over File' pattern to render HTML reports in a new tab.
    """
    return rx.html(State.dynamic_html)


app = rx.App()
app.add_page(index, route="/", on_load=State.load_projects)
app.add_page(home, route="/home", on_load=State.load_home_page)
app.add_page(triage_page, route="/triage", on_load=State.load_triage_page)
app.add_page(report_viewer, route="/report-viewer", title="CVE Report", on_load=State.load_report_viewer)
