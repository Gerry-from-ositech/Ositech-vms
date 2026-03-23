"""
Main GUI Window - Linux CVE Triage Application

Manages frame switching between project selection and main triage interface.
"""

import tkinter as tk
from tkinter import messagebox
from .project_selection import ProjectSelectionFrame
from .main_triage import MainTriageFrame


class LinuxTriageGUI(tk.Tk):
    """Main GUI application window"""

    def __init__(self):
        super().__init__()

        self.title("Linux CVE Triage")
        self.geometry("1000x700")

        # Session reference
        self.session = None

        # Container for frames
        container = tk.Frame(self)
        container.pack(fill='both', expand=True)
        container.grid_rowconfigure(0, weight=1)
        container.grid_columnconfigure(0, weight=1)

        # Create frames
        self.frames = {}

        # Page 1: Project Selection
        self.frames['ProjectSelection'] = ProjectSelectionFrame(container, self)
        self.frames['ProjectSelection'].grid(row=0, column=0, sticky='nsew')

        # Page 2: Main Triage
        self.frames['MainTriage'] = MainTriageFrame(container, self)
        self.frames['MainTriage'].grid(row=0, column=0, sticky='nsew')

        # Show project selection first
        self.show_frame('ProjectSelection')

        # Handle window close
        self.protocol("WM_DELETE_WINDOW", self.on_closing)

    def show_frame(self, frame_name):
        """Raise the specified frame to the top"""
        frame = self.frames[frame_name]
        frame.tkraise()

    def initialize_session(self, alias, project_path, dbname):
        """
        Initialize the triage session for the selected project

        Args:
            alias: Project alias (e.g., "Test1")
            project_path: Full path to project directory with trailing slash
            dbname: Database name for the project
        """
        try:
            # Step 1: Set project configuration
            from ... import projConfig
            projConfig.proj_file_path = project_path

            # Step 2: Set project database
            from ...db import set_project_db
            set_project_db(dbname)

            # Step 3: Create session (this will import TriageLinux with correct proj_file_path)
            from ..runLinuxTriage import LinuxTriageSession
            self.session = LinuxTriageSession(project_path=project_path)

            # Step 4: Pass session to main triage frame
            self.frames['MainTriage'].set_session(self.session, alias)

            # Step 5: Switch to main triage frame
            self.show_frame('MainTriage')

        except Exception as e:
            # Propagate exception to be handled by calling code
            raise

    def on_closing(self):
        """Handle window close event"""
        if self.session:
            # Cleanup main triage frame resources
            self.frames['MainTriage'].cleanup()

        self.destroy()
