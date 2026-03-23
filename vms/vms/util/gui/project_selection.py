"""
Project Selection Frame - Page 1 of Linux CVE Triage GUI

This frame allows users to select a project from the database
before proceeding to the main triage interface.
"""

import tkinter as tk
from tkinter import ttk, messagebox


class ProjectSelectionFrame(ttk.Frame):
    """Frame for selecting a project from the database"""

    def __init__(self, parent, controller):
        super().__init__(parent)
        self.controller = controller
        self.projects = []
        self.selected_project = None

        # Title
        title = ttk.Label(
            self,
            text="Select Project",
            font=('Arial', 16, 'bold')
        )
        title.grid(row=0, column=0, pady=20)

        # Listbox frame with scrollbar
        list_frame = ttk.Frame(self)
        list_frame.grid(row=1, column=0, padx=20, pady=10, sticky='nsew')

        scrollbar = ttk.Scrollbar(list_frame)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

        self.project_listbox = tk.Listbox(
            list_frame,
            height=15,
            width=50,
            yscrollcommand=scrollbar.set,
            activestyle='dotbox',
            font=('Arial', 11)
        )
        self.project_listbox.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.config(command=self.project_listbox.yview)

        # Bind selection event
        self.project_listbox.bind('<<ListboxSelect>>', self.on_select)
        self.project_listbox.bind('<Double-Button-1>', self.on_double_click)

        # Status label
        self.status_label = ttk.Label(
            self,
            text="Loading projects...",
            font=('Arial', 10)
        )
        self.status_label.grid(row=2, column=0, pady=10)

        # Continue button (initially disabled)
        self.continue_btn = ttk.Button(
            self,
            text="Continue →",
            command=self.on_continue,
            state='disabled',
            width=15
        )
        self.continue_btn.grid(row=3, column=0, pady=20)

        # Configure grid weights
        self.grid_rowconfigure(1, weight=1)
        self.grid_columnconfigure(0, weight=1)

        # Load projects from database
        self.load_projects()

    def load_projects(self):
        """Load projects from the database"""
        try:
            from ...db import select_from_db, admin_engine

            select_args = {
                'table': 'projects',
                'cols': 'alias, name, dbname',
                'sortby': 'alias ASC'
            }

            results = select_from_db(select_args, engine=admin_engine)

            if results:
                self.projects = results
                self.project_listbox.delete(0, tk.END)

                for project in self.projects:
                    alias = project['alias']
                    name = project.get('name', '')
                    display_text = f"{alias}"
                    if name and name != alias:
                        display_text += f" ({name})"
                    self.project_listbox.insert(tk.END, display_text)

                self.status_label.config(
                    text=f"{len(self.projects)} project(s) available"
                )
            else:
                self.status_label.config(text="No projects found")
                messagebox.showwarning(
                    "No Projects",
                    "No projects found in database"
                )

        except Exception as e:
            self.status_label.config(text="Error loading projects")
            messagebox.showerror(
                "Database Error",
                f"Failed to load projects:\n{str(e)}"
            )

    def on_select(self, event):
        """Handle project selection"""
        selection = self.project_listbox.curselection()
        if selection:
            index = selection[0]
            self.selected_project = self.projects[index]
            self.continue_btn.config(state='normal')
        else:
            self.selected_project = None
            self.continue_btn.config(state='disabled')

    def on_double_click(self, event):
        """Handle double-click to select and continue"""
        selection = self.project_listbox.curselection()
        if selection:
            index = selection[0]
            self.selected_project = self.projects[index]
            self.on_continue()

    def on_continue(self):
        """Handle Continue button click"""
        if not self.selected_project:
            messagebox.showwarning(
                "No Selection",
                "Please select a project first"
            )
            return

        alias = self.selected_project['alias']
        dbname = self.selected_project['dbname']

        # Derive project path
        import os
        proj_dir = alias.replace(' ', '_')
        current_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        project_path = os.path.normpath(
            os.path.join(current_dir, '..', '..', 'projects', proj_dir)
        )

        # Ensure trailing slash
        if not project_path.endswith('/'):
            project_path = project_path + '/'

        # Initialize session in controller
        try:
            self.controller.initialize_session(alias, project_path, dbname)
        except Exception as e:
            messagebox.showerror(
                "Initialization Error",
                f"Failed to initialize session:\n{str(e)}"
            )
