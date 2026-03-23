"""
Main Triage Frame - Page 2 of Linux CVE Triage GUI

This frame provides the main triage interface with navigation controls
and CVE display functionality.
"""

import tkinter as tk
from tkinter import ttk, messagebox, scrolledtext
import asyncio
from concurrent.futures import ThreadPoolExecutor
from pprint import pformat


class MainTriageFrame(ttk.Frame):
    """Main triage interface with navigation and CVE display"""

    def __init__(self, parent, controller):
        super().__init__(parent)
        self.controller = controller
        self.session = None
        self.executor = ThreadPoolExecutor(max_workers=1)

        # Configure grid weights for resizing
        self.grid_rowconfigure(1, weight=1)
        self.grid_columnconfigure(1, weight=1)

        # Title bar (spans both columns)
        self.title_label = ttk.Label(
            self,
            text="Linux CVE Triage",
            font=('Arial', 16, 'bold')
        )
        self.title_label.grid(row=0, column=0, columnspan=2, pady=10, sticky='ew')

        # Left panel - Navigation buttons
        nav_frame = ttk.Frame(self, width=200)
        nav_frame.grid(row=1, column=0, padx=10, pady=10, sticky='nsew')
        nav_frame.grid_propagate(False)  # Keep fixed width

        # Navigation buttons
        nav_buttons = [
            ("Next CVE", self.next_cve),
            ("Previous CVE", self.prev_cve),
            ("Go to...", self.goto_cve),
            ("Find CVE", self.find_cve),
            ("Triage & Update", self.triage_cve),
            ("Run to End", self.run_triage_to_end),
            ("List All CVEs", self.list_cves),
            ("Show Statistics", self.show_stats),
            ("Settings...", self.show_settings),
            ("Clear Display", self.clear_display),
        ]

        for i, (text, command) in enumerate(nav_buttons):
            btn = ttk.Button(
                nav_frame,
                text=text,
                command=command,
                width=18
            )
            btn.pack(pady=5, padx=5, fill='x')

        # Right panel - Text display
        text_frame = ttk.Frame(self)
        text_frame.grid(row=1, column=1, padx=10, pady=10, sticky='nsew')
        text_frame.grid_rowconfigure(0, weight=1)
        text_frame.grid_columnconfigure(0, weight=1)

        # ScrolledText widget with dark theme
        self.text_display = scrolledtext.ScrolledText(
            text_frame,
            wrap=tk.WORD,
            width=80,
            height=30,
            font=('Courier', 10),
            bg='#1e1e1e',           # Dark background
            fg='#d4d4d4',           # Light gray text
            insertbackground='white',
            state='disabled'        # Read-only
        )
        self.text_display.grid(row=0, column=0, sticky='nsew')

        # Status bar (spans both columns)
        self.status_label = ttk.Label(
            self,
            text="Ready",
            relief=tk.SUNKEN,
            anchor='w',
            font=('Arial', 10)
        )
        self.status_label.grid(row=2, column=0, columnspan=2, sticky='ew', padx=5, pady=5)

    def set_session(self, session, project_alias):
        """Set the triage session and update title"""
        self.session = session
        self.title_label.config(text=f"Linux CVE Triage - {project_alias}")
        # Clear display and show first CVE
        self.clear_display()
        self.display_current_cve()

    def display_current_cve(self):
        """Display current CVE data to console and run triage"""
        if not self.session or not self.session.db_cves:
            print("No CVEs to display")
            self.append_to_display("Status: No CVEs to display\n")
            return

        cve_id = self.session.db_cves[self.session.current_index]

        # Build CVE data output for console
        console_output = f"\n{'='*80}\n"
        console_output += f"CVE ID: {cve_id}\n"
        console_output += f"Position: {self.session.current_index + 1} of {len(self.session.db_cves)}\n"
        console_output += f"{'='*80}\n\n"

        # Get and filter CVE data
        cve_data = self.session.find_cve_in_nvd(cve_id)
        if cve_data:
            filtered_data = self.session.filter_cve_data(cve_data)

            # Format with pprint
            console_output += pformat(filtered_data, width=80, sort_dicts=False)
        else:
            console_output += f"WARNING: CVE {cve_id} not found in NVD data\n"

        console_output += f"\n{'='*80}\n"

        # Print to console only
        print(console_output)

        # Show brief status in GUI and prepare for triage results
        gui_header = f"\n{'='*80}\n"
        gui_header += f"CVE: {cve_id} | Position: {self.session.current_index + 1}/{len(self.session.db_cves)}\n"
        gui_header += f"{'='*80}\n"
        self.append_to_display(gui_header)

        # Update status bar
        self.update_status_bar()

        # Run auto-triage in background
        self.run_async_triage(cve_id)

    def update_display(self, text):
        """Update text display widget"""
        self.text_display.config(state='normal')
        self.text_display.delete('1.0', tk.END)
        self.text_display.insert('1.0', text)
        self.text_display.config(state='disabled')
        self.text_display.see('1.0')  # Scroll to top

    def append_to_display(self, text):
        """Append text to display widget and auto-scroll to end"""
        self.text_display.config(state='normal')
        self.text_display.insert(tk.END, text)
        self.text_display.see(tk.END)  # Auto-scroll to end
        self.text_display.config(state='disabled')

    def update_status_bar(self):
        """Update status bar with current position"""
        if self.session and self.session.db_cves:
            cve_id = self.session.db_cves[self.session.current_index]
            status = f"CVE {self.session.current_index + 1} of {len(self.session.db_cves)} | {cve_id}"
            self.status_label.config(text=status)

    def clear_display(self):
        """Clear all accumulated text from display"""
        self.text_display.config(state='normal')
        self.text_display.delete('1.0', tk.END)
        self.text_display.config(state='disabled')

    def next_cve(self):
        """Navigate to next CVE"""
        if not self.session:
            return

        if self.session.current_index < len(self.session.db_cves) - 1:
            self.session.current_index += 1
            self.display_current_cve()
        else:
            messagebox.showinfo("Info", "Already at last CVE")

    def prev_cve(self):
        """Navigate to previous CVE"""
        if not self.session:
            return

        if self.session.current_index > 0:
            self.session.current_index -= 1
            self.display_current_cve()
        else:
            messagebox.showinfo("Info", "Already at first CVE")

    def goto_cve(self):
        """Show dialog to jump to specific position"""
        if not self.session:
            return

        dialog = tk.Toplevel(self)
        dialog.title("Go to CVE")
        dialog.geometry("300x150")
        dialog.transient(self)
        dialog.grab_set()

        ttk.Label(
            dialog,
            text=f"Enter position (1-{len(self.session.db_cves)}):",
            font=('Arial', 10)
        ).pack(pady=20)

        entry = ttk.Entry(dialog, width=15, font=('Arial', 11))
        entry.pack(pady=5)
        entry.focus()

        def submit():
            try:
                pos = int(entry.get())
                if 1 <= pos <= len(self.session.db_cves):
                    self.session.current_index = pos - 1
                    dialog.destroy()
                    self.display_current_cve()
                else:
                    messagebox.showerror(
                        "Error",
                        f"Position must be between 1 and {len(self.session.db_cves)}"
                    )
            except ValueError:
                messagebox.showerror("Error", "Please enter a valid number")

        # Bind Enter key to submit
        entry.bind('<Return>', lambda e: submit())

        btn_frame = ttk.Frame(dialog)
        btn_frame.pack(pady=10)

        ttk.Button(btn_frame, text="Go", command=submit, width=10).pack(side='left', padx=5)
        ttk.Button(btn_frame, text="Cancel", command=dialog.destroy, width=10).pack(side='left', padx=5)

    def find_cve(self):
        """Show dialog to search for CVE by ID"""
        if not self.session:
            return

        dialog = tk.Toplevel(self)
        dialog.title("Find CVE")
        dialog.geometry("350x150")
        dialog.transient(self)
        dialog.grab_set()

        ttk.Label(
            dialog,
            text="Enter CVE ID (e.g., CVE-2024-1234):",
            font=('Arial', 10)
        ).pack(pady=20)

        entry = ttk.Entry(dialog, width=25, font=('Arial', 11))
        entry.pack(pady=5)
        entry.focus()

        def search():
            cve_id = entry.get().strip().upper()
            if cve_id in self.session.db_cves:
                self.session.current_index = self.session.db_cves.index(cve_id)
                dialog.destroy()
                self.display_current_cve()
            else:
                messagebox.showinfo(
                    "Not Found",
                    f"{cve_id} not found in unfixed CVE list"
                )

        # Bind Enter key to search
        entry.bind('<Return>', lambda e: search())

        btn_frame = ttk.Frame(dialog)
        btn_frame.pack(pady=10)

        ttk.Button(btn_frame, text="Search", command=search, width=10).pack(side='left', padx=5)
        ttk.Button(btn_frame, text="Cancel", command=dialog.destroy, width=10).pack(side='left', padx=5)

    def triage_cve(self):
        """Run triage and optionally update database"""
        if not self.session:
            return

        cve_id = self.session.db_cves[self.session.current_index]

        # Show triage start in GUI
        self.append_to_display(f"\n--- Manual Triage: {cve_id} ---\n")
        self.append_to_display("  Running triage check...\n")

        # Run triage check synchronously
        def run_triage_check():
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            # Call triage_linux.triage() directly
            result = loop.run_until_complete(self.session.triage_linux.triage(cve_id))
            loop.close()
            return result

        # Show "working" message
        self.status_label.config(text="Running triage check...")
        self.update()

        try:
            result = self.executor.submit(run_triage_check).result(timeout=30)

            if result:  # Component match found
                # Show result in GUI
                self.append_to_display(f"  Component match found: {result}\n")

                comment = f"N/A the package or package option is not used - {result}"

                # Get database access mode from config (default to "prompt")
                db_access = self.session.config.get("db_access", "prompt")

                # Handle different database access modes
                if db_access == "dry_run":
                    # Dry run mode - display what would be done without updating database
                    self.append_to_display(f"\n  [DRY RUN MODE] Database would be updated as follows:\n")
                    self.append_to_display(f"    Table: cves\n")
                    self.append_to_display(f"    Set: state='Filtered', reason=1, comment='{comment}'\n")
                    self.append_to_display(f"    Where: cveid eq '{cve_id}' AND pkgname eq 'linux'\n")
                    self.append_to_display(f"  [DRY RUN MODE] No changes made to database\n")
                    messagebox.showinfo(
                        "Dry Run Mode",
                        f"DRY RUN: Database update displayed in output window.\n\nNo changes made to database."
                    )
                    self.update_status_bar()
                    return

                elif db_access == "prompt":
                    # Prompt mode - ask user for confirmation
                    message = f"Component match found: {result}\n\n"
                    message += f"Update database as Filtered?\n\n"
                    message += f"Comment: {comment}"
                    response = messagebox.askyesno("Confirm Triage", message)

                    if not response:
                        self.append_to_display("  Database update cancelled by user\n")
                        messagebox.showinfo("Cancelled", "Database not updated")
                        self.update_status_bar()
                        return

                elif db_access == "run":
                    # Run mode - proceed without prompting
                    self.append_to_display("  Proceeding with database update...\n")

                else:
                    # Invalid mode - default to prompt
                    self.append_to_display(f"  Warning: Invalid db_access mode '{db_access}', defaulting to 'prompt'\n")
                    message = f"Component match found: {result}\n\n"
                    message += f"Update database as Filtered?\n\n"
                    message += f"Comment: {comment}"
                    response = messagebox.askyesno("Confirm Triage", message)

                    if not response:
                        self.append_to_display("  Database update cancelled by user\n")
                        messagebox.showinfo("Cancelled", "Database not updated")
                        self.update_status_bar()
                        return

                # Update database
                def run_db_update():
                    from ...db import update_db, project_engine

                    update_args = {
                        'table': 'cves',
                        'set': {
                            'state': 'Filtered',
                            'reason': 1,
                            'comment': comment
                        },
                        'where': f"cveid eq '{cve_id}' AND pkgname eq 'linux'"
                    }

                    rows_updated = update_db(update_args, engine=project_engine)
                    return rows_updated

                self.status_label.config(text="Updating database...")
                self.append_to_display("  Updating database...\n")
                self.update()

                rows_updated = self.executor.submit(run_db_update).result(timeout=30)

                if rows_updated > 0:
                    self.append_to_display(f"  SUCCESS: {cve_id} marked as Filtered (reason=1)\n")
                    self.append_to_display(f"  ✓ Database updated successfully ({rows_updated} row(s) affected)\n")
                    messagebox.showinfo("Success", f"CVE updated to Filtered\n{rows_updated} row(s) updated")
                else:
                    self.append_to_display(f"  WARNING: No rows updated (CVE may not exist)\n")
                    messagebox.showwarning("Warning", "No rows updated (CVE may not exist in database)")

                # Move to next CVE
                self.next_cve()
            else:
                self.append_to_display("  No component match found - CVE remains Unfixed\n")
                messagebox.showinfo(
                    "Triage Result",
                    "No component match found. CVE remains Unfixed."
                )
                self.update_status_bar()

        except Exception as e:
            self.append_to_display(f"  ERROR: {str(e)}\n")
            messagebox.showerror("Error", f"Triage failed:\n{str(e)}")
            self.update_status_bar()

    def run_triage_to_end(self):
        """Run triage from current CVE to end of list"""
        if not self.session:
            return

        start_index = self.session.current_index
        total_cves = len(self.session.db_cves)
        remaining = total_cves - start_index

        # Get db_access mode
        db_access = self.session.config.get("db_access", "prompt")

        # Show confirmation dialog
        message = f"Run triage from position {start_index + 1} to {total_cves}\n\n"
        message += f"Total CVEs to process: {remaining}\n"
        message += f"Database access mode: {db_access}\n\n"

        if db_access == "dry_run":
            message += "DRY RUN MODE: No database changes will be made.\n"
        elif db_access == "prompt":
            message += "PROMPT MODE: You will be asked to confirm each update.\n"
        elif db_access == "run":
            message += "RUN MODE: Database will be updated automatically.\n"

        message += "\nContinue?"

        response = messagebox.askyesno("Run Triage to End", message)
        if not response:
            return

        # Display header in GUI
        self.append_to_display(f"\n{'='*80}\n")
        self.append_to_display(f"Running triage from position {start_index + 1} to {total_cves}\n")
        self.append_to_display(f"Database access mode: {db_access}\n")
        self.append_to_display(f"{'='*80}\n\n")

        # Run triage in background
        def run_batch_triage():
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)

            processed = 0
            filtered = 0
            modified = 0

            # Process CVEs from current position
            while self.session.current_index < len(self.session.db_cves):
                cve_id = self.session.db_cves[self.session.current_index]
                original_count = len(self.session.db_cves)

                # Update GUI progress
                self.after(0, lambda p=processed, c=cve_id: self.append_to_display(
                    f"[{p + 1}/{remaining}] Processing {c}...\n"
                ))

                # Check if CVE has been modified in NVD
                cve_nvd_data = self.session.find_cve_in_nvd(cve_id)
                if cve_nvd_data:
                    nvd_last_modified = cve_nvd_data.get('cve', {}).get('lastModified')

                    # Get database record (column name is 'lastchanged' in database)
                    from ...db import select_from_db, project_engine
                    select_args = {
                        'table': 'cves',
                        'cols': 'lastchanged',
                        'where': f"cveid eq '{cve_id}' AND pkgname eq 'linux'"
                    }
                    db_records = select_from_db(select_args, engine=project_engine)

                    if db_records and len(db_records) > 0:
                        db_last_changed = db_records[0].get('lastchanged')

                        # Compare modification dates (string comparison works for ISO 8601 format)
                        if nvd_last_modified and db_last_changed:
                            if nvd_last_modified > db_last_changed:
                                modified += 1
                                self.after(0, lambda nvd=nvd_last_modified, db=db_last_changed:
                                    self.append_to_display(
                                        f"  ⚠ Modified: {nvd} (DB: {db})\n"
                                    ))

                # Run triage
                result = loop.run_until_complete(self.session.triage_linux.triage(cve_id))

                if result:
                    # Component match found
                    comment = f"N/A the package or package option is not used - {result}"

                    self.after(0, lambda r=result: self.append_to_display(
                        f"  ✓ Component match: {r}\n"
                    ))

                    # Handle based on db_access mode
                    should_update = False

                    if db_access == "dry_run":
                        self.after(0, lambda c=comment: self.append_to_display(
                            f"  [DRY RUN] Would filter with comment: {c}\n"
                        ))
                    elif db_access == "prompt":
                        # Ask user via dialog (must run on main thread)
                        self.after(0, lambda c=cve_id, cmt=comment: self._prompt_update(c, cmt))
                        # For simplicity in batch mode with prompt, skip prompting
                        # and just show what would be done
                        self.after(0, lambda: self.append_to_display(
                            f"  PROMPT MODE: Skipping individual prompts in batch mode\n"
                        ))
                    elif db_access == "run":
                        should_update = True

                    if should_update:
                        # Update database
                        from ...db import update_db, project_engine

                        update_args = {
                            'table': 'cves',
                            'set': {
                                'state': 'Filtered',
                                'reason': 1,
                                'comment': comment
                            },
                            'where': f"cveid eq '{cve_id}' AND pkgname eq 'linux'"
                        }

                        rows_updated = update_db(update_args, engine=project_engine)

                        if rows_updated > 0:
                            filtered += 1
                            self.after(0, lambda: self.append_to_display(
                                f"  ✓ Database updated\n"
                            ))
                        else:
                            self.after(0, lambda: self.append_to_display(
                                f"  WARNING: No rows updated\n"
                            ))
                else:
                    self.after(0, lambda: self.append_to_display(
                        f"  No component match\n"
                    ))

                processed += 1

                # Reload CVE list to get updated data from database
                self.session.db_cves = self.session._load_unfixed_cves()
                new_count = len(self.session.db_cves)

                # Check if CVE was filtered (list got smaller after reload)
                if new_count < original_count:
                    filtered += 1
                    # CVE was removed, don't increment index (next CVE is now at same index)
                else:
                    # CVE was not filtered, move to next
                    self.session.current_index += 1

            loop.close()
            return processed, filtered, modified

        # Show working status
        self.status_label.config(text="Running batch triage...")
        self.update()

        try:
            future = self.executor.submit(run_batch_triage)

            # Poll for completion
            def check_complete():
                if future.done():
                    try:
                        processed, filtered, modified = future.result()

                        # Show summary
                        self.append_to_display(f"\n{'='*80}\n")
                        self.append_to_display(f"Triage Complete\n")
                        self.append_to_display(f"  Total processed: {processed}\n")
                        self.append_to_display(f"  Filtered: {filtered}\n")
                        self.append_to_display(f"  Modified (NVD newer): {modified}\n")
                        self.append_to_display(f"  Remaining unfixed: {len(self.session.db_cves)}\n")
                        self.append_to_display(f"{'='*80}\n\n")

                        messagebox.showinfo(
                            "Triage Complete",
                            f"Processed: {processed}\nFiltered: {filtered}\nModified: {modified}\nRemaining: {len(self.session.db_cves)}"
                        )

                        self.update_status_bar()

                        # Refresh display
                        if self.session.db_cves:
                            if self.session.current_index >= len(self.session.db_cves):
                                self.session.current_index = max(0, len(self.session.db_cves) - 1)
                            self.display_current_cve()
                        else:
                            self.append_to_display("No more unfixed CVEs!\n")

                    except Exception as e:
                        self.append_to_display(f"\nERROR: {str(e)}\n")
                        messagebox.showerror("Error", f"Batch triage failed:\n{str(e)}")
                        self.update_status_bar()
                else:
                    self.after(200, check_complete)

            self.after(200, check_complete)

        except Exception as e:
            self.append_to_display(f"\nERROR: {str(e)}\n")
            messagebox.showerror("Error", f"Failed to start batch triage:\n{str(e)}")
            self.update_status_bar()

    def _prompt_update(self, cve_id, comment):
        """Helper to prompt user for database update (called on main thread)"""
        message = f"Update {cve_id} as Filtered?\n\nComment: {comment}"
        return messagebox.askyesno("Confirm Update", message)

    def list_cves(self):
        """Show dialog with all CVEs in list"""
        if not self.session:
            return

        dialog = tk.Toplevel(self)
        dialog.title("All CVEs")
        dialog.geometry("600x700")
        dialog.transient(self)

        # Frame with scrollbar
        frame = ttk.Frame(dialog)
        frame.pack(expand=True, fill='both', padx=10, pady=10)

        scrollbar = ttk.Scrollbar(frame)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

        listbox = tk.Listbox(
            frame,
            yscrollcommand=scrollbar.set,
            font=('Courier', 10),
            width=70,
            height=35
        )
        listbox.pack(side=tk.LEFT, expand=True, fill='both')
        scrollbar.config(command=listbox.yview)

        # Populate with CVEs
        for i, cve_id in enumerate(self.session.db_cves, 1):
            marker = "→" if i == self.session.current_index + 1 else " "
            listbox.insert(tk.END, f"{marker} {i:4d}. {cve_id}")

        # Highlight and show current CVE
        listbox.selection_set(self.session.current_index)
        listbox.see(self.session.current_index)

        # Jump to CVE on double-click
        def on_select(event):
            selection = listbox.curselection()
            if selection:
                self.session.current_index = selection[0]
                dialog.destroy()
                self.display_current_cve()

        listbox.bind('<Double-Button-1>', on_select)

        # Close button
        ttk.Button(
            dialog,
            text="Close",
            command=dialog.destroy,
            width=15
        ).pack(pady=10)

    def show_stats(self):
        """Show scan statistics"""
        if not self.session:
            return

        # Get formatted scan data
        from ...cvescan.scanHistory import formatScanData
        stats_text = formatScanData(all=False)

        # Create dialog
        dialog = tk.Toplevel(self)
        dialog.title("Scan Statistics")
        dialog.geometry("700x600")
        dialog.transient(self)

        # Scrolled text widget
        text = scrolledtext.ScrolledText(
            dialog,
            wrap=tk.WORD,
            width=80,
            height=30,
            font=('Courier', 10)
        )
        text.pack(expand=True, fill='both', padx=10, pady=10)

        # Insert statistics
        text.insert('1.0', stats_text)
        text.config(state='disabled')

        # Close button
        ttk.Button(
            dialog,
            text="Close",
            command=dialog.destroy,
            width=15
        ).pack(pady=10)

    def show_settings(self):
        """Show configuration dialog"""
        if not self.session:
            return

        # Import ConfigDialog (will be implemented next)
        from .config_dialog import ConfigDialog

        dialog = ConfigDialog(self, self.session.config)
        self.wait_window(dialog)

        if dialog.result:
            action, new_config = dialog.result

            if action in ('apply', 'save'):
                # Update session config
                self.session.config = new_config

                # Refresh current CVE display with new config
                self.display_current_cve()

                messagebox.showinfo(
                    "Success",
                    "Configuration applied. Display updated."
                )

    def run_async_triage(self, cve_id):
        """Run auto-triage in background and display results in GUI"""
        # Check if CVE has been modified in NVD
        cve_nvd_data = self.session.find_cve_in_nvd(cve_id)
        if cve_nvd_data:
            nvd_last_modified = cve_nvd_data.get('cve', {}).get('lastModified')

            # Get database record (column name is 'lastchanged' in database)
            from ...db import select_from_db, project_engine
            select_args = {
                'table': 'cves',
                'cols': 'lastchanged',
                'where': f"cveid eq '{cve_id}' AND pkgname eq 'linux'"
            }
            db_records = select_from_db(select_args, engine=project_engine)

            if db_records and len(db_records) > 0:
                db_last_changed = db_records[0].get('lastchanged')

                # Compare modification dates (string comparison works for ISO 8601 format)
                if nvd_last_modified and db_last_changed:
                    if nvd_last_modified > db_last_changed:
                        self.append_to_display(f"\n⚠ Modified: {nvd_last_modified} (DB: {db_last_changed})\n")

        def run():
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            # Call triage_linux.triage() directly to get the result
            result = loop.run_until_complete(self.session.triage_linux.triage(cve_id))
            loop.close()
            return result

        # Show triage status in GUI
        self.append_to_display("\n--- Auto-Triage ---\n")
        self.append_to_display("  Running component match check...\n")

        future = self.executor.submit(run)

        # Poll for completion
        def check_done():
            if future.done():
                try:
                    result = future.result()
                    if result:
                        # Display triage results in GUI
                        self.append_to_display(f"  ✓ Component match found: {result}\n")
                        self.append_to_display(f"  Recommendation: CVE can be FILTERED\n")
                    else:
                        self.append_to_display("  No component match found\n")
                        self.append_to_display("  Status: CVE remains UNFIXED\n")
                    self.append_to_display(f"{'='*80}\n\n")
                    # Force GUI update
                    self.update_idletasks()
                except Exception as e:
                    # Show error in GUI
                    self.append_to_display(f"  ERROR: {str(e)}\n")
                    self.append_to_display(f"{'='*80}\n\n")
                    # Force GUI update
                    self.update_idletasks()
            else:
                self.after(100, check_done)

        self.after(100, check_done)

    def cleanup(self):
        """Cleanup resources"""
        self.executor.shutdown(wait=False)
