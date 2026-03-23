"""
Configuration Dialog - Interactive settings editor for triage_config.py

Allows users to select display profiles and modify configuration settings.
"""

import tkinter as tk
from tkinter import ttk, messagebox
import os


class ConfigDialog(tk.Toplevel):
    """Configuration settings dialog"""

    def __init__(self, parent, current_config):
        super().__init__(parent)
        self.title("Configuration Settings")
        self.geometry("550x650")
        self.result = None
        self.current_config = current_config.copy()

        # Make dialog modal
        self.transient(parent)
        self.grab_set()

        # Profile selection
        profile_frame = ttk.LabelFrame(self, text="Display Profile", padding=10)
        profile_frame.pack(fill='x', padx=10, pady=10)

        self.profile_var = tk.StringVar(value=self.get_current_profile())

        profiles = [
            ("full", "Full - All CVE fields"),
            ("summary", "Summary - Basic info + newest metrics"),
            ("clean", "Clean - Recommended view (default)"),
            ("metrics_only", "Metrics Only - Focus on CVSS scores"),
            ("minimal", "Minimal - ID, status, description"),
            ("references", "References - With patch links"),
        ]

        for value, text in profiles:
            rb = ttk.Radiobutton(
                profile_frame,
                text=text,
                value=value,
                variable=self.profile_var,
                command=self.on_profile_change
            )
            rb.pack(anchor='w', pady=2)

        # Profile description
        self.profile_desc = ttk.Label(
            profile_frame,
            text="",
            foreground='gray',
            wraplength=500,
            font=('Arial', 9, 'italic')
        )
        self.profile_desc.pack(anchor='w', pady=5, padx=20)
        self.update_profile_description()

        # Display options
        display_frame = ttk.LabelFrame(self, text="Display Options", padding=10)
        display_frame.pack(fill='x', padx=10, pady=10)

        # Width
        width_frame = ttk.Frame(display_frame)
        width_frame.pack(fill='x', pady=5)
        ttk.Label(width_frame, text="Width (characters):").pack(side='left')
        self.width_var = tk.IntVar(value=current_config.get('display_width', 100))
        width_spin = ttk.Spinbox(
            width_frame,
            from_=60,
            to=200,
            textvariable=self.width_var,
            width=10
        )
        width_spin.pack(side='left', padx=5)

        # Depth
        depth_frame = ttk.Frame(display_frame)
        depth_frame.pack(fill='x', pady=5)
        ttk.Label(depth_frame, text="Depth (None = unlimited):").pack(side='left')
        depth_value = current_config.get('display_depth', None)
        self.depth_var = tk.StringVar(value=str(depth_value) if depth_value is not None else 'None')
        depth_entry = ttk.Entry(depth_frame, textvariable=self.depth_var, width=10)
        depth_entry.pack(side='left', padx=5)

        # Other settings
        other_frame = ttk.LabelFrame(self, text="Other Settings", padding=10)
        other_frame.pack(fill='x', padx=10, pady=10)

        self.show_position_var = tk.BooleanVar(
            value=current_config.get('show_position', True)
        )
        ttk.Checkbutton(
            other_frame,
            text="Show position in unfixed list",
            variable=self.show_position_var
        ).pack(anchor='w', pady=2)

        self.auto_uppercase_var = tk.BooleanVar(
            value=current_config.get('auto_uppercase', True)
        )
        ttk.Checkbutton(
            other_frame,
            text="Auto-uppercase CVE IDs in search",
            variable=self.auto_uppercase_var
        ).pack(anchor='w', pady=2)

        # Buttons
        button_frame = ttk.Frame(self)
        button_frame.pack(fill='x', padx=10, pady=20)

        ttk.Button(
            button_frame,
            text="Apply",
            command=self.apply_config,
            width=15
        ).pack(side='left', padx=5)

        ttk.Button(
            button_frame,
            text="Save to File",
            command=self.save_to_file,
            width=15
        ).pack(side='left', padx=5)

        ttk.Button(
            button_frame,
            text="Cancel",
            command=self.destroy,
            width=15
        ).pack(side='left', padx=5)

    def get_current_profile(self):
        """Determine which profile matches current config"""
        try:
            from ...util.triage_config import active_profile
            return active_profile or "full"
        except:
            return "full"

    def update_profile_description(self):
        """Update profile description text"""
        try:
            from ...util.triage_config import display_profiles
            profile = self.profile_var.get()
            if profile in display_profiles:
                desc = display_profiles[profile].get('description', '')
                self.profile_desc.config(text=f"Fields: {desc}")
        except:
            pass

    def on_profile_change(self):
        """Update description when profile changes"""
        self.update_profile_description()

    def apply_config(self):
        """Apply configuration to current session"""
        new_config = self.build_config()
        self.result = ('apply', new_config)
        self.destroy()

    def save_to_file(self):
        """Save configuration to triage_config.py file"""
        new_config = self.build_config()
        profile = self.profile_var.get()

        try:
            # Find triage_config.py
            import vms.util.triage_config as tc_module
            config_path = tc_module.__file__

            # Read current file
            with open(config_path, 'r') as f:
                lines = f.readlines()

            # Update active_profile line
            updated = False
            for i, line in enumerate(lines):
                if line.strip().startswith('active_profile ='):
                    lines[i] = f'active_profile = "{profile}"   # Updated by GUI\n'
                    updated = True
                    break

            if not updated:
                messagebox.showerror(
                    "Error",
                    "Could not find 'active_profile' in triage_config.py"
                )
                return

            # Write back
            with open(config_path, 'w') as f:
                f.writelines(lines)

            messagebox.showinfo("Saved", "Configuration saved to triage_config.py")

            self.result = ('save', new_config)
            self.destroy()

        except Exception as e:
            messagebox.showerror(
                "Error",
                f"Failed to save configuration:\n{str(e)}"
            )

    def build_config(self):
        """Build config dictionary from dialog values"""
        from ...util.triage_config import display_profiles

        profile = self.profile_var.get()
        config = {
            'display_width': self.width_var.get(),
            'show_position': self.show_position_var.get(),
            'auto_uppercase': self.auto_uppercase_var.get(),
        }

        # Parse depth (handle "None" string)
        depth_str = self.depth_var.get().strip()
        if depth_str.lower() == 'none' or depth_str == '':
            config['display_depth'] = None
        else:
            try:
                config['display_depth'] = int(depth_str)
            except ValueError:
                config['display_depth'] = None

        # Apply profile show_detail
        if profile in display_profiles:
            config['show_detail'] = display_profiles[profile]['show_detail']

        return config
