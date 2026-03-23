"""
Linux CVE Triage GUI Application

A graphical user interface for triaging Linux CVEs with project selection
and interactive navigation.

Usage:
    python -m vms.util.runLinuxTriageGUI

Features:
    - Project selection from database
    - Interactive CVE navigation (Next, Previous, Go to, Find)
    - Auto-triage with component matching
    - Database update with confirmation
    - Scan statistics display
    - Interactive configuration editor

Author: VMS Development Team
"""

import sys


def main():
    """Main entry point for GUI application"""
    try:
        # Import GUI main window
        from .gui.main_window import LinuxTriageGUI

        # Create and run application
        app = LinuxTriageGUI()
        app.mainloop()

    except ImportError as e:
        print(f"Error: Failed to import required modules: {e}")
        print("\nPlease ensure all dependencies are installed:")
        print("  - tkinter (usually included with Python)")
        sys.exit(1)

    except Exception as e:
        print(f"Error: Application failed to start: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)


if __name__ == '__main__':
    main()
