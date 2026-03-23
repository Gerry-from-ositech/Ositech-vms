#!/bin/bash
#
# Linux CVE Triage GUI Launcher
#
# This script launches the graphical user interface for triaging Linux CVEs.
# The GUI allows selecting a project from the database and provides interactive
# navigation through unfixed CVEs with auto-triage capabilities.
#
# Usage:
#   ./triage_linux_gui.sh
#
# Features:
#   - Project selection from database
#   - Interactive CVE navigation
#   - Auto-triage with component matching
#   - Database updates with confirmation
#   - Scan statistics display
#   - Configuration editor
#

echo "Starting Linux CVE Triage GUI..."
python -m vms.util.runLinuxTriageGUI
