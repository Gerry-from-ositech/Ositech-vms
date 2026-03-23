#!/bin/bash
# Quick launcher for Linux CVE Triage
# Usage: ./triage_linux.sh "Project Alias"
# Examples:
#   ./triage_linux.sh Test1
#   ./triage_linux.sh "Explorer II"

# Check if project alias was provided
if [ -z "$1" ]; then
    echo "Error: Project alias required"
    echo "Usage: $0 <project_alias>"
    echo "Examples:"
    echo "  $0 Test1"
    echo "  $0 \"Explorer II\""
    exit 1
fi

PROJECT_ALIAS="$1"

echo "Starting Linux CVE Triage for project: $PROJECT_ALIAS"
python -m vms.util.runLinuxTriage --project "$PROJECT_ALIAS"
