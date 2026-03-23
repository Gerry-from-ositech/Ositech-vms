"""
Configuration file for Linux CVE Triage Utility

This file contains a configuration dictionary that controls the behavior
and display of the triage utility.
"""

# Main configuration dictionary
config = {
    # Database access modes
    # "dry_run"   - do not change database - display what would be done in main page output window
    # "prompt"    - prompt Yes/No before changing database
    # "run"       - change database as required without prompting
    "db_access" : "dry_run",
    
    # Display configuration
    # If show_detail is specified, only these fields will be displayed from CVE data
    # If show_detail is None or not present, full CVE details will be shown
    #
    # Example minimal display:
    # "show_detail": ['id', 'published', 'lastModified', 'vulnStatus', 'descriptions', 'metrics'],
    #
    # Example focused display:
    # "show_detail": ['id', 'descriptions', 'metrics', 'references'],
    #
    # Full display (default):
    "show_detail": None,

    # Display width for pprint
    "display_width": 100,

    # Display depth for pprint (None = unlimited)
    "display_depth": None,

    # Show position in unfixed list
    "show_position": True,

    # Auto-uppercase CVE IDs in search
    "auto_uppercase": True,
}

# Predefined display profiles
# You can switch between these by changing the active_profile

display_profiles = {
    "full": {
        "show_detail": None,  # Show everything
        "description": "Full CVE details (all fields)"
    },

    "summary": {
        "show_detail": ['id', 'published', 'lastModified', 'vulnStatus', 'metrics*','references'],
        "description": "Summary view (basic info + newest metrics only)"
    },

    "metrics_only": {
        "show_detail": ['id', 'vulnStatus',  'metrics*'],
        "description": "Focus on vulnerability metrics and description (newest CVSS only)"
    },

    "minimal": {
        "show_detail": ['id', 'published', 'vulnStatus', 'descriptions'],
        "description": "Minimal info (ID, date, status, description)"
    },

    "references": {
        "show_detail": ['id', 'descriptions', 'references', 'configurations'],
        "description": "Show CVE with references and affected configurations"
    },

    "clean": {
        "show_detail": ['id', 'published', 'vulnStatus', 'descriptions', 'metrics*'],
        "description": "Clean view with newest CVSS version only (recommended)"
    },
}

# Active profile (change this to switch profiles)
# Options: "full", "summary", "metrics_only", "minimal", "references", "clean"
# Or set to None to use the config dict above
#
# Recommended profiles:
#   - "clean" for cleanest view (newest CVSS only)
#   - "summary" for daily triage (faster, cleaner)
#   - "full" for deep analysis (all details)
#   - "metrics_only" for prioritization
#
# Note: Profiles using "metrics*" show only the newest CVSS version
#       (V3.1 preferred over V3.0 preferred over V2.0)
active_profile = "summary"   # None = use config dict above (full display by default)

# If active_profile is set, apply it to config
if active_profile and active_profile in display_profiles:
    config["show_detail"] = display_profiles[active_profile]["show_detail"]
    print(f"Using display profile: {active_profile} - {display_profiles[active_profile]['description']}")


# Advanced configuration options

# Custom field extraction for specific fields
# This allows you to show only specific sub-fields
field_filters = {
    # Example: Only show English descriptions
    "descriptions": lambda desc_list: [d for d in desc_list if d.get('lang') == 'en'],

    # Example: Only show CVSS v3.1 metrics
    # "metrics": lambda m: {"cvssMetricV31": m.get("cvssMetricV31", [])} if "cvssMetricV31" in m else m,
}

# Apply field filters if show_detail is active
config["field_filters"] = field_filters if config.get("show_detail") else {}
