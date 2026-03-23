# Triage Configuration Guide

## Overview

The Linux CVE Triage utility now supports flexible configuration through a Python config file (`vms/triage_config.py`). This allows you to customize what CVE fields are displayed, making triage faster and more focused.

## Configuration File Location

```
/home/gerry/vms/vms/triage_config.py
```

## How It Works

The config file contains a Python dictionary that controls display behavior:

```python
config = {
    "show_detail": None,  # None = show all fields
    "display_width": 100,
    "display_depth": None,
    "show_position": True,
    "auto_uppercase": True,
}
```

## Quick Start - Using Profiles

The easiest way to change display mode is to use predefined profiles:

### Available Profiles

| Profile | Fields Shown | Use Case |
|---------|-------------|----------|
| `full` | All fields | Complete CVE analysis |
| `summary` | id, published, lastModified, vulnStatus, descriptions, metrics | Quick triage with key info |
| `metrics_only` | id, vulnStatus, descriptions, metrics | Focus on severity and impact |
| `minimal` | id, published, vulnStatus, descriptions | Basic overview |
| `references` | id, descriptions, references, configurations | Research and patch tracking |

### Switching Profiles

Edit `vms/triage_config.py` and change the `active_profile` line:

```python
# Change this line:
active_profile = "summary"  # Current setting

# To any of these:
active_profile = "full"          # Show everything
active_profile = "metrics_only"  # Focus on metrics
active_profile = "minimal"       # Minimal view
active_profile = "references"    # Show references
active_profile = None            # Use custom config
```

Save the file and restart the utility. The new profile will be active immediately.

## Custom Configuration

### Example 1: Show Only Specific Fields

Edit the `config` dictionary:

```python
config = {
    "show_detail": ['id', 'descriptions', 'metrics'],
    "display_width": 100,
}
```

Then set:
```python
active_profile = None  # Use custom config, not a profile
```

### Example 2: Wide Display

```python
config = {
    "show_detail": None,  # Show all fields
    "display_width": 150,  # Wider display
    "display_depth": 5,    # Limit nested depth
}
```

### Example 3: Minimal Compact View

```python
config = {
    "show_detail": ['id', 'vulnStatus', 'descriptions'],
    "display_width": 80,
    "show_position": False,  # Don't show position
}
```

## Configuration Options Reference

### show_detail
- **Type**: `list` or `None`
- **Default**: `None` (show all fields)
- **Description**: List of CVE fields to display
- **Available Fields**:
  - `id` - CVE identifier
  - `sourceIdentifier` - Source of CVE data
  - `published` - Publication date
  - `lastModified` - Last modification date
  - `vulnStatus` - Status (Modified, Deferred, etc.)
  - `cveTags` - Tags associated with CVE
  - `descriptions` - Vulnerability descriptions
  - `metrics` - CVSS scores and metrics
  - `weaknesses` - CWE classifications
  - `configurations` - Affected product configurations
  - `references` - External references and patches

### display_width
- **Type**: `int`
- **Default**: `100`
- **Description**: Character width for pprint output

### display_depth
- **Type**: `int` or `None`
- **Default**: `None` (unlimited)
- **Description**: Maximum nesting depth for pprint

### show_position
- **Type**: `bool`
- **Default**: `True`
- **Description**: Show "Position: X of Y" in header

### auto_uppercase
- **Type**: `bool`
- **Default**: `True`
- **Description**: Auto-convert search input to uppercase

## Testing Different Configurations

Use the test script to preview different configurations:

```bash
python -m vms.util.test_config_modes
```

This will show the same CVE displayed with:
- Full mode (all fields)
- Summary mode (6 fields)
- Minimal mode (3 fields)
- Metrics focus mode (3 fields)

## Real-World Usage Examples

### Scenario 1: Initial Triage (Fast Scanning)

**Goal**: Quickly scan through CVEs to identify high-priority issues

**Configuration**:
```python
active_profile = "metrics_only"
```

**Result**: Shows only ID, description, and CVSS scores for fast decision-making

### Scenario 2: Deep Analysis

**Goal**: Full investigation of specific CVEs

**Configuration**:
```python
active_profile = "full"
```

**Result**: Shows all available fields including references, configurations, weaknesses

### Scenario 3: Patch Research

**Goal**: Find patches and fixes for CVEs

**Configuration**:
```python
active_profile = "references"
```

**Result**: Shows CVE ID, description, references (patch URLs), and affected configurations

### Scenario 4: Daily Review

**Goal**: Regular review of unfixed CVEs

**Configuration**:
```python
active_profile = "summary"  # Default
```

**Result**: Balanced view with key info (dates, status, metrics) without overwhelming detail

## Advanced: Field Filters

You can apply custom filters to specific fields:

```python
field_filters = {
    # Only show English descriptions
    "descriptions": lambda desc_list: [d for d in desc_list if d.get('lang') == 'en'],

    # Only show CVSS v3.1 metrics
    "metrics": lambda m: {"cvssMetricV31": m.get("cvssMetricV31", [])}
                         if "cvssMetricV31" in m else m,
}
```

## Examples of Filtered Output

### Full Display (Default)
```
CVE Details from NVD (showing: all fields):
--------------------------------------------------------------------------------
{'cve': {'id': 'CVE-2020-12656',
         'sourceIdentifier': 'cve@mitre.org',
         'published': '2020-05-05T06:15:11.120',
         'lastModified': '2024-11-21T05:00:00.270',
         'vulnStatus': 'Modified',
         'cveTags': [],
         'descriptions': [...],
         'metrics': {...},
         'weaknesses': [...],
         'configurations': [...],
         'references': [...]
        }}
```

### Summary Display (Recommended)
```
CVE Details from NVD (showing: id, published, lastModified, vulnStatus, descriptions, metrics):
--------------------------------------------------------------------------------
{'cve': {'id': 'CVE-2020-12656',
         'published': '2020-05-05T06:15:11.120',
         'lastModified': '2024-11-21T05:00:00.270',
         'vulnStatus': 'Modified',
         'descriptions': [...],
         'metrics': {
             'cvssMetricV31': [{'baseScore': 5.5, 'baseSeverity': 'MEDIUM', ...}],
             'cvssMetricV2': [{'baseScore': 2.1, 'baseSeverity': 'LOW', ...}]
         }
        }}
```

### Minimal Display
```
CVE Details from NVD (showing: id, vulnStatus, descriptions):
--------------------------------------------------------------------------------
{'cve': {'id': 'CVE-2020-12656',
         'vulnStatus': 'Modified',
         'descriptions': [{'lang': 'en', 'value': '...'}]
        }}
```

## Switching Profiles On-The-Fly

1. Stop the triage utility (press `q`)
2. Edit `vms/triage_config.py`
3. Change `active_profile = "summary"` to desired profile
4. Save the file
5. Restart the utility: `./triage_test1.sh`

The new configuration is loaded immediately.

## Tips and Best Practices

1. **Start with Summary**: Use `summary` profile for daily work
2. **Switch to Full for Research**: When you need complete details, switch to `full`
3. **Metrics for Prioritization**: Use `metrics_only` when prioritizing by severity
4. **Custom for Special Needs**: Create custom configs for specific workflows
5. **Test Before Committing**: Use `test_config_modes.py` to preview changes

## Troubleshooting

### Config Not Loading
- Check for syntax errors in `triage_config.py`
- Ensure `active_profile` is spelled correctly
- Verify indentation in Python file

### Fields Not Showing
- Check field name spelling (case-sensitive)
- Verify field exists in CVE data (not all CVEs have all fields)
- Some fields may be empty for certain CVEs

### Display Too Wide/Narrow
- Adjust `display_width` parameter
- Consider terminal width (80, 100, 120, 150 common values)

## Configuration File Template

```python
"""Configuration for Linux CVE Triage Utility"""

config = {
    "show_detail": ['id', 'published', 'vulnStatus', 'descriptions', 'metrics'],
    "display_width": 100,
    "display_depth": None,
    "show_position": True,
    "auto_uppercase": True,
}

# Set active_profile to None to use config above
active_profile = None
```

## Version History

- **v1.0**: Initial configuration system
- **v1.1**: Added predefined profiles
- **v1.2**: Added field filters support

## See Also

- `runLinuxTriage_README.md` - Main utility documentation
- `TRIAGE_SETUP.md` - Setup and installation guide
- `test_config_modes.py` - Configuration testing script
