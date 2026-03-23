# runLinuxTriage.py - Interactive Linux CVE Triage Utility

## Overview

This standalone utility provides interactive, single-step navigation through unfixed Linux CVEs, displaying full NVD response data for manual triage.

## Features

- **Database Integration**: Loads unfixed Linux CVEs from the project database
- **NVD Data Access**: Reads CVE details from `linux.json` NVD response file
- **Interactive Navigation**: Single-step through CVEs with keyboard commands
- **Pretty Print Display**: Uses `pprint` for formatted CVE detail output
- **Positional Tracking**: Shows current position in CVE list

## Usage

### Basic Usage

```bash
# Use default project configuration
python -m vms.util.runLinuxTriage

# Or run directly
python vms/util/runLinuxTriage.py
```

### Advanced Options

```bash
# Specify project database
python -m vms.util.runLinuxTriage --db exp2db

# Use custom project directory
python -m vms.util.runLinuxTriage --project /path/to/project

# Combine options
python -m vms.util.runLinuxTriage --db project1db --project /home/gerry/vms/projects/Project1
```

## Navigation Commands

Once the utility is running, use these commands:

| Command | Description |
|---------|-------------|
| `n` or `next` | Move to next CVE |
| `p` or `prev` | Move to previous CVE |
| `g <num>` | Go to specific CVE number (1-based) |
| `f` or `find` | Search for CVE by ID (prompts for input) |
| `s` | Show current position/status |
| `l` | List all CVE IDs with numbering |
| `h` or `help` | Show navigation help |
| `r` | Redisplay current CVE |
| `q` or `quit` | Exit the utility |

## Example Session

```
$ python -m vms.util.runLinuxTriage
Loading NVD data from: /home/gerry/vms/projects/Test1/nvd_response/linux.json
Loaded 15234 CVEs from NVD response
Found 342 unfixed Linux CVEs in database

================================================================================
Linux CVE Triage Session
================================================================================

Navigation Commands:
  n, next    - Next CVE
  p, prev    - Previous CVE
  g <num>    - Go to CVE number (1-based)
  s          - Show current position
  l          - List all CVE IDs
  h, help    - Show this help
  q, quit    - Exit

================================================================================
CVE ID: CVE-2019-3819
Position: 1 of 342
================================================================================

Full CVE Details from NVD:
--------------------------------------------------------------------------------
{'cve': {'configurations': [{'nodes': [{'cpeMatch': [{'criteria': 'cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*',
                                                       'matchCriteriaId': '3F091573-C587-49F8-A9E6-608D177F2FCE',
                                                       'versionStartIncluding': '4.18',
                                                       'vulnerable': True}],
                                         'negate': False,
                                         'operator': 'OR'}]}],
         'descriptions': [{'lang': 'en',
                          'value': 'A flaw was found in the Linux kernel...'}],
         'id': 'CVE-2019-3819',
         ...
        }
}

================================================================================

Command [n/p/g/s/l/h/q]: n

[Next CVE displayed...]

Command [n/p/g/s/l/h/q]: l

All Unfixed Linux CVEs:
--------------------------------------------------------------------------------
      1. CVE-2019-3819
 -->  2. CVE-2019-3887
      3. CVE-2020-8428
      ...
    342. CVE-2024-9999
--------------------------------------------------------------------------------
Total: 342 CVEs

Command [n/p/g/s/l/h/q]: g 50

[CVE #50 displayed...]

Command [n/p/g/f/s/l/h/q]: f

Enter CVE ID (e.g., CVE-2024-1234): CVE-2020-12656

✓ CVE found in unfixed list (Position: 5 of 1227)

================================================================================
CVE ID: CVE-2020-12656
Status: Unfixed (Position: 5 of 1227)
================================================================================

Full CVE Details from NVD:
[... CVE details displayed ...]

Jump to this CVE? (y/n): y
Jumped to position 5

Command [n/p/g/f/s/l/h/q]: q
Exiting triage session.
```

## Search Feature Details

The search feature (`f` or `find` command) allows you to search for any CVE by its ID:

1. **Enter the command**: Type `f` or `find` at the command prompt
2. **Provide CVE ID**: Enter the CVE ID when prompted (e.g., `CVE-2024-1234`)
3. **View results**: The utility will:
   - Search in the NVD response data (linux.json)
   - Check if the CVE is in the unfixed list
   - Display full CVE details
   - For unfixed CVEs: Offer to jump to that position in the list

**Search behavior**:
- **CVE in unfixed list**: Shows position and allows jumping to it
- **CVE in NVD but not unfixed**: Displays details, indicates it may be Fixed/Filtered/Ignored
- **CVE not found**: Shows error message

**Example searches**:
```
Command: f
Enter CVE ID: CVE-2020-12656
Result: Found at position 5, option to jump to it

Command: f
Enter CVE ID: CVE-2019-3819
Result: Found in NVD but not in unfixed list

Command: f
Enter CVE ID: CVE-9999-9999
Result: Not found in NVD response data
```

## File Requirements

The utility requires:

1. **Project Database**: Must contain `cves` table with Linux package CVEs
2. **NVD Response File**: `{project_path}/nvd_response/linux.json`

## Integration with Existing Code

The utility imports and uses:

- **db.py**: Database query functions (`select_from_db`, `set_project_db`, `project_engine`)
- **projConfig.py**: Default project path (`proj_file_path`)
- **cvescan/nvdRespCves.py**: NVD response parsing (`NvdRespCves` class)
- **cvescan/triageLinuxCves.py**: Triage functionality (imported but not yet used in v1)

## Future Enhancements

Potential additions:
- Integrate with `TriageLinux.triage()` for automated analysis
- Add filtering by severity, date, or other criteria
- Support batch state changes (Unfixed → Filtered)
- Export triage decisions to file
- Search functionality within CVE descriptions
- Display only specific CVE fields (compact view)

## Error Handling

The utility handles:
- Missing NVD response file
- Database connection errors
- Invalid CVE references
- Keyboard interrupts (Ctrl+C)

## Technical Details

### Class: LinuxTriageSession

**Initialization**:
```python
session = LinuxTriageSession(project_path="/path/to/project")
```

**Key Methods**:
- `_load_unfixed_cves()`: Queries database for unfixed Linux CVEs
- `find_cve_in_nvd(cve_id)`: Locates CVE in NVD response data
- `display_cve(cve_id)`: Pretty-prints CVE details
- `run()`: Main interactive loop

**Attributes**:
- `project_path`: Project directory path
- `nvd_json_path`: Path to linux.json file
- `nvd_cves`: NvdRespCves instance with loaded data
- `db_cves`: List of CVE IDs from database
- `current_index`: Current position in CVE list

## License

Part of the VMS (Vulnerability Management System) project.
