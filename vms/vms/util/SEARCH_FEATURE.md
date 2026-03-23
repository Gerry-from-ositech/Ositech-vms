# CVE Search Feature - Added to runLinuxTriage.py

## Overview

A new search feature has been added to the Linux CVE Triage utility that allows users to search for any CVE by ID and view its details.

## How to Use

### Command
Type `f` or `find` at the command prompt

### Workflow
1. Enter the command: `f`
2. At the prompt, enter a CVE ID: `CVE-2024-1234`
3. View the results:
   - Full CVE details from NVD response data
   - Status (unfixed or not in unfixed list)
   - Position in list (if unfixed)
4. Option to jump to CVE (if in unfixed list)

## Example Usage

### Example 1: Search for Unfixed CVE

```
Command [n/p/g/f/s/l/h/q]: f

Enter CVE ID (e.g., CVE-2024-1234): CVE-2020-12656

✓ CVE found in unfixed list (Position: 5 of 1227)

================================================================================
CVE ID: CVE-2020-12656
Status: Unfixed (Position: 5 of 1227)
================================================================================

Full CVE Details from NVD:
--------------------------------------------------------------------------------
{'cve': {'configurations': [...],
         'descriptions': [{'lang': 'en',
                          'value': 'gss_mech_free in net/sunrpc/auth_gss/...'}],
         'metrics': {...},
         ...
        }
}
================================================================================

Jump to this CVE? (y/n): y
Jumped to position 5
```

### Example 2: Search for CVE Not in Unfixed List

```
Command [n/p/g/f/s/l/h/q]: f

Enter CVE ID (e.g., CVE-2024-1234): CVE-2019-3819

✓ CVE found in NVD data (not in unfixed list - may be Fixed/Filtered/Ignored)

================================================================================
CVE ID: CVE-2019-3819
Status: Not in unfixed list
================================================================================

Full CVE Details from NVD:
--------------------------------------------------------------------------------
{'cve': {'id': 'CVE-2019-3819',
         'descriptions': [...],
         ...
        }
}
================================================================================
```

### Example 3: CVE Not Found

```
Command [n/p/g/f/s/l/h/q]: f

Enter CVE ID (e.g., CVE-2024-1234): CVE-9999-9999

CVE CVE-9999-9999 not found in NVD response data.
This CVE may not exist or may not be in the linux.json file.
```

## Search Behavior

| Scenario | Behavior |
|----------|----------|
| CVE in unfixed list | Shows position, displays details, offers to jump to it |
| CVE in NVD but not unfixed | Displays details, notes it's not in unfixed list |
| CVE not in NVD data | Shows error message |
| Invalid format | Validates CVE-XXXX-XXXX format |
| Empty input | Shows "No CVE ID entered" |

## Features

✓ **Smart Search**: Searches through NVD response data (linux.json)
✓ **Status Detection**: Identifies if CVE is unfixed or has been triaged
✓ **Position Tracking**: Shows position in unfixed list if applicable
✓ **Full Details**: Displays complete CVE information using pprint
✓ **Quick Navigation**: Option to jump to CVE if in unfixed list
✓ **Case Insensitive**: Automatically converts to uppercase
✓ **Format Validation**: Checks for CVE- prefix
✓ **Error Handling**: Gracefully handles Ctrl+C and invalid input

## Technical Details

### Method Added
```python
def search_cve(self):
    """Search for a CVE by ID and display its details."""
```

### Search Logic
1. Prompt user for CVE ID
2. Validate format (must start with 'CVE-')
3. Search in `self.nvd_cves.cves` (NVD response data)
4. Check if in `self.db_cves` (unfixed list)
5. Display full details
6. Offer to jump if in unfixed list

### Files Modified
- `vms/util/runLinuxTriage.py` - Added search_cve() method
- `vms/util/runLinuxTriage_README.md` - Updated documentation
- `TRIAGE_SETUP.md` - Updated quick reference

## Keyboard Shortcuts

| Key | Command |
|-----|---------|
| `f` | Find/Search for CVE |
| `n` | Next CVE |
| `p` | Previous CVE |
| `g` | Go to position |
| `s` | Show status |
| `l` | List all |
| `h` | Help |
| `q` | Quit |

## Use Cases

1. **Quick Lookup**: Check details of a specific CVE you heard about
2. **Verification**: Confirm if a CVE has been triaged
3. **Cross-Reference**: Look up CVE from external sources
4. **Status Check**: See if CVE is unfixed or already handled
5. **Navigation**: Jump directly to a CVE of interest

## Testing

Tested with Test1 project:
- ✓ Search for unfixed CVE (CVE-2020-12656) - Position 5 of 1227
- ✓ Search for CVE in NVD but not unfixed (CVE-2019-3819)
- ✓ Format validation works
- ✓ Jump to CVE functionality works
- ✓ All 3,648 CVEs in NVD data searchable

## Date Added
2025-12-24

## Version
Added to runLinuxTriage.py v1.1
