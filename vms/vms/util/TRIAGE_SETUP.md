# Linux CVE Triage Utility - Setup Complete

## What Was Created

### Main Utility Module
**File**: `vms/util/runLinuxTriage.py`
- Standalone utility for interactive Linux CVE triage
- Loads unfixed Linux CVEs from Test1 database (testdb)
- Displays full NVD CVE details from linux.json
- Single-step navigation through CVEs with keyboard commands

### Documentation
**File**: `vms/util/runLinuxTriage_README.md`
- Complete usage guide
- Navigation commands reference
- Examples and troubleshooting

### Test Scripts
**File**: `vms/util/test_linux_triage.py`
- Programmatic test of the utility
- Uses Test1 project and testdb database
- Demonstrates non-interactive usage

**File**: `triage_test1.sh`
- Quick launcher script for Test1
- Simply run: `./triage_test1.sh`

## Test1 Project Configuration

- **Project Path**: `/home/gerry/vms/projects/Test1/`
- **Database**: `testdb`
- **NVD File**: `/home/gerry/vms/projects/Test1/nvd_response/linux.json`
- **Statistics**:
  - Total NVD CVEs loaded: 3,648
  - Unfixed Linux CVEs in DB: 1,227

## Quick Start

### Option 1: Using the Launcher Script
```bash
cd /home/gerry/vms
./triage_test1.sh
```

### Option 2: Direct Python Command
```bash
python -m vms.util.runLinuxTriage --db testdb --project /home/gerry/vms/projects/Test1
```

### Option 3: Using Default Configuration
Since `projConfig.py` already has Test1 as default, you only need to specify the database:
```bash
python -m vms.util.runLinuxTriage --db testdb
```

### Option 4: Run Test First
```bash
python -m vms.util.test_linux_triage
```

## Navigation Commands (Once Running)

| Command | Action |
|---------|--------|
| `n` or `next` | Move to next CVE |
| `p` or `prev` | Move to previous CVE |
| `g <number>` | Jump to specific CVE (e.g., `g 50`) |
| `f` or `find` | Search for CVE by ID |
| `s` | Show current position |
| `l` | List all CVE IDs |
| `h` | Show help |
| `r` | Redisplay current CVE |
| `q` | Quit |

## Sample Session

```
$ ./triage_test1.sh
Starting Linux CVE Triage for Test1 project...
Setting project database to: testdb
Loading NVD data from: /home/gerry/vms/projects/Test1/nvd_response/linux.json
Loaded 3648 CVEs from NVD response
Found 1227 unfixed Linux CVEs in database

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
CVE ID: CVE-1999-0656
Position: 1 of 1227
================================================================================

Full CVE Details from NVD:
--------------------------------------------------------------------------------
{'cve': {'id': 'CVE-1999-0656',
         'published': '1999-01-01T05:00:00.000',
         'descriptions': [{'lang': 'en',
                          'value': 'The ugidd RPC interface...'}],
         'metrics': {...},
         ...
        }
}

================================================================================

Command [n/p/g/s/l/h/q]: n

[Next CVE displayed...]

Command [n/p/g/s/l/h/q]: g 100

[CVE #100 displayed...]

Command [n/p/g/f/s/l/h/q]: f

Enter CVE ID (e.g., CVE-2024-1234): CVE-2020-12656

✓ CVE found in unfixed list (Position: 5 of 1227)

================================================================================
CVE ID: CVE-2020-12656
Status: Unfixed (Position: 5 of 1227)
================================================================================

Full CVE Details from NVD:
--------------------------------------------------------------------------------
{'cve': {'id': 'CVE-2020-12656',
         'descriptions': [{'lang': 'en',
                          'value': 'gss_mech_free in net/sunrpc/auth_gss/...'}],
         ...
        }
}
================================================================================

Jump to this CVE? (y/n): y
Jumped to position 5

Command [n/p/g/f/s/l/h/q]: q
Exiting triage session.
```

## Integration with Existing Code

The utility imports and uses:
- **db.py**: `select_from_db()`, `set_project_db()`, `project_engine`
- **projConfig.py**: `proj_file_path` for default project location
- **cvescan/nvdRespCves.py**: `NvdRespCves` class for loading linux.json
- **cvescan/triageLinuxCves.py**: `TriageLinux` class (available for future use)

## Features

✓ **Database Integration**: Queries Test1 database for unfixed Linux CVEs
✓ **NVD Data Access**: Reads from `/projects/Test1/nvd_response/linux.json`
✓ **Interactive Navigation**: Single-step through 1,227 CVEs
✓ **Flexible Display Configuration**: Control which CVE fields are shown (see CONFIG_GUIDE.md)
✓ **Predefined Display Profiles**: full, summary, metrics_only, minimal, references
✓ **CVE Search**: Find and display any CVE by ID
✓ **Pretty Print Display**: CVE details formatted with pprint
✓ **Position Tracking**: Shows current position (e.g., "Position: 42 of 1227")
✓ **List View**: Display all CVE IDs with current position marked
✓ **Jump to CVE**: Go directly to any CVE by number
✓ **Standalone**: Can run without the Reflex web interface

## Technical Details

### Database Query
```python
select_args = {
    'table': 'cves',
    'cols': 'cveid',
    'where': "pkgname eq 'linux' AND state eq 'Unfixed'",
    'sortby': 'cveid ASC'
}
results = select_from_db(select_args, engine=project_engine)
```

### NVD Data Loading
```python
nvd_cves = NvdRespCves('/path/to/linux.json')
# Access: nvd_cves.cves (list of CVE objects)
```

### Finding CVE in NVD Data
```python
for cve_entry in nvd_cves.cves:
    if cve_entry.get('cve', {}).get('id') == 'CVE-2024-1234':
        return cve_entry
```

## File Locations

```
/home/gerry/vms/
├── vms/
│   ├── util/
│   │   ├── runLinuxTriage.py          # Main utility module
│   │   ├── runLinuxTriage_README.md   # Documentation
│   ├── db.py                      # Database functions (used)
│   ├── projConfig.py              # Project config (used)
│   └── cvescan/
│       ├── nvdRespCves.py         # NVD parser (used)
│       └── triageLinuxCves.py     # Triage logic (available)
├── projects/Test1/
│   ├── nvd_response/
│   │   └── linux.json             # NVD data (3,648 CVEs)
│   └── scan_history.json
├── triage_test1.sh                # Launcher script
└── util/
    ├── test_linux_triage.py       # Test script
    └── ...
```

## Verification

Test successful on 2025-12-24:
- ✓ Module imports correctly
- ✓ Database connection works (testdb)
- ✓ linux.json loads (3,648 CVEs)
- ✓ Query returns 1,227 unfixed Linux CVEs
- ✓ CVE lookup in NVD data works
- ✓ Interactive navigation works
- ✓ Pretty print display works

## Configuration

The utility now supports flexible display configuration through `vms/triage_config.py`.

### Quick Configuration Change

Edit `/home/gerry/vms/vms/triage_config.py` line 69:

```python
active_profile = "summary"  # Change to: full, metrics_only, minimal, references
```

**Profiles**:
- `full` - All CVE fields (comprehensive)
- `summary` - Key info + metrics (default, recommended)
- `metrics_only` - Focus on CVSS scores
- `minimal` - ID, status, description only
- `references` - Include patch links

See **CONFIG_GUIDE.md** for complete documentation.

### Test Different Profiles

```bash
python -m vms.util.test_config_modes
```

## Next Steps

To actually use the utility:
1. Run the launcher: `./triage_test1.sh`
2. Navigate through CVEs using `n`, `p`, `g`, `f` commands
3. Review each CVE's details (filtered by config)
4. Use `f` to search for specific CVEs
5. Change display profile in `triage_config.py` as needed
6. Exit with `q` when done

For complete documentation:
- **CONFIG_GUIDE.md** - Configuration system
- **CONFIG_QUICK_REF.md** - Quick reference
- **runLinuxTriage_README.md** - Full usage guide
