# What's New in Linux CVE Triage Utility

## Latest Updates (2025-12-24)

### ✨ New Feature: Flexible Display Configuration

The utility now supports customizable CVE display through a Python configuration file!

#### What This Means For You

Instead of seeing ALL 11 CVE fields every time (80+ lines of output), you can now:

1. **Choose a profile** - Pick from 5 predefined display modes
2. **Customize fields** - Show only the CVE fields that matter to you
3. **Switch anytime** - Change configuration and restart

#### Quick Example

**Before** (Full display always):
```
CVE Details from NVD:
{'cve': {
    'id': 'CVE-2020-12656',
    'sourceIdentifier': 'cve@mitre.org',
    'published': '2020-05-05T06:15:11.120',
    'lastModified': '2024-11-21T05:00:00.270',
    'vulnStatus': 'Modified',
    'cveTags': [],
    'descriptions': [...],  # Long descriptions
    'metrics': {...},       # Full CVSS data
    'weaknesses': [...],
    'configurations': [...],  # All affected products
    'references': [...]       # All reference URLs
}}
# ~80 lines
```

**After** (Summary profile):
```
CVE Details from NVD (showing: id, published, lastModified, vulnStatus, descriptions, metrics):
{'cve': {
    'id': 'CVE-2020-12656',
    'published': '2020-05-05T06:15:11.120',
    'lastModified': '2024-11-21T05:00:00.270',
    'vulnStatus': 'Modified',
    'descriptions': [...],
    'metrics': {
        'cvssMetricV31': [{'baseScore': 5.5, 'baseSeverity': 'MEDIUM'}]
    }
}}
# ~30 lines - Much faster to review!
```

### How to Use It

#### Option 1: Use a Profile (Easiest)

Edit `/home/gerry/vms/vms/triage_config.py` line 74:

```python
active_profile = "summary"  # Change from None to a profile name
```

**Available Profiles**:
- `"full"` - All fields (original behavior)
- `"summary"` - ID, dates, status, descriptions, metrics ⭐ Recommended
- `"metrics_only"` - ID, status, descriptions, CVSS scores
- `"minimal"` - Just ID, status, and descriptions
- `"references"` - ID, descriptions, patch links, affected configs

#### Option 2: Custom Fields

```python
active_profile = None  # Keep as None

config = {
    "show_detail": ['id', 'metrics', 'references'],  # Your custom selection
}
```

### Try It Now

```bash
# Test different profiles (see the difference!)
python -m vms.util.test_config_modes

# Run with current configuration
./triage_test1.sh
```

---

## Previous Update: CVE Search Feature

Added **`f` (find)** command to search for any CVE by ID:

```
Command [n/p/g/f/s/l/h/q]: f

Enter CVE ID (e.g., CVE-2024-1234): CVE-2020-12656

✓ CVE found in unfixed list (Position: 5 of 1227)
[Full details displayed]

Jump to this CVE? (y/n): y
Jumped to position 5
```

### Search Features

- Search any CVE in the NVD data (3,648 CVEs)
- Shows if CVE is unfixed or already triaged
- Option to jump to CVE if in unfixed list
- Format validation and auto-uppercase

---

## Original Features

### Interactive Navigation
- `n` - Next CVE
- `p` - Previous CVE
- `g 50` - Go to CVE number 50
- `f` - Find/search CVE by ID
- `l` - List all CVEs
- `s` - Show current position
- `q` - Quit

### Data Sources
- Database: Test1 (testdb) - 1,227 unfixed Linux CVEs
- NVD File: linux.json - 3,648 total Linux CVEs

### Quick Start
```bash
./triage_test1.sh
```

---

## Documentation

| File | What It Covers |
|------|----------------|
| **CONFIG_GUIDE.md** | Complete configuration guide (detailed) |
| **CONFIG_QUICK_REF.md** | One-page quick reference |
| **CONFIGURATION_FEATURE_SUMMARY.md** | Technical summary of config feature |
| **TRIAGE_SETUP.md** | Setup and installation |
| **runLinuxTriage_README.md** | Full utility documentation |
| **SEARCH_FEATURE.md** | CVE search feature guide |

---

## Tips

### For Daily Triage
```python
active_profile = "summary"  # Fast, focused, clean
```

### For Deep Analysis
```python
active_profile = "full"  # Everything you need
```

### For Prioritization
```python
active_profile = "metrics_only"  # Focus on severity
```

### For Patch Research
```python
active_profile = "references"  # Links to fixes
```

---

## Files Summary

### Created
- `vms/triage_config.py` - Configuration file
- `vms/util/runLinuxTriage.py` - Main utility (enhanced)
- `test_config_modes.py` - Config testing script
- `test_linux_triage.py` - Integration test
- `triage_test1.sh` - Quick launcher
- Multiple documentation files

### Test Results
✓ 1,227 unfixed Linux CVEs loaded
✓ 3,648 total CVEs in NVD data
✓ All 5 profiles tested and working
✓ Search feature working
✓ Configuration filtering working
✓ All navigation commands working

---

## Questions?

See the documentation files listed above, or:

```bash
# View quick reference
cat CONFIG_QUICK_REF.md

# Test the utility
./triage_test1.sh

# Try different profiles
python -m vms.util.test_config_modes
```

**Enjoy faster, more focused CVE triage!** 🚀
