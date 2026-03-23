# Explorer II SBOM Management Utilities

This directory contains utilities for managing the Software Bill of Materials (SBOM) for **Explorer II - OpenWRT21.02-Z8106** within the **Ositech Vulnerability Management System (OVMS)**.

## Overview

These utilities process package metadata from the OpenWRT build system, generate CycloneDX-compliant SBOMs, create database-ready CSV files, and provide interactive dependency visualizations for vulnerability management and analysis.

---

## Main Utilities

### 1. buildExp2Sbom.py

**Purpose**: Generate SBOM and supporting artifacts from the project's package manifest.

**Input**:
- `mediatek-manifest.json` - Package metadata for Explorer II obtained by running `vigiles-openwrt.py` on the OpenWRT21.02-Z8106 development system

**Outputs**:
1. **exp2-sbom.json** - CycloneDX 1.6 format SBOM containing all project components
2. **packageDBdata.csv** - Package data formatted for OVMS database import (deduplicated by CPE)
3. **samecpe.csv** - Mapping of packages sharing the same CPE identifier
4. **dependency-graph.html** - Static HTML visualization of package dependencies
5. **explorer2_dependency_graph.html** - Interactive, dynamic dependency graph with search and navigation

**Key Features**:
- **CPE Normalization**: Converts CPE 2.2 format to CPE 2.3 with version information
- **Version Consistency**: Uses `cve_version` throughout for consistency
- **Version Normalization**: Converts internal release versions (e.g., `z8106-v1.0.1.sub2`) to `Release` in CSV output
- **CPE Deduplication**: Groups components with identical CPEs, using `cve_product` as the canonical package name
- **Exclude List**: Supports excluding specific packages from `packageDBdata.csv` (SBOM remains complete)
- **Dependency Tracking**: Captures runtime and build dependencies with full graph visualization

**Usage**:
```bash
# Basic usage
python buildExp2Sbom.py

# With verbose output
python buildExp2Sbom.py -v

# Custom input/output files
python buildExp2Sbom.py -i custom-manifest.json -o custom-sbom.json

# All options
python buildExp2Sbom.py -i <input.json> -o <sbom.json> -csv <csv_file> \
                        -g <graph.html> -ig <interactive_graph.html> \
                        -samecpe <samecpe.csv> -v
```

**Command-Line Options**:
- `-i, --input` - Input manifest file (default: `mediatek-manifest.json`)
- `-o, --output` - Output SBOM file (default: `exp2-sbom.json`)
- `-csv, --csv-file` - Output CSV file (default: `packageDBdata.csv`)
- `-g, --graph` - Static dependency graph (default: `dependency-graph.html`)
- `-ig, --interactive-graph` - Interactive graph (default: `explorer2_dependency_graph.html`)
- `-samecpe, --samecpe-file` - CPE groups file (default: `samecpe.csv`)
- `-v, --verbose` - Enable verbose output

**Excluding Packages**:

To exclude specific packages from the CSV output (line 999 in the script):
```python
exclude_list = ['kmod', 'libatomic', 'libc', 'libgcc', ...]
```

Excluded packages will:
- ✓ Remain in the SBOM JSON
- ✓ Appear in dependency graphs
- ✗ **NOT** appear in `packageDBdata.csv`

**Requirements**:
```
Python 3.12.11
cyclonedx-python-lib 11.5.0
packageurl-python 0.17.5
networkx (for graph generation)
pyvis (for interactive visualization)

all of the above supported in utilities venv
source ../../venv/bin/activate
```

---

### 2. compareOldAndNew.py

**Purpose**: Compare current CSV data with the OVMS database to identify changes.

**Input**:
- `currentDBpackages.csv` - Current database export
- `packageDBdata.csv` - Newly generated package data

**Output**:
Terminal display showing:
- Column differences (if any)
- Rows only in the current database
- Rows only in the new data
- Value differences for common rows
- Comprehensive summary

**Usage**:
```bash
python compareOldAndNew.py
```

The script automatically reads both CSV files and displays **all differences** (not limited/truncated).

**Key Features**:
- Automatic primary key detection (pkgname, name, package, id)
- Column-by-column comparison
- Shows all differences (no pagination/limits)
- Clear visual indicators (✓, ✗, ➕, ⚠️)

---

### 3. copyDependancyFile.sh

**Purpose**: Deploy dependency visualization to the OVMS React frontend.

**Usage**:
```bash
./copyDependancyFile.sh
```

**Actions**:
- Copies `explorer2_dependency_graph.html` to frontend public directory
- Copies `lib/` directory (visualization libraries) to frontend
- Enables browser access to interactive dependency graphs through the OVMS web interface

---

### 4. test_exclude_list.py

**Purpose**: Verify that the exclude_list only affects CSV output and not the SBOM.

**Usage**:
```bash
python test_exclude_list.py
```

**Output**:
- Component counts in SBOM vs CSV
- Status of test packages in both files
- Lists of packages in SBOM but not CSV
- Verification report

---

## Data Files

### Input Files

| File | Description |
|------|-------------|
| `mediatek-manifest.json` | Package metadata from OpenWRT build system |
| `currentDBpackages.csv` | Current OVMS database export for comparison |

### Output Files

| File | Description | Format |
|------|-------------|--------|
| `exp2-sbom.json` | Complete SBOM with all components | CycloneDX 1.6 JSON |
| `packageDBdata.csv` | Database-ready package data (CPE-deduplicated) | CSV |
| `samecpe.csv` | Packages sharing CPE identifiers | CSV |
| `dependency-graph.html` | Static dependency visualization | HTML |
| `explorer2_dependency_graph.html` | Interactive dependency graph | HTML + JavaScript |

---

## Database Integration

### Package Data Schema

The `packageDBdata.csv` file contains:
- **pkgname** - Package name (cve_product for CPE groups)
- **version** - Package version (normalized)
- **licenses** - License information
- **cpe** - Common Platform Enumeration identifier
- **flag** - Status flag (default: 0)
- **comment** - Additional notes

### CPE Deduplication Strategy

When multiple components share the same CPE:

1. **SBOM**: All components preserved (complete inventory)
2. **packageDBdata.csv**: Single entry using `cve_product` as `pkgname`
3. **samecpe.csv**: Maps `cve_product` to comma-separated list of related package names

**Example**:
```
CPE: cpe:2.3:a:netfilter:iptables:1.8.7:*:*:*:*:*:*:*

Components with this CPE:
- iptables
- iptables-mod-extra
- ip6tables

Result:
packageDBdata.csv → pkgname: "iptables", version: "1.8.7", ...
samecpe.csv → pkgname: "iptables", pkglist: "iptables-mod-extra,ip6tables"
```

### Database Tables

**packages** (populated from `packageDBdata.csv`):
```sql
CREATE TABLE packages (
    pkgname TEXT PRIMARY KEY,
    version TEXT,
    licenses TEXT,
    cpe TEXT,
    flag INTEGER,
    comment TEXT
);
```

**samecpe** (populated from `samecpe.csv`):
```sql
CREATE TABLE samecpe (
    pkgname TEXT PRIMARY KEY,
    pkglist TEXT
);
```

---

## Workflow

### Standard SBOM Generation

1. Obtain package manifest:
   ```bash
   # On OpenWRT dev system
   python vigiles-openwrt.py > mediatek-manifest.json
   ```

2. Generate SBOM and artifacts:
   ```bash
   source ../../venv/bin/activate
   python buildExp2Sbom.py -v
   ```

3. Compare with current database:
   ```bash
   python compareOldAndNew.py
   ```

4. Deploy to frontend (if needed):
   ```bash
   ./copyDependancyFile.sh
   ```

5. Import CSV data to OVMS database:
   ```bash
   # Import package data
   psql -d exp2db -c "\COPY packages FROM 'packageDBdata.csv' CSV HEADER"

   # Import CPE mappings
   psql -d exp2db -c "\COPY samecpe FROM 'samecpe.csv' CSV HEADER"
   ```

---

## Special Features

### CPE Format Normalization

The tool handles various CPE formats:

**Input**: `cpe:/a:json-c_project:json-c`
**Output**: `cpe:2.3:a:json-c_project:json-c:0.15:*:*:*:*:*:*:*`

- Converts CPE 2.2 to CPE 2.3
- Includes actual version from manifest
- Uses wildcard (*) for unknown versions

### Version Normalization

Internal release versions are converted to "Release":

**Input**: `z8106-v1.0.1.sub2`
**Output**: `Release`

This applies only to CSV output; SBOM retains original versions.

### CPE Enrichment

The script includes a built-in CPE enrichment dictionary for packages with missing or incorrect CPE data:

```python
extra_cpes = {
    'iw': 'cpe:2.3:a:kernel:iw:5.9:*:*:*:*:*:*:*',
    'ipset': 'cpe:2.3:a:ipset:ipset:7.6:*:*:*:*:*:*:*',
    # ... additional mappings
}
```

---

## Troubleshooting

### Common Issues

**Issue**: "Input file not found"
**Solution**: Ensure `mediatek-manifest.json` exists in the current directory

**Issue**: "Invalid JSON"
**Solution**: Verify manifest was generated correctly by vigiles-openwrt.py

**Issue**: Missing dependencies
**Solution**: Install required Python packages:
```bash
pip install cyclonedx-python-lib packageurl-python networkx pyvis
```

**Issue**: Packages not excluded from CSV
**Solution**: Verify package names match exactly (case-sensitive)

---

## Technical Details

### Architecture

- **Language**: Python 3.12+
- **SBOM Format**: CycloneDX 1.6
- **Graph Library**: NetworkX + PyVis
- **Database**: PostgreSQL (exp2db)

All of the above supported in utilities venv
source ../../venv/bin/activate
### Data Flow

```
mediatek-manifest.json
    ↓
buildExp2Sbom.py
    ↓
├─→ exp2-sbom.json (complete SBOM)
├─→ packageDBdata.csv (deduplicated for database)
├─→ samecpe.csv (CPE mappings)
├─→ dependency-graph.html (static visualization)
└─→ explorer2_dependency_graph.html (interactive visualization)
    ↓
copyDependancyFile.sh
    ↓
OVMS Frontend (React)
```

---

## Contributing

When modifying these utilities:

1. **Maintain SBOM completeness**: Never exclude packages from the SBOM itself
2. **Test exclusions**: Use `test_exclude_list.py` to verify behavior
3. **Document changes**: Update this README for significant modifications
4. **Preserve consistency**: Always use `cve_version` for version data

---

## References

- [CycloneDX Specification](https://cyclonedx.org/)
- [CPE Specification](https://nvd.nist.gov/products/cpe)
- [OVMS Documentation](../../../README.md)
- OpenWRT Build System

---

## Version History

- **Current**: Multi-file generation with CPE deduplication and interactive graphs
- Enhanced version normalization for database import
- Added exclude_list functionality for CSV filtering
- Implemented consistent cve_version usage throughout

---

## License

Part of the Ositech Vulnerability Management System (OVMS)
