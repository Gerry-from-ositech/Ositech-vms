# Configuration Quick Reference

## File Location
`/home/gerry/vms/vms/triage_config.py`

## Switch Display Profile (Easiest Method)

Edit line 69 in `vms/triage_config.py`:

```python
active_profile = "summary"  # Change this value
```

### Profile Options

```python
active_profile = "full"          # All CVE fields
active_profile = "summary"       # ID + dates + metrics (Recommended)
active_profile = "metrics_only"  # ID + descriptions + CVSS scores
active_profile = "minimal"       # ID + status + descriptions only
active_profile = "references"    # ID + descriptions + patch links
active_profile = None            # Use custom config
```

## Custom Fields (Advanced)

Set `active_profile = None` then edit the `config` dict:

```python
config = {
    "show_detail": ['id', 'descriptions', 'metrics'],  # Your choice of fields
    "display_width": 100,
    "display_depth": None,
}
```

### Available Fields

```
id, sourceIdentifier, published, lastModified, vulnStatus,
cveTags, descriptions, metrics, weaknesses, configurations, references
```

**Wildcard Support**:
- `metrics*` - Show only newest CVSS version (V3.1 > V3.0 > V2.0)
  - Reduces output by ~50%
  - Recommended for daily triage

## Quick Examples

### Example 1: Focus on Security Metrics
```python
active_profile = "metrics_only"
```
Shows: ID, descriptions, CVSS scores

### Example 2: Complete Details
```python
active_profile = "full"
```
Shows: Everything

### Example 3: Minimal for Fast Scanning
```python
active_profile = "minimal"
```
Shows: ID, status, description only

### Example 4: Custom - Just Dates and Newest Metrics
```python
active_profile = None
config = {
    "show_detail": ['id', 'published', 'lastModified', 'metrics*'],  # Note: metrics*
}
```

### Example 5: Clean View (Recommended)
```python
active_profile = "clean"  # Uses metrics* automatically
```

## Apply Changes

1. Edit `vms/triage_config.py`
2. Save file
3. Restart utility: `./triage_test1.sh`

Changes take effect immediately on restart.

## Test Configuration

```bash
python -m vms.util.test_config_modes
```

See how different profiles display the same CVE.
