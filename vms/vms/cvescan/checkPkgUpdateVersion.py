# checkPkgUpdateVersion

import json
import sys
import os
import re
from typing import List, Dict, Optional, Tuple


def parse_cpe(cpe_string: str) -> Dict[str, str]:
    """
    Parse a CPE string into its components.

    CPE format: cpe:2.3:part:vendor:product:version:update:edition:language:sw_edition:target_sw:target_hw:other

    Args:
        cpe_string: Full CPE string

    Returns:
        Dictionary with CPE components
    """
    parts = cpe_string.split(':')
    if len(parts) < 6:
        return {}

    return {
        'part': parts[2] if len(parts) > 2 else '*',
        'vendor': parts[3] if len(parts) > 3 else '*',
        'product': parts[4] if len(parts) > 4 else '*',
        'version': parts[5] if len(parts) > 5 else '*',
    }


def matches_cpe_criteria(component_cpe: str, criteria_cpe: str) -> bool:
    """
    Check if component CPE matches the criteria CPE (supports wildcard matching).

    Args:
        component_cpe: Full CPE of the component
        criteria_cpe: CPE criteria to match against (may contain wildcards)

    Returns:
        True if the component matches the criteria
    """
    component = parse_cpe(component_cpe)
    criteria = parse_cpe(criteria_cpe)

    if not component or not criteria:
        return False

    # Match part, vendor, and product (version is handled separately)
    for key in ['part', 'vendor', 'product']:
        if criteria.get(key, '*') != '*' and component.get(key, '*') != criteria.get(key, '*'):
            return False

    return True


def parse_version_component(component: str) -> Tuple[int, str]:
    """
    Parse a version component into numeric and alphabetic parts.

    Args:
        component: Version component (e.g., '1', '1a', '2zg')

    Returns:
        Tuple of (numeric_part, alpha_part)
    """
    match = re.match(r'^(\d+)([a-zA-Z]*)$', component)
    if match:
        return (int(match.group(1)), match.group(2))
    return (0, component)


def compare_versions(version1: str, version2: str) -> int:
    """
    Compare two version strings supporting alphanumeric characters.

    Args:
        version1: First version string
        version2: Second version string

    Returns:
        -1 if version1 < version2
         0 if version1 == version2
         1 if version1 > version2
    """
    # Split versions by dots
    parts1 = version1.split('.')
    parts2 = version2.split('.')

    # Compare each component
    max_len = max(len(parts1), len(parts2))

    for i in range(max_len):
        # Get component or default to '0' if not present
        p1 = parts1[i] if i < len(parts1) else '0'
        p2 = parts2[i] if i < len(parts2) else '0'

        # Parse numeric and alpha parts
        num1, alpha1 = parse_version_component(p1)
        num2, alpha2 = parse_version_component(p2)

        # Compare numeric parts first
        if num1 < num2:
            return -1
        elif num1 > num2:
            return 1

        # If numeric parts are equal, compare alpha parts
        if alpha1 < alpha2:
            return -1
        elif alpha1 > alpha2:
            return 1

    return 0


def version_in_range(version: str,
                     start_including: Optional[str] = None,
                     end_excluding: Optional[str] = None) -> bool:
    """
    Check if a version falls within the specified range.

    Args:
        version: Version to check
        start_including: Start of range (inclusive)
        end_excluding: End of range (exclusive)

    Returns:
        True if version is in range
    """
    # Check lower bound (inclusive)
    if start_including:
        if compare_versions(version, start_including) < 0:
            return False

    # Check upper bound (exclusive)
    if end_excluding:
        if compare_versions(version, end_excluding) >= 0:
            return False

    return True


def analyze_cve_configurations(configurations: List[Dict],
                                component_cpe: str,
                                component_version: str,
                                verbose: bool = False) -> str:
    """
    Analyze CVE configurations to determine update suggestion.

    Args:
        configurations: List of configuration nodes from NVD API
        component_cpe: CPE string of the component
        component_version: Current version of the component
        verbose: If True, print matching details

    Returns:
        Suggested update version or "Unknown"
    """
    update_suggestions = []

    # Iterate through all configuration nodes
    for config in configurations:
        nodes = config.get('nodes', [])

        for node in nodes:
            cpe_matches = node.get('cpeMatch', [])

            for cpe_match in cpe_matches:
                # 1. Check if vulnerable field is true
                if not cpe_match.get('vulnerable', False):
                    continue

                # 2. Check if CPE criteria matches (including partial match)
                criteria = cpe_match.get('criteria', '')
                if not matches_cpe_criteria(component_cpe, criteria):
                    continue

                # 3. Check if component version is in vulnerable range
                start_including = cpe_match.get('versionStartIncluding')
                end_excluding = cpe_match.get('versionEndExcluding')

                if version_in_range(component_version, start_including, end_excluding):
                    # Found a matching vulnerable range
                    if end_excluding:
                        update_suggestions.append(end_excluding)
                        if verbose:
                            print(f"    Match found: {criteria}")
                            print(f"      Range: {start_including or 'any'} <= version < {end_excluding}")
                            print(f"      Suggested update: {end_excluding}")

    # If multiple suggestions found, return the earliest (lowest) version
    # This is typically the most conservative and safest update
    if update_suggestions:
        update_suggestions.sort(key=lambda v: (compare_versions(v, component_version), v))
        # Filter to only versions greater than current
        valid_suggestions = [v for v in update_suggestions if compare_versions(v, component_version) > 0]
        if valid_suggestions:
            return valid_suggestions[0]

    return "Unknown"


