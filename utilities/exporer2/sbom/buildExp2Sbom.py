#!/usr/bin/env python3
"""
CycloneDX SBOM Generator for MediaTek Manifest

This script converts MediaTek manifest JSON to CycloneDX 1.6 SBOM format with
full dependency graph support and HTML visualization.

Requirements:
- Python 3.12.11
- cyclonedx-python-lib 11.5.0
- packageurl-python 0.17.5
- networkx (for interactive graph)
- pyvis (for interactive graph)

Input: mediatek-manifest.json
Output:
  - exp2-sbom.json (CycloneDX format - contains all components)
  - dependency-graph.html (Static HTML visualization)
  - explorer2_dependency_graph.html (Interactive graph with PyVis)
  - packageDBdata.csv (Package database CSV format - deduplicated by CPE)
  - samecpe.csv (CPE groups mapping - shows which packages share the same CPE)
"""

import json
import sys
import csv
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Any, List, Set, Tuple
import argparse

from cyclonedx.model import (
    ExternalReference,
    ExternalReferenceType,
    HashAlgorithm,
    HashType,
    Property,
    XsUri,
)
from cyclonedx.model.bom import Bom
from cyclonedx.model.bom_ref import BomRef
from cyclonedx.model.component import Component, ComponentType
from cyclonedx.model.license import LicenseExpression
from cyclonedx.model.dependency import Dependency
from cyclonedx.model.tool import Tool
from cyclonedx.output.json import JsonV1Dot6
from packageurl import PackageURL
import uuid
import networkx as nx
from pyvis.network import Network


def normalize_cpe(cpe_id: str, version: str = "unknown") -> str:
    """
    Normalize CPE ID format.

    Args:
        cpe_id: Raw CPE ID from manifest
        version: Version number to include in CPE (default: "unknown")

    Returns:
        Normalized CPE string
    """
    if not cpe_id or cpe_id == "unknown":
        return "unknown"

    # If it already starts with "cpe:2.3:", leave it alone
    if cpe_id.startswith("cpe:2.3:"):
        return cpe_id

    # If it starts with "cpe:/" convert to proper CPE 2.3 format
    if cpe_id.startswith("cpe:/"):
        # Convert CPE 2.2 to 2.3 format
        # cpe:/a:vendor:product -> cpe:2.3:a:vendor:product:version:*:*:*:*:*:*:*
        parts = cpe_id.replace("cpe:/", "").split(":")
        if len(parts) >= 3:
            # Build CPE 2.3 with proper structure
            cpe_parts = parts[:3]  # type:vendor:product

            # Add version as the 4th part (or "*" if version is "unknown")
            if version and version != "unknown":
                cpe_parts.append(version)
            else:
                cpe_parts.append("*")

            # Pad to full CPE 2.3 (11 parts total)
            while len(cpe_parts) < 11:
                cpe_parts.append("*")
            return "cpe:2.3:" + ":".join(cpe_parts)

    return cpe_id


def adjust_cpe_data(packages: Dict[str, Dict[str, Any]]) -> int:
    """
    Adjust and normalize CPE data in package dictionary.
    Modifies packages in-place.

    Args:
        packages: Dictionary of package data from manifest

    Returns:
        Number of packages enriched with extra CPE data
    """
    # CPE enrichment dictionary for specific packages
    extra_cpes = {
        'iw': 'cpe:2.3:a:kernel:iw:5.9:*:*:*:*:*:*:*',
        'ipset': 'cpe:2.3:a:ipset:ipset:7.6:*:*:*:*:*:*:*',
        'ethtool': 'cpe:2.3:a:kernel:ethtool:5.10:*:*:*:*:*:*:*',
        'fwtool': 'cpe:2.3:a:fwtool:fwtool:2019-11-12-8f7fe925:*:*:*:*:*:*:*',
        'libgcc': 'cpe:2.3:a:gnu:glibc:8.4.0:*:*:*:*:*:*:*',
        'attr': 'cpe:2.3:a:attr_project:attr:2.4.48:*:*:*:*:*:*:*',
        'libdaemon': 'cpe:2.3:a:libdaemon_project:libdaemon:0.14:*:*:*:*:*:*:*',
        'libcap-ng': 'cpe:2.3:a:libcap-ng_project:libcap-ng:0.8.1:*:*:*:*:*:*:*',
        'libedit': 'cpe:2.3:a:libedit_project:libedit:3.1:*:*:*:*:*:*:*',
        'libgmp': 'cpe:2.3:a:gmplib:gmp:1.45:*:*:*:*:*:*:*',
        'libgpg-error': 'cpe:2.3:a:gnupg:libgpg-error:0.1:*:*:*:*:*:*:*',
        'libimobiledevice': 'cpe:2.3:a:libimobiledevice:libimobiledevice:1.3.0:*:*:*:*:*:*:*',
        'libipset': 'cpe:2.3:a:netfilter:ipset:7.6:*:*:*:*:*:*:*',
        'libjpeg-turbo': 'cpe:2.3:a:libjpeg-turbo:libjpeg-turbo:2.0.6:*:*:*:*:*:*:*',
        'liblz4': 'cpe:2.3:a:lz4_project:liblz4:1.9.3:*:*:*:*:*:*:*',
        'liblzo': 'cpe:2.3:a:lzo_project:liblzo:2.10:*:*:*:*:*:*:*',
        'libmnl': 'cpe:2.3:a:netfilter:libmnl:1.0.0:*:*:*:*:*:*:*',
        'libncurses': 'cpe:2.3:a:gnu:ncurses:6.2:*:*:*:*:*:*:*',
        'libnetfilter-conntrack': 'cpe:2.3:a:netfilter:libnetfilter_conntrack:1.0.8:*:*:*:*:*:*:*',
        'libnettle': 'cpe:2.3:a:nettle_project:nettle:3.6:*:*:*:*:*:*:*',
        'libnfnetlink': 'cpe:2.3:a:netfilter:libnfnetlink:1.0.1:*:*:*:*:*:*:*',
        'libnghttp2': 'cpe:2.3:a:nghttp2:nghttp2:1.43.0:*:*:*:*:*:*:*',
        'libnl-core': 'cpe:2.3:a:libnl_project:libnl:3.5.0:*:*:*:*:*:*:*',
        'libnl-genl': 'cpe:2.3:a:libnl_project:libnl:3.5.0:*:*:*:*:*:*:*',
        'libcap': 'cpe:2.3:a:tcpdump:libpcap:2.43:*:*:*:*:*:*:*',
        'libpopt': 'cpe:2.3:a:popt_project:popt:1.16:*:*:*:*:*:*:*',
        'libqrencode': 'cpe:2.3:a:qrencode_project:qrencode:4.1.1:*:*:*:*:*:*:*',
        'libtirpc': 'cpe:2.3:a:libtirpc_project:libtirpc:1.3.2:*:*:*:*:*:*:*',
        'libusb': 'cpe:2.3:a:libusb:libusb:1.0.24:*:*:*:*:*:*:*',
        'minidlna': 'cpe:2.3:a:minidlna_project:minidlna:1.3.0:*:*:*:*:*:*:*',
        'grencode': 'cpe:2.3:a:qrencode_project:qrencode:4.1.1:*:*:*:*:*:*:*',
        'terminfo': 'cpe:2.3:a:terminfo:ncurses:6.2:*:*:*:*:*:*:*',
        'iperf': 'cpe:2.3:a:iperf:iperf:2.0.13:*:*:*:*:*:*:*',
        'libattr': 'cpe:2.3:a:attr_project:attr:2.4.48:*:*:*:*:*:*:*',
    }

    enriched_count = 0

    for pkg_name, pkg_data in packages.items():
        cpe_id = pkg_data.get("cpe_id", "unknown")
        # Use cve_version for consistency (fallback to version if cve_version not available)
        version = pkg_data.get("cve_version", pkg_data.get("version", "unknown"))

        # Normalize CPE format (pass version to include it in the CPE string)
        if cpe_id != "unknown":
            pkg_data["cpe_id"] = normalize_cpe(cpe_id, version)

        # Add CPE for packages in the extra_cpes dictionary
        if pkg_name in extra_cpes:
            pkg_data["cpe_id"] = extra_cpes[pkg_name]
            enriched_count += 1

    return enriched_count


def parse_license(license_str: str) -> LicenseExpression | None:
    """
    Parse license string into CycloneDX LicenseExpression.

    Args:
        license_str: License string from package metadata

    Returns:
        LicenseExpression object or None if no valid license
    """
    if not license_str or license_str == "unknown":
        return None

    return LicenseExpression(license_str)


def create_hash_type(algorithm: str, checksum: str) -> HashType:
    """
    Create a HashType object for checksums.

    Args:
        algorithm: Hash algorithm (e.g., SHA256, MD5)
        checksum: Hex-encoded hash value

    Returns:
        HashType object
    """
    algo_map = {
        "SHA256": HashAlgorithm.SHA_256,
        "SHA1": HashAlgorithm.SHA_1,
        "MD5": HashAlgorithm.MD5,
        "SHA512": HashAlgorithm.SHA_512,
    }

    alg = algo_map.get(algorithm.upper(), HashAlgorithm.SHA_256)
    return HashType(alg=alg, content=checksum)


def create_component_from_package(pkg_name: str, pkg_data: Dict[str, Any]) -> Component:
    """
    Create a CycloneDX Component from MediaTek package metadata.

    Args:
        pkg_name: Package name (rawname field)
        pkg_data: Package metadata dictionary

    Returns:
        Component object with full metadata
    """
    name = pkg_data.get("name", pkg_name)
    # Use cve_version for consistency (fallback to version if cve_version not available)
    cve_version = pkg_data.get("cve_version", pkg_data.get("version", "unknown"))
    version = cve_version  # Use cve_version as the primary version
    cve_product = pkg_data.get("cve_product", name)
    license_str = pkg_data.get("license", "unknown")
    cpe_id = pkg_data.get("cpe_id", "unknown")
    download_location = pkg_data.get("download_location", "unknown")
    supplier = pkg_data.get("package_supplier", "")
    component_types = pkg_data.get("component_type", ["component"])

    # Create PackageURL for the component
    purl = PackageURL(
        type="generic",
        namespace="openwrt",
        name=cve_product,
        version=cve_version if cve_version != "unknown" else None
    )

    # Parse license
    license_expr = parse_license(license_str)

    # Determine component type (library or application)
    comp_type = ComponentType.LIBRARY
    if "runtime" in component_types:
        comp_type = ComponentType.LIBRARY
    elif "application" in component_types:
        comp_type = ComponentType.APPLICATION

    # Create the component with a unique bom_ref
    component = Component(
        name=pkg_name,
        version=version,
        type=comp_type,
        bom_ref=BomRef(value=f"{pkg_name}-{version}"),
        purl=purl,
        licenses=[license_expr] if license_expr else None,
        supplier=supplier if supplier else None
    )

    # Add checksums/hashes
    checksums = pkg_data.get("checksums", [])
    for checksum_info in checksums:
        if isinstance(checksum_info, dict):
            algorithm = checksum_info.get("algorithm", "")
            checksum_value = checksum_info.get("checksum_value", "")
            if algorithm and checksum_value:
                try:
                    hash_obj = create_hash_type(algorithm, checksum_value)
                    component.hashes.add(hash_obj)
                except Exception as e:
                    print(f"Warning: Failed to add hash for {pkg_name}: {e}", file=sys.stderr)

    # Add CPE as external reference if available
    if cpe_id and cpe_id != "unknown":
        try:
            cpe_ref = ExternalReference(
                type=ExternalReferenceType.OTHER,
                url=XsUri(cpe_id),
                comment="Common Platform Enumeration (CPE)"
            )
            component.external_references.add(cpe_ref)
        except Exception as e:
            print(f"Warning: Invalid CPE for {pkg_name}: {e}", file=sys.stderr)

    # Add download location as external reference
    if download_location and download_location != "unknown":
        try:
            dl_ref = ExternalReference(
                type=ExternalReferenceType.DISTRIBUTION,
                url=XsUri(download_location),
                comment="Source download location"
            )
            component.external_references.add(dl_ref)
        except Exception as e:
            print(f"Warning: Invalid download URL for {pkg_name}: {e}", file=sys.stderr)

    # Add properties for additional metadata
    component.properties.add(Property(name="cve_product", value=cve_product))
    component.properties.add(Property(name="cve_version", value=cve_version))

    # Add patch information as properties
    patches = pkg_data.get("patches", [])
    if patches:
        component.properties.add(Property(
            name="patches_applied",
            value=str(len(patches))
        ))
        for idx, patch in enumerate(patches, 1):
            component.properties.add(Property(
                name=f"patch_{idx}",
                value=patch
            ))

    # Add patched CVEs
    patched_cves = pkg_data.get("patched_cves", {})
    if patched_cves:
        for cve_id, cve_info in patched_cves.items():
            component.properties.add(Property(
                name=f"patched_cve_{cve_id}",
                value=str(cve_info)
            ))

    # Add component type info
    component.properties.add(Property(
        name="component_types",
        value=",".join(component_types)
    ))

    return component


def load_manifest(input_file: str) -> Dict[str, Any]:
    """
    Load the MediaTek manifest JSON file.

    Args:
        input_file: Path to mediatek-manifest.json

    Returns:
        Dictionary containing manifest data

    Raises:
        FileNotFoundError: If input file doesn't exist
        json.JSONDecodeError: If JSON is invalid
    """
    try:
        with open(input_file, 'r') as f:
            manifest_data = json.load(f)

        # Validate structure
        if 'packages' not in manifest_data:
            raise ValueError("Invalid manifest format: 'packages' key not found")

        return manifest_data

    except FileNotFoundError:
        print(f"Error: Input file '{input_file}' not found", file=sys.stderr)
        sys.exit(1)
    except json.JSONDecodeError as e:
        print(f"Error: Invalid JSON in '{input_file}': {e}", file=sys.stderr)
        sys.exit(1)
    except ValueError as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)


def build_dependency_graph(packages: Dict[str, Dict[str, Any]],
                          components: Dict[str, Component],
                          verbose: bool = False) -> List[Dependency]:
    """
    Build dependency relationships for all components.

    Args:
        packages: Dictionary of package data from manifest
        components: Dictionary mapping package names to Component objects
        verbose: Enable verbose output

    Returns:
        List of Dependency objects
    """
    dependencies = []
    total_dep_refs = 0
    debug_first_pkg = None

    for pkg_name, pkg_data in packages.items():
        if pkg_name not in components:
            continue

        component = components[pkg_name]
        if not component.bom_ref or not component.bom_ref.value:
            continue

        dep_refs = []

        # Get dependencies from package data
        deps_info = pkg_data.get("dependencies", {})

        # Runtime dependencies are required
        runtime_deps = deps_info.get("runtime", [])

        for dep_name in runtime_deps:
            if dep_name in components:
                dep_component = components[dep_name]
                if dep_component.bom_ref and dep_component.bom_ref.value:
                    # Create a minimal Dependency object with just the ref
                    dep_refs.append(Dependency(ref=dep_component.bom_ref))
                    total_dep_refs += 1

        # Build dependencies are excluded (not needed at runtime)
        # We'll note them as properties but not include in dependency graph
        build_deps = deps_info.get("build", [])
        if build_deps:
            component.properties.add(Property(
                name="build_dependencies",
                value=",".join(build_deps)
            ))

        # Create dependency object - ref is BomRef, dependencies are list of Dependency objects
        dependency = Dependency(
            ref=component.bom_ref,
            dependencies=dep_refs if dep_refs else []
        )
        dependencies.append(dependency)

    if verbose:
        print(f"  Total dependency relationships: {total_dep_refs}")

    return dependencies


def generate_sbom(manifest_data: Dict[str, Any], output_file: str, verbose: bool = False) -> Tuple[Bom, Dict[str, Component]]:
    """
    Generate CycloneDX SBOM from MediaTek manifest data.

    Args:
        manifest_data: Loaded manifest dictionary
        output_file: Path to output SBOM file
        verbose: Enable verbose output

    Returns:
        Tuple of (Bom object, Dictionary of components)
    """
    packages = manifest_data.get("packages", {})

    # Step 1: Adjust CPE data
    if verbose:
        print("Adjusting CPE data...")
    enriched_count = adjust_cpe_data(packages)
    if verbose:
        print(f"  Enriched {enriched_count} packages with specific CPE data")

    # Step 2: Create BOM
    bom = Bom()

    # Add metadata
    bom.metadata.timestamp = datetime.now(timezone.utc)

    # Add tool information
    tool = Tool(
        name="buildExp2Sbom.py",
        version="1.0.0"
    )
    bom.metadata.tools.tools.add(tool)

    # Add manifest metadata as properties
    if bom.metadata.properties is None:
        from cyclonedx.model.bom_ref import BomRef
        # BOM properties can be added to metadata
        pass

    # Step 3: Create components
    if verbose:
        print(f"Creating components from {len(packages)} packages...")

    components_dict = {}
    components_list = []

    for pkg_name, pkg_data in packages.items():
        try:
            component = create_component_from_package(pkg_name, pkg_data)
            components_dict[pkg_name] = component
            components_list.append(component)
        except Exception as e:
            print(f"Warning: Failed to process package '{pkg_name}': {e}", file=sys.stderr)
            continue

    # Add all components to BOM
    for component in components_list:
        bom.components.add(component)


    # Step 4: Build dependency graph
    if verbose:
        print("Building dependency graph...")

    dependencies = build_dependency_graph(packages, components_dict, verbose)

    # Add dependencies to BOM
    for dependency in dependencies:
        bom.dependencies.add(dependency)

    # Step 5: Generate JSON output
    try:
        outputter = JsonV1Dot6(bom)
        json_output = outputter.output_as_string()

        # Write to file
        with open(output_file, 'w') as f:
            f.write(json_output)

        print(f"Successfully generated SBOM: {output_file}")
        print(f"Total components: {len(components_list)}")
        print(f"Total dependencies: {len(dependencies)}")

    except Exception as e:
        print(f"Error: Failed to generate SBOM: {e}", file=sys.stderr)
        import traceback
        if verbose:
            traceback.print_exc()
        sys.exit(1)

    return bom, components_dict


def generate_html_dependency_graph(packages: Dict[str, Dict[str, Any]],
                                   components: Dict[str, Component],
                                   output_file: str,
                                   verbose: bool = False) -> None:
    """
    Generate HTML visualization of dependency graph.

    Args:
        packages: Dictionary of package data from manifest
        components: Dictionary mapping package names to Component objects
        output_file: Path to output HTML file
        verbose: Enable verbose output
    """
    if verbose:
        print(f"Generating HTML dependency graph...")

    # Build graph data structure
    graph_data = {}
    for pkg_name, pkg_data in packages.items():
        if pkg_name not in components:
            continue

        deps_info = pkg_data.get("dependencies", {})
        runtime_deps = deps_info.get("runtime", [])
        build_deps = deps_info.get("build", [])

        # Use cve_version for consistency
        version = pkg_data.get("cve_version", pkg_data.get("version", "unknown"))

        graph_data[pkg_name] = {
            "version": version,
            "runtime_deps": runtime_deps,
            "build_deps": build_deps,
            "license": pkg_data.get("license", "unknown"),
        }

    if verbose:
        total_with_runtime = sum(1 for g in graph_data.values() if g['runtime_deps'])
        total_with_build = sum(1 for g in graph_data.values() if g['build_deps'])
        total_runtime_relationships = sum(len(g['runtime_deps']) for g in graph_data.values())
        print(f"Packages with runtime deps: {total_with_runtime}")
        print(f"Packages with build deps: {total_with_build}")
        print(f"Total runtime dependency relationships: {total_runtime_relationships}")

    # Generate HTML with embedded JavaScript for visualization
    html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Dependency Graph - MediaTek SBOM</title>
    <style>
        body {{
            font-family: Arial, sans-serif;
            margin: 20px;
            background-color: #f5f5f5;
        }}
        h1 {{
            color: #333;
        }}
        .info {{
            background: white;
            padding: 15px;
            border-radius: 5px;
            margin-bottom: 20px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }}
        .package {{
            background: white;
            padding: 10px;
            margin: 10px 0;
            border-radius: 5px;
            border-left: 4px solid #4CAF50;
            box-shadow: 0 1px 3px rgba(0,0,0,0.1);
        }}
        .package-name {{
            font-weight: bold;
            color: #2196F3;
            font-size: 1.1em;
        }}
        .package-version {{
            color: #666;
            font-size: 0.9em;
        }}
        .dependencies {{
            margin-top: 10px;
            padding-left: 20px;
        }}
        .dep-type {{
            font-weight: bold;
            margin-top: 8px;
        }}
        .runtime {{
            color: #4CAF50;
        }}
        .build {{
            color: #FF9800;
        }}
        .dep-list {{
            list-style: none;
            padding-left: 20px;
        }}
        .dep-list li {{
            margin: 3px 0;
        }}
        .dep-list li:before {{
            content: "→ ";
            color: #999;
        }}
        .search-box {{
            width: 100%;
            padding: 10px;
            margin-bottom: 20px;
            font-size: 16px;
            border: 2px solid #ddd;
            border-radius: 5px;
        }}
        .stats {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 15px;
            margin-bottom: 20px;
        }}
        .stat-card {{
            background: white;
            padding: 15px;
            border-radius: 5px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
            text-align: center;
        }}
        .stat-value {{
            font-size: 2em;
            font-weight: bold;
            color: #2196F3;
        }}
        .stat-label {{
            color: #666;
            margin-top: 5px;
        }}
    </style>
</head>
<body>
    <h1>MediaTek SBOM Dependency Graph</h1>

    <div class="info">
        <p><strong>Generated:</strong> {datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")}</p>
        <p><strong>Total Packages:</strong> {len(graph_data)}</p>
    </div>

    <div class="stats">
        <div class="stat-card">
            <div class="stat-value">{len(graph_data)}</div>
            <div class="stat-label">Total Packages</div>
        </div>
        <div class="stat-card">
            <div class="stat-value" id="total-runtime-deps">0</div>
            <div class="stat-label">Runtime Dependencies</div>
        </div>
        <div class="stat-card">
            <div class="stat-value" id="total-build-deps">0</div>
            <div class="stat-label">Build Dependencies</div>
        </div>
    </div>

    <input type="text" class="search-box" id="search" placeholder="Search packages...">

    <div id="packages-container"></div>

    <script>
        const graphData = {json.dumps(graph_data, indent=2)};

        function renderPackages(filter = '') {{
            const container = document.getElementById('packages-container');
            container.innerHTML = '';

            let totalRuntimeDeps = 0;
            let totalBuildDeps = 0;

            Object.keys(graphData).sort().forEach(pkgName => {{
                if (filter && !pkgName.toLowerCase().includes(filter.toLowerCase())) {{
                    return;
                }}

                const pkg = graphData[pkgName];
                totalRuntimeDeps += pkg.runtime_deps.length;
                totalBuildDeps += pkg.build_deps.length;

                const packageDiv = document.createElement('div');
                packageDiv.className = 'package';

                let html = `
                    <div class="package-name">${{pkgName}}</div>
                    <div class="package-version">Version: ${{pkg.version}}</div>
                    <div class="package-version">License: ${{pkg.license}}</div>
                `;

                if (pkg.runtime_deps.length > 0 || pkg.build_deps.length > 0) {{
                    html += '<div class="dependencies">';

                    if (pkg.runtime_deps.length > 0) {{
                        html += '<div class="dep-type runtime">Runtime Dependencies:</div>';
                        html += '<ul class="dep-list">';
                        pkg.runtime_deps.forEach(dep => {{
                            html += `<li>${{dep}}</li>`;
                        }});
                        html += '</ul>';
                    }}

                    if (pkg.build_deps.length > 0) {{
                        html += '<div class="dep-type build">Build Dependencies:</div>';
                        html += '<ul class="dep-list">';
                        pkg.build_deps.forEach(dep => {{
                            html += `<li>${{dep}}</li>`;
                        }});
                        html += '</ul>';
                    }}

                    html += '</div>';
                }}

                packageDiv.innerHTML = html;
                container.appendChild(packageDiv);
            }});

            document.getElementById('total-runtime-deps').textContent = totalRuntimeDeps;
            document.getElementById('total-build-deps').textContent = totalBuildDeps;
        }}

        document.getElementById('search').addEventListener('input', (e) => {{
            renderPackages(e.target.value);
        }});

        renderPackages();
    </script>
</body>
</html>
"""

    try:
        with open(output_file, 'w') as f:
            f.write(html_content)

        print(f"Successfully generated HTML dependency graph: {output_file}")

    except Exception as e:
        print(f"Error: Failed to generate HTML graph: {e}", file=sys.stderr)
        sys.exit(1)


def create_interactive_dependency_graph(packages: Dict[str, Dict[str, Any]],
                                       output_file: str,
                                       verbose: bool = False) -> None:
    """
    Create an interactive dependency graph using NetworkX and PyVis.

    Args:
        packages: Dictionary of package data from manifest
        output_file: Path to output HTML file
        verbose: Enable verbose output
    """
    if verbose:
        print(f"Generating interactive dependency graph...")

    # Build dependencies dictionary for NetworkX
    dependencies = {}

    for pkg_name, pkg_data in packages.items():
        deps_info = pkg_data.get("dependencies", {})
        runtime_deps = deps_info.get("runtime", [])

        # Store runtime dependencies for this package
        dependencies[pkg_name] = runtime_deps

    # Create a directed graph
    G = nx.DiGraph()

    # Add nodes and edges based on dependencies
    for module, deps in dependencies.items():
        G.add_node(module)
        for dep in deps:
            G.add_edge(module, dep)

    if verbose:
        print(f"  Graph nodes: {G.number_of_nodes()}")
        print(f"  Graph edges: {G.number_of_edges()}")

    # Create a PyVis network
    net = Network(
        directed=True,
        notebook=False,
        height='750px',
        width='100%',
        bgcolor='#222222',
        font_color='white',
        select_menu=True
    )

    # Load nodes and edges from NetworkX graph
    net.from_nx(G)

    # Set physics layout of the network
    net.force_atlas_2based()

    # Save the interactive graph
    try:
        # Use write_html instead of show to avoid opening browser
        # Only open in browser if verbose mode is enabled
        if verbose:
            net.show(output_file, notebook=False)
        else:
            net.write_html(output_file)
        print(f"Successfully generated interactive dependency graph: {output_file}")
    except Exception as e:
        print(f"Error: Failed to generate interactive graph: {e}", file=sys.stderr)
        sys.exit(1)


def group_components_by_cpe(components: Dict[str, Component],
                            packages: Dict[str, Dict[str, Any]]) -> Dict[str, List[Dict[str, Any]]]:
    """
    Group components by their CPE identifier.

    Args:
        components: Dictionary mapping package names to Component objects
        packages: Dictionary of package data from manifest (for CPE and cve_product lookup)

    Returns:
        Dictionary mapping CPE to list of component data dictionaries
    """
    cpe_groups = {}

    for pkg_name, component in components.items():
        # Extract component data
        name = component.name if component.name else "unknown"
        version = component.version if component.version else "unknown"

        # Extract license
        licenses = "unknown"
        if component.licenses:
            license_list = list(component.licenses)
            if license_list:
                licenses = str(license_list[0].value) if hasattr(license_list[0], 'value') else "unknown"

        # Extract CPE from external references
        cpe = "unknown"
        if component.external_references:
            for ext_ref in component.external_references:
                if ext_ref.comment and "CPE" in ext_ref.comment:
                    cpe = str(ext_ref.url) if ext_ref.url else "unknown"
                    break

        # If CPE not found in external references, try packages dict
        if cpe == "unknown" and pkg_name in packages:
            pkg_cpe = packages[pkg_name].get("cpe_id", "unknown")
            if pkg_cpe and pkg_cpe != "unknown":
                cpe = pkg_cpe

        # Get cve_product from packages dict
        cve_product = name
        if pkg_name in packages:
            cve_product = packages[pkg_name].get("cve_product", name)

        # For unknown CPEs, create individual groups (each gets its own entry)
        # For known CPEs, group them together
        if cpe == "unknown":
            # Each unknown component gets its own unique group key
            unique_key = f"unknown_{pkg_name}"
            if unique_key not in cpe_groups:
                cpe_groups[unique_key] = []
            cpe_groups[unique_key].append({
                'pkgname': name,
                'version': version,
                'licenses': licenses,
                'cpe': cpe,
                'cve_product': cve_product,
                'flag': '0',
                'comment': ''
            })
        else:
            # Group by CPE
            if cpe not in cpe_groups:
                cpe_groups[cpe] = []
            cpe_groups[cpe].append({
                'pkgname': name,
                'version': version,
                'licenses': licenses,
                'cpe': cpe,
                'cve_product': cve_product,
                'flag': '0',
                'comment': ''
            })

    return cpe_groups


def generate_samecpe_csv(cpe_groups: Dict[str, List[Dict[str, Any]]],
                         output_file: str = "samecpe.csv",
                         verbose: bool = False) -> None:
    """
    Generate samecpe.csv file containing CPE groups with multiple components.

    Args:
        cpe_groups: Dictionary mapping CPE to list of component data
        output_file: Path to output CSV file
        verbose: Enable verbose output
    """
    if verbose:
        print(f"Generating samecpe.csv file...")

    csv_data = []

    for cpe, components in sorted(cpe_groups.items()):
        # Only include groups with more than one component and non-unknown CPE
        # Skip individual unknown entries (they start with "unknown_")
        if len(components) > 1 and not cpe.startswith("unknown"):
            # Use the cve_product from the first component as the pkgname
            cve_product = components[0]['cve_product']

            # Create a comma-separated list of package names, excluding the cve_product itself
            pkglist = ",".join([comp['pkgname'] for comp in components if comp['pkgname'] != cve_product])

            csv_data.append({
                'pkgname': cve_product,
                'pkglist': pkglist
            })

    # Write CSV file
    try:
        with open(output_file, 'w', newline='') as csvfile:
            fieldnames = ['pkgname', 'pkglist']
            writer = csv.DictWriter(csvfile, fieldnames=fieldnames)

            writer.writeheader()
            writer.writerows(csv_data)

        print(f"Successfully generated samecpe.csv file: {output_file}")
        if verbose:
            print(f"  Total CPE groups with duplicates: {len(csv_data)}")

    except Exception as e:
        print(f"Error: Failed to generate samecpe.csv file: {e}", file=sys.stderr)
        sys.exit(1)


def normalize_version_for_csv(version: str) -> str:
    """
    Normalize version string for packageDBdata.csv output.
    Converts version strings starting with 'z' followed by digits to 'Release'.

    Args:
        version: Version string from component

    Returns:
        Normalized version string
    """
    if not version or version == "unknown":
        return version

    # Check if version matches pattern like 'z8106-v1.0.1.sub2'
    # Pattern: starts with 'z' followed by digits
    if version.startswith('z') and len(version) > 1 and version[1].isdigit():
        return "Release"

    return version


def generate_csv_from_components(components: Dict[str, Component],
                                 packages: Dict[str, Dict[str, Any]],
                                 output_file: str = "packageDBdata.csv",
                                 verbose: bool = False) -> None:
    """
    Generate a CSV file from SBOM components with package database format.
    Components with the same CPE are deduplicated, using cve_product as pkgname.
    Packages in the exclude_list will not be included in the CSV output.

    Args:
        components: Dictionary mapping package names to Component objects
        packages: Dictionary of package data from manifest (for CPE lookup)
        output_file: Path to output CSV file
        verbose: Enable verbose output
    """
    # Exclude list - packages in this list will not be included in packageDBdata.csv
    # Example: exclude_list = ['zlib', 'libopenssl', 'base-files']
    exclude_list = ['kmod',
                    'libatomic',
                    'libc',
                    'libgcc',
                    'libmbedtls',
                    'libnftnl',
                    'libpam',
                    'libpthread',
                    'librt',
                    'libusb',
                    'libwolfssl',
                    'luci',
                    'ustream-ssl'
                  ]
    if verbose:
        print(f"Generating CSV file...")
        if exclude_list:
            print(f"  Excluding {len(exclude_list)} packages from CSV: {', '.join(exclude_list)}")

    # Group components by CPE
    cpe_groups = group_components_by_cpe(components, packages)

    # Prepare CSV data with deduplication
    csv_data = []
    processed_cpes = set()
    excluded_count = 0

    for cpe, components_in_group in sorted(cpe_groups.items()):
        if cpe in processed_cpes:
            continue

        # Check if this component/group should be excluded
        should_exclude = False
        if len(components_in_group) == 1:
            # Single component - check if pkgname is in exclude list
            if components_in_group[0]['pkgname'] in exclude_list:
                should_exclude = True
                excluded_count += 1
        else:
            # Multiple components - check if cve_product is in exclude list
            if components_in_group[0]['cve_product'] in exclude_list:
                should_exclude = True
                excluded_count += 1

        if should_exclude:
            processed_cpes.add(cpe)
            continue

        if len(components_in_group) == 1:
            # Single component with this CPE - use as-is
            comp = components_in_group[0]
            csv_data.append({
                'pkgname': comp['pkgname'],
                'version': normalize_version_for_csv(comp['version']),
                'licenses': comp['licenses'],
                'cpe': comp['cpe'],
                'flag': comp['flag'],
                'comment': comp['comment']
            })
        else:
            # Multiple components with same CPE - use cve_product as pkgname
            # All components in the group have the same version, license, and CPE
            comp = components_in_group[0]
            csv_data.append({
                'pkgname': comp['cve_product'],
                'version': normalize_version_for_csv(comp['version']),
                'licenses': comp['licenses'],
                'cpe': comp['cpe'],
                'flag': comp['flag'],
                'comment': comp['comment']
            })

        processed_cpes.add(cpe)

    # Write CSV file
    try:
        with open(output_file, 'w', newline='') as csvfile:
            fieldnames = ['pkgname', 'version', 'licenses', 'cpe', 'flag', 'comment']
            writer = csv.DictWriter(csvfile, fieldnames=fieldnames)

            writer.writeheader()
            writer.writerows(csv_data)

        print(f"Successfully generated CSV file: {output_file}")
        if verbose:
            print(f"  Total rows: {len(csv_data)}")
            if excluded_count > 0:
                print(f"  Excluded packages: {excluded_count}")
            duplicate_cpes = sum(1 for cpe, comps in cpe_groups.items() if len(comps) > 1 and not cpe.startswith("unknown"))
            print(f"  CPE groups with duplicates: {duplicate_cpes}")

    except Exception as e:
        print(f"Error: Failed to generate CSV file: {e}", file=sys.stderr)
        sys.exit(1)


def main():
    """Main entry point for the script."""
    parser = argparse.ArgumentParser(
        description="Generate CycloneDX SBOM from MediaTek manifest with dependency graph"
    )
    parser.add_argument(
        "-i", "--input",
        default="mediatek-manifest.json",
        help="Input JSON file with MediaTek manifest (default: mediatek-manifest.json)"
    )
    parser.add_argument(
        "-o", "--output",
        default="exp2-sbom.json",
        help="Output SBOM file (default: exp2-sbom.json)"
    )
    parser.add_argument(
        "-g", "--graph",
        default="dependency-graph.html",
        help="Output HTML dependency graph (default: dependency-graph.html)"
    )
    parser.add_argument(
        "-ig", "--interactive-graph",
        default="explorer2_dependency_graph.html",
        help="Output interactive dependency graph (default: explorer2_dependency_graph.html)"
    )
    parser.add_argument(
        "-csv", "--csv-file",
        default="packageDBdata.csv",
        help="Output CSV file for package database (default: packageDBdata.csv)"
    )
    parser.add_argument(
        "-samecpe", "--samecpe-file",
        default="samecpe.csv",
        help="Output CSV file for CPE groups with multiple components (default: samecpe.csv)"
    )
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Enable verbose output"
    )

    args = parser.parse_args()

    if args.verbose:
        print(f"Input file: {args.input}")
        print(f"Output SBOM file: {args.output}")
        print(f"Output graph file: {args.graph}")
        print(f"Output interactive graph file: {args.interactive_graph}")
        print(f"Output CSV file: {args.csv_file}")
        print(f"Output samecpe CSV file: {args.samecpe_file}")

    # Load manifest data
    manifest_data = load_manifest(args.input)

    print(f"Loaded manifest: {manifest_data.get('manifest_name', 'unknown')}")
    print(f"Manifest version: {manifest_data.get('manifest_version', 'unknown')}")
    print(f"Total packages: {len(manifest_data['packages'])}")
    print()

    # Generate SBOM
    bom, components = generate_sbom(manifest_data, args.output, args.verbose)
    print()

    # Generate HTML dependency graph
    packages = manifest_data.get("packages", {})
    generate_html_dependency_graph(packages, components, args.graph, args.verbose)
    print()

    # Generate interactive dependency graph
    create_interactive_dependency_graph(packages, args.interactive_graph, args.verbose)
    print()

    # Generate CSV file for package database with CPE deduplication
    # First, group components by CPE which we'll reuse for both files
    if args.verbose:
        print("Grouping components by CPE...")
    cpe_groups = group_components_by_cpe(components, packages)

    # Generate packageDBdata.csv using the existing function
    generate_csv_from_components(components, packages, args.csv_file, args.verbose)
    print()

    # Generate samecpe.csv file
    generate_samecpe_csv(cpe_groups, args.samecpe_file, args.verbose)
    print()

    print("All operations completed successfully!")


if __name__ == "__main__":
    main()
