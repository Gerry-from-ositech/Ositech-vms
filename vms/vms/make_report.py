# Create an HTML CVE status report in memory using io.StringIO
# Returns the HTML as a string instead of writing to a file

import io
import os
from datetime import datetime
from sqlalchemy import text
from sqlmodel import Session

# Handle both standalone and package imports
try:
    from .db import select_from_db, get_cves_stats, get_project_engine
    from . import projConfig
except ImportError:
    # Running standalone
    from db import select_from_db, get_cves_stats, get_project_engine
    import projConfig

package_html1 = '''<!DOCTYPE html>
<html>
<style>
table, th, td {
  border:1px solid black;
  border-collapse: collapse;
}
th {
  background-color: #C8BFBD;
}
.center {
  margin-left: auto;
  margin-right: auto;
}
tr:nth-child(even) {
  background-color: #EDEBEA;
}
.dcenter {
  margin: auto;
  width: 90%;
  border: 2px solidblack;
  padding: 3px;
}
.inPut {
    border: 0;
    text-align:right;
}
.outer-div {
    width: 100%;
    height: 150px;
    display: flex;
    justify-content: center;
    /*border: 1px solid black;*/
}
.inner-div {
    width: 35%;
    height: 85%;
    display: flex;
    justify-content: center;
    align-items: center;
    /*border: 1px solid black;*/
    margin: 10px;
}
</style>
<body>
'''

stats_html = '''<h3 style="text-align:center; font-size:1.2em; font-weight:bold; padding:10px;">Report Date: {}  &nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;  Total CVEs {}</h3>
                <h4 style="text-align:center; font-size:1.1em; font-weight:bold; padding:10px;">{} Last scan on {} </h4>
    <div class="outer-div">
        <div class="inner-div"><p>
            <u><strong>{}</strong></u><br>{}<br>{}<br><br><u><strong>{}</strong></u><br>{}<br>{}</p></div>
        <div class="inner-div"><p>
            <u><strong>{}</strong></u><br>{}<br>{}<br><br><u><strong>{}</strong></u><br>{}<br>{}</p></div>
        <div class="inner-div"><p>
            <u><strong>{}</strong></u><br>{}<br>{}<br><br><u><strong>{}</strong></u><br>{}<br>{}</p></div>
    </div>
'''

package_html2 = '''<h3 style="text-align:center; font-size:1.2em; font-weight:bold; padding:10px;">{} Packages, {} with CVEs</h3>
<table class='center' style="width:85%">
<tr>
    <th>Package</th>
    <th>Version</th>
    <th style="width:45%">License</th>
    <th>Unfixed</th>
    <th>Filtered</th>
</tr>
'''

cve_unfixed_table ='''
<table class='center' style="width:85%">
<tr>
    <th colspan="4">{} v{}</th>
</tr>
'''

cve_filtered_table ='''
<table class='center' style="width:100%">
<tr>
    <th colspan="5">{} v{}</th>
</tr>
'''

html_tail = '''
</body>
</html>
'''

cve_unfixed_table_entry = '''<tr><td>{0}</td><td>CVSS: {1}</td><td>Severity: {2}</td><td> Attack Vector: {3}</td></tr>
'''

cve_filtered_table_entry = '''<tr><td width="130">{0}</td><td width="82">CVSS: {1}</td><td width="140">Severity: {2}</td><td width="270"> Attack Vector: {3}</td><td style"word-wrap:break-word;">{4}</td></tr>
'''

html_table_entry = '''<tr><td>{0}</td><td>{1}</td><td>{2}</td><td>{3}</td><td>{4}</td></tr>
'''


def make_cve_report(engine=None):
    """
    Generate an HTML vulnerability report in memory.

    Args:
        engine: Database engine to use (defaults to project_engine)

    Returns:
        HTML report content as a string
    """
    if engine is None:
        engine = get_project_engine()

    # Read last scan time from project's current_scan_time file
    proj_path = projConfig.proj_file_path
    scan_time_file = f'{proj_path}current_scan_time' if proj_path else 'current_scan_time'
    print(f"scan_time_file: '{scan_time_file}'")
    if os.path.isfile(scan_time_file):
        with open(scan_time_file) as fp:
            last_ts = fp.read().strip()
    else:
        last_ts = 'No Scan!'

    # Get all packages
    pks_result = select_from_db({'table': 'packages', 'cols': 'pkgname, version, licenses, cpe'}, engine=engine)
    pks = [(row['pkgname'], row['version'], row['licenses'], row['cpe']) for row in pks_result]

    # Generate report date for display in the HTML report header
    report_date = datetime.now().strftime("%Y_%m_%d_%I:%M_%p")

    # Use StringIO to build HTML in memory
    output = io.StringIO()

    # Write HTML header
    output.write(package_html1)

    # Get CVE statistics
    s = get_cves_stats(engine=engine)

    # Determine build system (empty for now)
    buildSystem = ''

    # Format and write statistics
    stats = stats_html.format(
        report_date, f"{s.total}", buildSystem, last_ts,
        f"Unfixed {s.unfixed:<5}", f"User Space {s.unfixedUser:<5}", f"Kernel {s.unfixedKernel:<5}",
        f"High/Critical{s.unfixedHigh:>5}", f"User Space   {s.highUser:>5}", f"Kernel       {s.highKernel:>5}",
        f"Filtered {s.filtered:<5}", f"User Space {s.filteredUser:<5}", f"Kernel {s.filteredLinux:<5}",
        f"High/Critical{s.filteredHigh:>5}", f"User Space   {s.filteredHighUser:>5}", f"Kernel       {s.filteredHighLinux:>5}",
        f"Fixed {s.fixed:<5}", f"User Space {s.fixedUser:<5}", f"Kernel {s.fixedKernel:<5}",
        f"High/Critical{s.fixedHigh:>5}", f"User Space   {s.fixedHighUser:>5}", f"Kernel       {s.fixedHighLinux:>5}"
    )

    output.write(stats)
    output.write(package_html2.format(f"{s.numOfPkgs}", f"{s.pkgsWithCves}"))

    # Dictionary to track packages with unfixed CVEs for linking
    unfixed_links = {}
    link_counter = 0

    # Format packages that have CPEs
    ordered_pks = []
    for (p, v, l, c) in pks:
        if c == 'unknown':
            continue
        # Count unfixed CVEs for this package
        with Session(engine) as session:
            result = session.exec(text(f"SELECT COUNT(cveid) FROM cves WHERE state = 'Unfixed' AND pkgname = '{p}'"))
            unf_count = result.first()[0]
            ordered_pks.append((p, unf_count, v, l))

    # Sort by unfixed count (descending)
    sorted_pks = sorted(ordered_pks, key=lambda x: x[1], reverse=True)
    for (p, unf, v, l) in sorted_pks:
        # Count filtered CVEs
        with Session(engine) as session:
            result = session.exec(text(f"SELECT COUNT(cveid) FROM cves WHERE pkgname = '{p}' AND state = 'Filtered'"))
            filt = result.first()[0]
        # If unfixed > 0, make package name a clickable link
        if unf > 0:
            link_counter += 1
            link_id = f'pkg_link_{link_counter}'
            unfixed_links[p] = link_id
            pkg_display = f'<a href="#{link_id}">{p}</a>'
        else:
            pkg_display = p
        tbl_entry = html_table_entry.format(pkg_display, v, l, unf, filt)
        output.write(tbl_entry)

    # Format packages that have no CPE
    ordered_pks = []
    for (p, v, l, c) in pks:
        if c != 'unknown':
            continue
        # Count unfixed CVEs for this package
        with Session(engine) as session:
            result = session.exec(text(f"SELECT COUNT(cveid) FROM cves WHERE state = 'Unfixed' AND pkgname = '{p}'"))
            unf_count = result.first()[0]
            ordered_pks.append((f"*{p}", unf_count, v, l))

    # Sort by unfixed count (descending)
    sorted_pks = sorted(ordered_pks, key=lambda x: x[1], reverse=True)
    for (p, unf, v, l) in sorted_pks:
        # Remove asterisk for query
        pkg_name = p[1:] if p.startswith('*') else p
        # Count filtered CVEs
        with Session(engine) as session:
            result = session.exec(text(f"SELECT COUNT(cveid) FROM cves WHERE pkgname = '{pkg_name}' AND state = 'Filtered'"))
            filt = result.first()[0]
        # If unfixed > 0, make package name a clickable link
        if unf > 0:
            link_counter += 1
            link_id = f'pkg_link_{link_counter}'
            unfixed_links[pkg_name] = link_id
            pkg_display = f'<a href="#{link_id}">{p}</a>'
        else:
            pkg_display = p
        tbl_entry = html_table_entry.format(pkg_display, v, l, unf, filt)
        output.write(tbl_entry)

    output.write('<tr><td colspan="5">&nbsp;&nbsp;&nbsp;* denotes that a package by this name has no CPE name and cannot be scanned for CVEs</td></tr>')
    output.write('</table><br><br>\n')

    # Unfixed CVEs section
    output.write('<h3 style="text-align:center;">Unfixed CVEs</h3>')
    for currentPkg, ver, *_ in pks:
        # Get unfixed CVEs for this package
        with Session(engine) as session:
            result = session.exec(text(
                f"SELECT cveid, basescore, baseseverity, attackvector FROM cves "
                f"WHERE pkgname='{currentPkg}' AND state = 'Unfixed' ORDER BY basescore DESC"
            ))
            cves = list(result)

        if len(cves) == 0:
            continue
        # Build table header with id if this package has a link
        if currentPkg in unfixed_links:
            link_id = unfixed_links[currentPkg]
            newTb = f'''
<table class='center' style="width:85%">
<tr>
    <th colspan="4" id="{link_id}">{currentPkg} v{ver}</th>
</tr>
'''
        else:
            newTb = cve_unfixed_table.format(currentPkg, ver)
        output.write(newTb)
        for id, b, s, v in cves:
            item = cve_unfixed_table_entry.format(
                f'<a href="https://nvd.nist.gov/vuln/detail/{id}" target="_blank">{id}</a>', b, s, v
            )
            output.write(f"{item}\n")
        output.write('</table><br><br>\n')

    # Filtered CVEs section
    output.write('<h3 style="text-align:center;">Filtered CVEs</h3>')
    for currentPkg, ver, *_ in pks:
        newTb = cve_filtered_table.format(currentPkg, ver)
        # Get filtered CVEs for this package
        with Session(engine) as session:
            result = session.exec(text(
                f"SELECT cveid, basescore, baseseverity, attackvector, comment FROM cves "
                f"WHERE pkgname='{currentPkg}' AND state = 'Filtered' ORDER BY basescore DESC"
            ))
            cves = list(result)

        if len(cves) == 0:
            continue
        output.write(newTb)
        for id, b, s, v, c in cves:
            item = cve_filtered_table_entry.format(
                f'<a href="https://nvd.nist.gov/vuln/detail/{id}" target="_blank">{id}</a>', b, s, v, c
            )
            output.write(f"{item}\n")
        output.write('</table><br><br>\n')

    output.write(html_tail)

    # Get the HTML content as a string
    html_content = output.getvalue()
    output.close()

    return html_content


if __name__ == '__main__':
    # Test the in-memory HTML report generation

    try:
        html = make_cve_report()
        print(f"✓ Successfully generated report in memory")
        print(f"✓ HTML length: {len(html)} characters")
        print(f"✓ First 500 characters:\n{html[:500]}")
    except Exception as e:
        print(f"✗ Error creating report: {str(e)}")
        import traceback
        traceback.print_exc()
