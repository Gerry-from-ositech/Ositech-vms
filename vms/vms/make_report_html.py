# create an HTML file that contains a CVE status report

import os
from datetime import datetime
from sqlalchemy import text
from sqlmodel import Session

# Handle both standalone and package imports
try:
    from .db import select_from_db, get_cves_stats, get_project_engine
except ImportError:
    # Running standalone
    from db import select_from_db, get_cves_stats, get_project_engine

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

stats_html = '''<h3 style="text-align:center;">Report Date: {}  &nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;  Total CVEs {}</h3>
                <h4 style="text-align:center;">{} Last scan on {} </h4>
    <div class="outer-div">
        <div class="inner-div"><p>
            <u><strong>{}</strong></u><br>{}<br>{}<br><br><u><strong>{}</strong></u><br>{}<br>{}</p></div>
        <div class="inner-div"><p>
            <u><strong>{}</strong></u><br>{}<br>{}<br><br><u><strong>{}</strong></u><br>{}<br>{}</p></div>
        <div class="inner-div"><p>
            <u><strong>{}</strong></u><br>{}<br>{}<br><br><u><strong>{}</strong></u><br>{}<br>{}</p></div>            
    </div>
'''

package_html2 = '''<h3 style="text-align:center;">{} Packages, {} with CVEs</h3>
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

#cve_filtered_table_entry = '''<tr><td>{0}</td><td>CVSS: {1}</td><td>Severity: {2}</td><td> Attack Vector: {3}</td><td>{4}</td></tr>
#'''
cve_filtered_table_entry = '''<tr><td width="130">{0}</td><td width="82">CVSS: {1}</td><td width="140">Severity: {2}</td><td width="270"> Attack Vector: {3}</td><td style"word-wrap:break-word;">{4}</td></tr>
'''

html_table_entry = '''<tr><td>{0}</td><td>{1}</td><td>{2}</td><td>{3}</td><td>{4}</td></tr>
'''

def make_html_report(proj_file_path='', engine=None):
    """
    Generate an HTML vulnerability report.

    Args:
        proj_file_path: Project file path for reading scan time and saving report
        engine: Database engine to use (defaults to project_engine)

    Returns:
        Full path to the generated HTML report file
    """
    if engine is None:
        engine = get_project_engine()

    # Read last scan time
    scan_time_file = f'{proj_file_path}current_scan_time' if proj_file_path else 'current_scan_time'
    if os.path.isfile(scan_time_file):
        with open(scan_time_file) as fp:
            last_ts = fp.read().strip()
    else:
        last_ts = 'No Scan!'

    # Get all packages
    pks_result = select_from_db({'table': 'packages', 'cols': 'pkgname, version, licenses, cpe'}, engine=engine)
    pks = [(row['pkgname'], row['version'], row['licenses'], row['cpe']) for row in pks_result]

    # Extract project name from proj_file_path
    # Expected format: "projects/Explorer_II/" or "proj-Explorer_II/"
    if proj_file_path:
        # Remove trailing slash and get the last component
        proj_name = proj_file_path.rstrip('/').split('/')[-1]
        # Remove "proj-" prefix if present
        if proj_name.startswith('proj-'):
            proj_name = proj_name[5:]
    else:
        proj_name = "default"

    # Use the scan timestamp from current_scan_time for the filename
    # Format it for filename (replace spaces and colons)
    if last_ts != 'No Scan!':
        # Format: "2025-11-11_10:29_AM" -> "2025-11-11_10-29_AM"
        timestamp = last_ts.replace(':', '-')
    else:
        # If no scan has been done, use current datetime
        timestamp = datetime.now().strftime("%Y_%m_%d_%I-%M_%p")

    # Write directly to .web/public/projects/{project_name}/reports/
    # Reflex serves files from .web/public/ and only copies from assets/ at startup
    # Writing directly here avoids the need for Reflex to copy files
    web_reports_dir = f".web/public/projects/{proj_name}/reports"
    os.makedirs(web_reports_dir, exist_ok=True)

    # Generate unique filename using scan timestamp
    fileName = f"{web_reports_dir}/vulnReport_{timestamp}.html"

    # Generate report date for display in the HTML report header
    report_date = datetime.now().strftime("%Y_%m_%d_%I:%M_%p")

    with open(fileName, "w") as fp:
        # Write HTML header
        fp.write(package_html1)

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

        fp.write(stats)
        fp.write(package_html2.format(f"{s.numOfPkgs}", f"{s.pkgsWithCves}"))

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
            tbl_entry = html_table_entry.format(p, v, l, unf, filt)
            fp.write(tbl_entry)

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
            tbl_entry = html_table_entry.format(p, v, l, unf, filt)
            fp.write(tbl_entry)

        fp.write('<tr><td colspan="5">&nbsp;&nbsp;&nbsp;* denotes that a package by this name has no CPE name and cannot be scanned for CVEs</td></tr>')
        fp.write('</table><br><br>\n')

        # Unfixed CVEs section
        fp.write('<h3 style="text-align:center;">Unfixed CVEs</h3>')
        for currentPkg, ver, *_ in pks:
            newTb = cve_unfixed_table.format(currentPkg, ver)
            # Get unfixed CVEs for this package
            with Session(engine) as session:
                result = session.exec(text(
                    f"SELECT cveid, basescore, baseseverity, attackvector FROM cves "
                    f"WHERE pkgname='{currentPkg}' AND state = 'Unfixed' ORDER BY basescore DESC"
                ))
                cves = list(result)

            if len(cves) == 0:
                continue
            fp.write(newTb)
            for id, b, s, v in cves:
                item = cve_unfixed_table_entry.format(
                    f'<a href="https://nvd.nist.gov/vuln/detail/{id}" target="_blank">{id}</a>', b, s, v
                )
                fp.write(f"{item}\n")
            fp.write('</table><br><br>\n')

        # Filtered CVEs section
        fp.write('<h3 style="text-align:center;">Filtered CVEs</h3>')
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
            fp.write(newTb)
            for id, b, s, v, c in cves:
                item = cve_filtered_table_entry.format(
                    f'<a href="https://nvd.nist.gov/vuln/detail/{id}" target="_blank">{id}</a>', b, s, v, c
                )
                fp.write(f"{item}\n")
            fp.write('</table><br><br>\n')

        fp.write(html_tail)

    print(f"[DEBUG] Report saved to: {fileName}")

    # Cleanup old reports - keep only the 2 most recent files
    import glob
    report_pattern = f"{web_reports_dir}/vulnReport_*.html"
    all_reports = glob.glob(report_pattern)

    if len(all_reports) > 2:
        # Sort by modification time (newest first)
        all_reports.sort(key=os.path.getmtime, reverse=True)

        # Keep the 2 most recent, delete the rest
        reports_to_delete = all_reports[2:]
        for old_report in reports_to_delete:
            try:
                os.remove(old_report)
                print(f"[DEBUG] Deleted old report: {old_report}")
            except Exception as e:
                print(f"[DEBUG] Failed to delete {old_report}: {e}")

        print(f"[DEBUG] Cleanup complete. Kept {len(all_reports[:2])} most recent reports, deleted {len(reports_to_delete)} old reports")

    return fileName


if __name__ == '__main__':
    # Test the HTML report generation
    # You can override these values for testing
    test_proj_file_path = ''  # Empty string will use current directory

    try:
        fn = make_html_report(proj_file_path=test_proj_file_path)
        print(f"✓ Successfully created report: {fn}")
        print(f"✓ Open the file in a web browser to view the report")
    except Exception as e:
        print(f"✗ Error creating report: {str(e)}")
        import traceback
        traceback.print_exc()
