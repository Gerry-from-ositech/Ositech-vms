# Create a dictionary holding scan statistics
# this dictionary will be perpended into the scanHistory.json file
#
# Could triage new_cves only using following SQL to get just the
# CVEs required.
#
# SELECT *
# FROM cves
# WHERE cveId = ANY(ARRAY['CVE-2022-111','CVE-2023-222', 'CVE-2025-333']);
#

import os
from datetime import datetime
import time
import json
from ..db import get_packages_with_cves, get_project_engine
from .. import projConfig
from pprint import pprint

class ScanStats:

    def __init__(self, scanTime):
        self.data = { "scanTime":scanTime }
        # read list of pkgnames with cves from database

        rows = get_packages_with_cves(engine=get_project_engine())

        self.prevPacks = rows  # rows is already a list of package names
        self.pkgName = None

    def addPkg(self, pkgName, numCves):
        if pkgName not in self.prevPacks:
           pkgName = f"NEW {pkgName}"
        self.pkgName = pkgName
        self.data[self.pkgName] = {'total_cves':numCves}
        self.data[self.pkgName]['newCount'] = 0
        pass

    def addNumOfNew(self, newCount):
        self.data[self.pkgName]['newCount'] =  newCount

    def addUnfixedCve(self, cveId):
        if "unfixed_cves" in self.data[self.pkgName]:
           self.data[self.pkgName]['unfixed_cves'].append(cveId)
        else:
           self.data[self.pkgName]['unfixed_cves'] = [cveId]

    def addDeletedCve(self, cveId):
        if "deleted_cves" in self.data[self.pkgName]:
           self.data[self.pkgName]['deleted_cves'].append(cveId)
        else:
           self.data[self.pkgName]['deleted_cves'] = [cveId]

    def addFilteredCve(self, cveId):
        if "filtered_cves" in self.data[self.pkgName]:
           self.data[self.pkgName]['filtered_cves'].append(cveId)
        else:
           self.data[self.pkgName]['filtered_cves'] = [cveId]

def updateScanHistory(newScanData):
   json_string = json.dumps(newScanData)
   history_file = f"{projConfig.proj_file_path}scan_history.json"
   if os.path.exists(history_file):
      with open(history_file, "r") as f:
        history = json.load(f)
   else:
        history = []

   history.insert(0,newScanData)
   with open(history_file, "w") as f:
        json.dump(history, f)

def clearScanData():
    """
    Prune scan_history.json to keep only the last (most recent) scan.
    The most recent scan is at index 0 (beginning of list).
    If there's only one scan or file doesn't exist, do nothing.
    """
    history_file = f"{projConfig.proj_file_path}scan_history.json"

    # Check if history file exists
    if not os.path.exists(history_file):
        return  # Nothing to clear

    try:
        # Read current history
        with open(history_file, "r") as f:
            history = json.load(f)

        # If there's 1 or fewer entries, nothing to clear
        if len(history) <= 1:
            return

        # Keep only the first entry (most recent scan)
        pruned_history = [history[0]]

        # Write back the pruned history
        with open(history_file, "w") as f:
            json.dump(pruned_history, f, indent=2)

        print(f"[INFO] Scan history pruned: kept 1 entry, removed {len(history) - 1} entries")

    except Exception as e:
        print(f"[ERROR] clearScanData: Failed to prune scan history: {str(e)}")


def formatScanData(all=False):
      ret = "No Scan history!"
      cve_types = ['unfixed_cves','deleted_cves', 'deleted_cves']
      report = []
      

      history_file = f"{projConfig.proj_file_path}scan_history.json"
      if os.path.exists(history_file):
        with open(history_file, "r") as f:
           data = json.load(f)

        for history in data:
            totalPkgs = newPkgs = unfixedCves = filteredCves = deletedCves = 0
            for k, v in history.items():
                 if k == 'scanTime':
                     report.append(f"\nScan Date: {v} { '=' * 30} ")
                 else:
                    totalPkgs += 1
                    #report.append(k)
                    if v['newCount'] != 0:
                        nm = f"  New CVES: {v['newCount']}"
                    else:
                        nm = ''
                    if k.startswith('NEW'):
                        newPkgs += 1
                        report.append(f'{k:<20} Total CVES: {v["total_cves"]} New CVES: {v["total_cves"]}')
                    elif k not in cve_types:
                        report.append(f'{k:<20} Total CVES: {v["total_cves"]} {nm}')
                    if 'unfixed_cves' in v:
                        report.append(f"    Unfixed CVES: {v['unfixed_cves']}")
                        unfixedCves += len(v['unfixed_cves'])

                    if 'filtered_cves' in v:
                        report.append(f"    Filtered CVES: {v['filtered_cves']}")
                        filteredCves += len(v['filtered_cves'])

                    if 'deleted_cves' in v:
                        report.append(f"    Deleted CVES: {v['deleted_cves']}")
                        deletedCves += len(v['deleted_cves'])
            report.append(f"Total Packages: {totalPkgs} New Packages: {newPkgs} Unfixed CVEs: {unfixedCves} Filtered Cves: {filteredCves} Deleted CVEs: {deletedCves}")
            if not all: break

      if report:
          ret = '\n'.join(report)
      else:
          ret = "No scan history found!"
      return ret



