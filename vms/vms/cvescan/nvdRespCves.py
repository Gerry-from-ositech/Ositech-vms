# NvdRespCves
import os
import sys
import json
import textwrap
import re
import logging
from string import ascii_lowercase
from pprint import pprint

from ..db import getPackageDataAsDict
from . import checkPkgUpdateVersion as checkUpdate

logger = logging.getLogger(__name__)

commit_pattern = re.compile(
    r"(?:commit(?:/|/\?id=)|/c/)([a-f0-9]{7,40})", re.IGNORECASE
)


def checkVer(ver):
    # NVD version strings may use Debian-style 'upstream-revision' format (e.g. 5.15.1-3).
    # Strip the Debian revision suffix (hyphen and everything after) so the hyphen
    # doesn't end up inside a version segment, which would break int() conversion.
    ver = ver.split('-')[0]
    # Split the version string into major, minor, and patch components
    v1 = [int(i) for i in ver.split('.') if i]
    if len(v1) < 3:
        v1.append(0)
    # Compare major, minor, and patch components
    for i in range(3):
        if v1[i] > pkgVer[i]:
            return IS_NEWER   # False # f"{myVer} is more recent than {ver}"
        elif v1[i] < pkgVer[i]:
            return IS_OLDER  # True # f"{ver} is more recent than {myVer}"

    return IS_SAME  # False # f"{myVer} and {ver} are the same version"

def verInRange(start, end):
    #vs = [int(i) for i in start.split('.') ]
    #ve = [int(i) for i in end.split('.') ]
    #while  len(vs) < 3:
    #    vs.append(0)
    #while  len(ve) < 3:
    #    ve.append(0)
    #
    try:
       if checkVer(start)  in [IS_OLDER, IS_SAME] :
           if checkVer(end) == IS_NEWER:
                return True
       return False
    except:  return False

def getPatchUrlForNonLinux(cve):
     ret = ''
     refs = cve.get("references", [])
     if refs:
       for ref in refs:
           t = ref.get('tags','')
           if t and 'Patch' in t:
              ret = ref.get("url", "")
              match = commit_pattern.search(ret)
              if not match:
                 ret = ''
                 continue
              break
     return ret


class NvdRespCves:

   def __init__(self, respFile, cve_id = None):
        global pkgVer
        pkg_dict = getPackageDataAsDict()
        self.pkgName = os.path.basename(respFile)[:-5]
        with open(respFile, encoding='utf-8') as fp:
          data = fp.read()
        self.updatePkgVersion = ''
        # load json resp file into python dict
        self.cves = json.loads(data)

pkgVer = []

# the version range checking need more work to account for variations
# such as characters 1.2.12d 1.2.12rc10 1.2.12.xxxx , etc
IS_OLDER = 0
IS_NEWER = 1
IS_SAME = 2

def find_patch_url(cve):
       #pprint(cve)
       r = cve['references']
       # get patch reference
       check_substring_list = ["commit/?id=","commit/","/stable/c/"]
       patch_url = ''
       for d in r:
         if 'tags' in d and 'Patch' in d['tags']:
             #look for these  patch links
             #https://git.kernel.org/pub/scm/linux/kernel/git/wireless/wireless.git/commit/?id=aebe9f4639b13a1f4e9a6b42cdd2e38c617b442d
             #look for                                                        ...../commit/?id=.............
             #https://git.kernel.org/stable/c/1547183852dcdfcc25878db7dd3620509217b0cd
             #         ............/stable/c/............
             for subs in check_substring_list:
               if subs in d['url']:
                   patch_url = d['url']
                   break
             if patch_url: break

       return patch_url

def extract_patch_metadata(patch_text):
    lines = patch_text.splitlines()

    # Get commit message from Subject
    message = next(
        (line.replace("Subject: [PATCH] ", "").strip()
         for line in lines if line.startswith("Subject: ")),
        "Unknown"
    )

    # Extract affected file paths
    files = re.findall(r"^diff --git a/(.+?) b/", patch_text, flags=re.MULTILINE)

    # Subsystem tags
    subsystems = set()
    for f in files:
        if f.startswith("net/"):
            subsystems.add("Networking")
        elif "bpf" in f:
            subsystems.add("Networking (eBPF)")
        elif f.startswith("fs/") or "vfs" in f:
            subsystems.add("File System")
        elif f.startswith("drivers/usb"):
            subsystems.add("Device Drivers (USB)")
        elif f.startswith("drivers/"):
            subsystems.add("Device Drivers")
        elif f.startswith("sound/"):
            subsystems.add("Sound")

    return {
        "message": message,
        "affected_files": sorted(set(files)),
        "subsystems": sorted(subsystems)
    }


def checkVer(ver):
    # NVD version strings may use Debian-style 'upstream-revision' format (e.g. 5.15.1-3).
    # Strip the Debian revision suffix (hyphen and everything after) so the hyphen
    # doesn't end up inside a version segment, which would break int() conversion.
    ver = ver.split('-')[0]
    # Split the version string into major, minor, and patch components
    v1 = [int(i) for i in ver.split('.') if i]
    if len(v1) < 3:
        v1.append(0)
    # Compare major, minor, and patch components
    for i in range(3):
        if v1[i] > pkgVer[i]:
            return IS_NEWER   # False # f"{myVer} is more recent than {ver}"
        elif v1[i] < pkgVer[i]:
            return IS_OLDER  # True # f"{ver} is more recent than {myVer}"

    return IS_SAME  # False # f"{myVer} and {ver} are the same version"

def verInRange(start, end):
    #vs = [int(i) for i in start.split('.') ]
    #ve = [int(i) for i in end.split('.') ]
    #while  len(vs) < 3:
    #    vs.append(0)
    #while  len(ve) < 3:
    #    ve.append(0)
    #
    try:
       if checkVer(start)  in [IS_OLDER, IS_SAME] :
           if checkVer(end) == IS_NEWER:
                return True
       return False
    except:  return False

def getPatchUrlForNonLinux(cve):
     ret = ''
     refs = cve.get("references", [])
     if refs:
       for ref in refs:
           t = ref.get('tags','')
           if t and 'Patch' in t:
              ret = ref.get("url", "")
              match = commit_pattern.search(ret)
              if not match:
                 ret = ''
                 continue
              break
     return ret


class NvdRespCves:

   def __init__(self, respFile, cve_id = None):
        global pkgVer
        pkg_dict = getPackageDataAsDict()
        self.pkgName = os.path.basename(respFile)[:-5]
        with open(respFile, encoding='utf-8') as fp:
          data = fp.read()
        self.updatePkgVersion = ''
        # load json resp file into python dict
        self.cves = json.loads(data)
        self.cveList = [c['cve']['id']  for c in self.cves]
        self.cveIndex = -1
        self.pkgVersion = pkg_dict[self.pkgName]['version']

        self.cpe = pkg_dict[self.pkgName]['cpe']
        if 'linux_kernel' in  self.cpe:
           i = self.cpe.find('kernel')
           self.cpe = self.cpe[:i+6]
           self.pkgVersion = pkg_dict[self.pkgName]['version'][:6]
           
        # Installed package versions often use Debian-style 'upstream-revision' format
        # (e.g. 5.15.1-3 where '-3' is the Debian packaging revision, not part of upstream).
        # Strip the revision suffix first so the hyphen doesn't land inside a version
        # segment and break int() conversion (e.g. '1-3' is not a valid integer).
        v = self.pkgVersion.split('-')[0]
        # Remove any remaining non-numeric, non-dot characters (e.g. pre-release tags like '5.10rc2').
        v = ''.join(char for char in v if char.isdigit() or char == '.')
        pkgVer = [int(i) for i in v.split('.') if i]
        self.cve = None
        if cve_id:
           self.loadCve(cve_id)



   def loadCve( self, id, Display = False):
       try:
          self.cveIndex = self.cveList.index(id)
       except:
          logger.warning(f"Failed to find cve {id}")
          return False
       self.cve = self.cves[self.cveIndex]['cve']
       self.patch_url  = ''
       if self.pkgName != "linux":
           self.patch_url = getPatchUrlForNonLinux(self.cve)
           self.updatePkgVersion = checkUpdate.analyze_cve_configurations(self.cve['configurations'], self.cpe, self.pkgVersion)
           return True
         
       self.desc = self.cve['descriptions'][0]['value'].replace('\n',' ')
       #t =  '\n'.join(textwrap.wrap(self.desc, width=100))
       #self.desc = t

       #if len(self.desc) > 100 and self.desc.find('\n') == -1:
       #    t =  '\n'.join(textwrap.wrap(self.desc, width=100))
       #    self.desc = t
       evalImpact = ''

       if "evaluatorImpact" in self.cves:
          evalImpact =  self.cve['evaluatorImpact']
       #vendorComments = ''
       #if "vendorComments" in self.cves:
       #   venorComments = self.cve['vendorComments'][0]['value']


       if Display:
           #pprint(self.cve)
           os.system('clear')
           print(f"\nCVE: {id} Description:\n{self.desc}")
           if evalImpact:
              print(f"\nEvaluator Impact:\n{evalImpact}")

       self.commit_id = ''
       self.patch_url = ''
       refs = self.cve.get("references", [])
       if refs: 
          self.extract_commit_from_refs(refs)

       #if self.patch_url and 'changelog' in self.patch_url.lower():
       #   print(f"PATCH is changelog: {self.patch_url}")
       #   self.patch_url = ''
       
       self.updatePkgVersion = checkUpdate.analyze_cve_configurations(self.cve['configurations'], self.cpe, self.pkgVersion)

       '''
       conf = self.cve['configurations']
       for n in conf:
          done = False
          for d in n['nodes']: # d['operator'] d['negate'] d['cpeMatch']
              if 'cpeMatch' in d:
                   for i in d['cpeMatch']:  # i['vulnerable'] == True
                      if i['criteria'].startswith("cpe:2.3:o:linux:linux_kernel") and i['vulnerable'] and 'versionEndExcluding' in i:

                         if  'versionStartIncluding' not in i:
                            self.updatePkgVersion = i['versionEndExcluding']
                         else:
                            #print(f"Start {i['versionStartIncluding']} End Excluding: {i['versionEndExcluding']}")
                            if verInRange(i['versionStartIncluding'],  i['versionEndExcluding']):
                                  self.updatePkgVersion = i['versionEndExcluding']
          if self.updatePkgVersion: break
       '''   
       return True

   def extract_commit_from_refs(self, refs):

       self.patch_url = ''
       for ref in refs:
           tags = ref.get('tags',"")
           #print(tags)
           if tags and 'Patch' in tags:
              self.patch_url = ref.get("url", "")
              match = commit_pattern.search(self.patch_url)
              if match:
                  #print(f" Commit id found: {match.group(1)}")
                  self.commit_id = match.group(1)
                  return self.commit_id
              self.commit_id = ''
              self.patch_url = ''
       return ""


