import time
import sys

from . import nvdRespCves

class TriagePackageCves:
   def __init__(self):
      self.pkgName = ''
      
   def setFile(self, pkgName, file):
         self.cves = nvdRespCves.NvdRespCves(file)
         self.pkgName = pkgName
         
   def getPatchUrl(self,id):
     if self.cves.loadCve(id):
        return self.cves.patch_url
     else:
        return ''

   def getUpdateVersion(self):
     return self.cves.updatePkgVersion
