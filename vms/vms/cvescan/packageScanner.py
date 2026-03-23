# Package Test Scan
import os

#from .triageNonLinux import TriagPackageCves
from .scanUtilities import *  # fetch_cves, getCvssMetrics
#from scanUtilities import *  # fetch_cves, getCvssMetrics


class PackageVulnScanner:

   def __init__(self, pkg_name: str, cpe: str, ver: str, setStatusFunc ):
     self.setStatus = setStatusFunc
     self.cpe = cpe
     self.pkgName = pkg_name
     self.ver = ver
   
   async def ScanPackage(self):
     #if not os.path.exists("nvd_test_response"):
     #   os.makedirs("nvd_test_response")

     self.setStatus(f"Scanning {self.pkgName} Ver:{self.ver} for CVEs...")
     ok, cves, errMsg = await fetch_cves(self.cpe)
     if  not ok: 
         self.setStatus(f"Failed the CVE scan!")   
         self.setStatus(errMsg)
         self.setStatus('failed')
         return False
     #print(f"Got {len(cves)} from NVD")    
     for cve in cves:    
        id = cve['cve']['id']
        metrics = getCvssMetrics(cve['cve']["metrics"])
        if len(metrics) == 1:
             self.setStatus(metrics[0])
             self.setStatus('failed')
             return 0
        else:
            metricVer, baseScore, attackVector, baseSeverity  = metrics
            self.setStatus(f"{id} {baseScore=}, {attackVector=}, {baseSeverity=} ")
     self.setStatus("completed")
     return len(cves)
     
if __name__ == '__main__':
  # openssl,1.1.1q,OpenSSL,cpe:2.3:a:openssl:openssl:1.1.1q:*:*:*:*:*:*:*,0,
  def showStatus(msg):
    print(msg)
    
  scanner = PackageVulnScanner("openssl", "cpe:2.3:a:openssl:openssl:1.1.1q:*:*:*:*:*:*:*","1.1.1q",showStatus)
  numOfCves =  Scanner.scanPackage()
  if numOfCves:
       showStatus(f"{numOfCves} CVEs reported for {scanner.pkgName} Ver, {scanner.ver}")
  
      
