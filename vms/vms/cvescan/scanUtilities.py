# Scan utilities
import os
import httpx

# Set the httpx level to WARNING to suppress INFO and DEBUG messages
import logging
httpx_logger = logging.getLogger("httpx")
httpx_logger.setLevel(logging.WARNING)


# NVD API url
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# Check environment variable for API key
API_KEY = os.getenv("NVD_API_KEY")
# if no environment variable, use default
if not API_KEY:
   API_KEY = "55b39d61-d24f-4845-8175-3e6509691bb9"
   

def getCvssMetrics(metrics):
    ''' Account for different versions of cvssMetrics that may occure
        in the same CVE metadata
    '''
    metricVer = baseScore = attackVector = baseSeverity = ''
    if 'cvssMetricV40' in metrics:
        metricVer = "V4.0"
        baseScore = metrics["cvssMetricV40"][0]['cvssData']['baseScore']
        attackVector = metrics["cvssMetricV40"][0]['cvssData']['attackVector']
        baseSeverity = metrics["cvssMetricV40"][0]['cvssData']['baseSeverity']
    elif 'cvssMetricV31' in metrics:
        metricVer = "V3.1"
        baseScore = metrics["cvssMetricV31"][0]['cvssData']['baseScore']
        attackVector = metrics["cvssMetricV31"][0]['cvssData']['attackVector']
        baseSeverity = metrics["cvssMetricV31"][0]['cvssData']['baseSeverity']
    elif 'cvssMetricV30' in metrics:
        metricVer = "V3.0"
        baseScore =    metrics["cvssMetricV30"][0]['cvssData']['baseScore']
        attackVector = metrics["cvssMetricV30"][0]['cvssData']['attackVector']
        baseSeverity = metrics["cvssMetricV30"][0]['cvssData']['baseSeverity']
    elif 'cvssMetricV2' in metrics:
        metricVer = "V2.0"
        baseScore =    metrics["cvssMetricV2"][0]['cvssData']['baseScore']
        attackVector = metrics["cvssMetricV2"][0]['cvssData']['accessVector']
        baseSeverity = metrics["cvssMetricV2"][0]['baseSeverity']
    else:
        return ("Unsupported cvss Metric Version!",)
    return (metricVer, baseScore, attackVector, baseSeverity)

"""
def fetch_cves(cpe_name, results_per_page=1000):
    ''' scan NVD for package CVEs using pagination
        Queries the NVD API for CVEs for the given CPE ID.  see https://nvd.nist.gov/developers/vulnerabilities

        When filtering by cpeName the part, vendor, product, and version components are required to contain values other than "*".
        CVE that have an exact CPE Match Criteria get included in the response.

        CPE Match Criteria comes in two forms: CPE Match Strings and CPE Match String Ranges.
        Both are abstract concepts that are then correlated to CPE URIs in the Official CPE Dictionary.
        Unlike a CPE Name, match strings and match string ranges do not require a value in the part, vendor, product, or version components.
        The CVE API returns CPE Match Criteria within the configurations object.
    '''
    start_index = 0
    all_cves = []
    error_msg = ''
    ret = True
    while True:
        headers = {
            'apiKey': API_KEY
        }
        params = {
            "resultsPerPage": results_per_page,
            "startIndex": start_index,
            'noRejected':'',
            'isVulnerable':'',       # only get CVEs that are considered Vulnerable
            "cpeName": cpe_name

        }
        response = requests.get( NVD_API_URL, headers=headers, params=params)

        if response.status_code == 200:
              #print(f"response.history = {response.history}")
              data = response.json()
              if "vulnerabilities" in data:
                  all_cves.extend(data["vulnerabilities"])
              else:
                  break

              if len(data["vulnerabilities"]) < results_per_page:
                  break
              start_index += results_per_page

        elif response.status_code == 503:
             #print(f"Error fetching CVE data for CPE ID: {cpe_name}, Status Code: {response.status_code} Service Unavailable")
             error_msg  = f"Error fetching CVE data for CPE ID: {cpe_name}, Status Code: {response.status_code} Service Unavailable"
             ret = False
             break

        else:
            error_msg = f"Error fetching CVE data for CPE ID: {cpe_name}, Status Code: {response.status_code}"
            ret = False
            break
    return (ret, all_cves, error_msg)
"""

async def fetch_cves(cpe_name, results_per_page=1000):
    """
        Scan NVD for package CVEs using pagination (async httpx).
        scan NVD for package CVEs using pagination
        Queries the NVD API for CVEs for the given CPE ID.  see https://nvd.nist.gov/developers/vulnerabilities

        When filtering by cpeName the part, vendor, product, and version components are required to contain values other than "*".
        CVE that have an exact CPE Match Criteria get included in the response.

        CPE Match Criteria comes in two forms: CPE Match Strings and CPE Match String Ranges.
        Both are abstract concepts that are then correlated to CPE URIs in the Official CPE Dictionary.
        Unlike a CPE Name, match strings and match string ranges do not require a value in the part, vendor, product, or version components.
        The CVE API returns CPE Match Criteria within the configurations object.
    """
    
    start_index = 0
    all_cves = []
    error_msg = ""
    ret = True

    headers = {"apiKey": API_KEY}

    async with httpx.AsyncClient(timeout=30.0) as client:
        while True:
            params = {
                "resultsPerPage": results_per_page,
                "startIndex": start_index,
                "noRejected": "",
                "isVulnerable": "",  # only get CVEs that are considered Vulnerable
                "cpeName": cpe_name,
            }

            try:
                response = await client.get(NVD_API_URL, headers=headers, params=params)
            except httpx.RequestError as e:
                error_msg = f"Request error while fetching CVE data: {e}"
                ret = False
                break

            if response.status_code == 200:
                data = response.json()
                if "vulnerabilities" in data:
                    all_cves.extend(data["vulnerabilities"])
                else:
                    break

                # If fewer results than requested, we've reached the last page
                if len(data["vulnerabilities"]) < results_per_page:
                    break

                start_index += results_per_page

            elif response.status_code == 503:
                error_msg = (
                    f"Error fetching CVE data for CPE ID: {cpe_name}, "
                    f"Status Code: {response.status_code} Service Unavailable"
                )
                ret = False
                break

            else:
                error_msg = (
                    f"Error fetching CVE data for CPE ID: {cpe_name}, "
                    f"Status Code: {response.status_code}"
                )
                ret = False
                break

    return ret, all_cves, error_msg


