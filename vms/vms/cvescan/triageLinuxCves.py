import re
import httpx
import time
import sys
import string
import logging
import asyncio
from string import ascii_lowercase

from . import nvdRespCves
from .lookup import lookupLinuxComponent
from .. import projConfig


logger = logging.getLogger(__name__)

dryRun = False

GITHUB_REPO = "torvalds/linux"
PATCH_URL_TEMPLATE = f"https://github.com/{GITHUB_REPO}/commit/{{}}.patch"
#API_KEY = "55b39d61-d24f-4845-8175-3e6509691bb9"
HEADERS = {
    "User-Agent": "CVECommitFetcher/1.0"
}

# Rate limiting configuration
# GitHub allows ~10 requests/second, but being conservative with 5 req/sec
MIN_REQUEST_INTERVAL = 0.2  # 200ms between requests = max 5 requests/second

# Retry configuration
MAX_RETRIES = 3
INITIAL_RETRY_DELAY = 1.0  # Start with 1 second
MAX_RETRY_DELAY = 10.0  # Cap at 10 seconds

commit_pattern = re.compile(
           r"(?:commit(?:/|\?id=)|/c/)([a-f0-9]{7,40})", re.IGNORECASE
       )

def searchTextForFileName(inText):
     ''' reg exp miss to many edge cases when looking for file paths
         so use this instead

         Returns '' if no filepath found in the text
     '''
     t = inText.replace('\n',' ')
     text = t.strip()
     path_flag = False
     i = text.find('.c')
     if i == -1:
        i = text.find('.h')
     if i != -1:
          #if text[i+2] != ' ': return ''
          send = i+2
          while text[i] != ' ':
              if text[i] == '/': path_flag = True
              i -= 1
              if not i: break
          if i: i += 1
          if path_flag:
             if text[i] == '/':
                 i += 1
             data =   text[i: i + send-i]
             if data.startswith('include/'): return ''
             if data.startswith('samples/'): return ''
             if data.startswith('var/'): return ''
             if data.startswith('linux'): return ''
             if "https:" in data: return ''
             if ".." in data: return ''
             if "include/linux" in data: return ''
             if data[0] not in ascii_lowercase: return ''
             if data.startswith('linux/'): return data[6:]
             return data.strip()
     return ''


def search_for_files(desc):
    ffound = searchTextForFileName(desc)
    if ffound:
       compPath = lookupLinuxComponent(ffound)
       if compPath:
          return compPath
       else:
          #log(f"{id},  Unfixed, FilePath {ffound} found -- CVE may be applicable, patch url: {patch_url}")
          return ''
    else:
       return ''


class TriageLinux:
   def __init__(self):
      print(f"TriageLinux:  accessing {projConfig.proj_file_path}nvd_response/linux.json")
      self.cves = nvdRespCves.NvdRespCves(f'{projConfig.proj_file_path}nvd_response/linux.json')
      self.patch_url = ''
      self.last_request_time = 0  # Track last request time for rate limiting


   async def triage(self, id):
       '''
        return ''   - no file match with our code base - keep as unfixed
        
        Warning: often get timeout failures probably because of rate limiting.
        May have to reduce Requests per second to 5 - 10 
        How to do this for httpx
       '''

       self.cves.loadCve( id, False)
       self.patch_url = ''
       # check for  component file names in the cve description
       msg = search_for_files(self.cves.desc)

       if msg:
          return msg
       elif self.cves.commit_id: # if we have a commit_id for a patch
          self.patch_url = PATCH_URL_TEMPLATE.format(self.cves.commit_id)
          print(f"Have patch_url = {self.patch_url} make request")

          # Retry loop with exponential backoff
          for retry_attempt in range(MAX_RETRIES):
              try:
                  # Rate limiting: ensure minimum time between requests
                  current_time = time.time()
                  time_since_last_request = current_time - self.last_request_time
                  if time_since_last_request < MIN_REQUEST_INTERVAL:
                      sleep_time = MIN_REQUEST_INTERVAL - time_since_last_request
                      await asyncio.sleep(sleep_time)

                  self.last_request_time = time.time()

                  async with httpx.AsyncClient(timeout=20.0) as client:
                      r = await client.get(self.patch_url, headers=HEADERS)
                      r.raise_for_status()
                      patch_text = r.text

                  # Success - process the response
                  meta = nvdRespCves.extract_patch_metadata(patch_text)
                  results = {
                      #"commit_id": commit_hash,
                      #"patch_url": patch_url,
                      #"message": meta["message"],
                      "affected_files": meta["affected_files"],
                      # "subsystems": meta["subsystems"]
                  }

                  # do linux component lookup
                  # look for first file that has a .h or .c extension
                  for fn in results['affected_files']:
                     if fn.startswith('include/'): continue
                     elif fn.endswith('.c') or fn.endswith('.h'):
                        break
                  else: # could not find a valid file pathname
                     # no valid file in patch info, keep as Unfixed for further investigation
                     #print(f"KEEP as Unfixed, No valid file in {results['affected_files']}")
                     return ''

                  if not fn.startswith('include/'):
                     msg = lookupLinuxComponent(fn)
                     return msg
                  else:
                      return ''

              except (httpx.TimeoutException, httpx.HTTPStatusError) as e:
                  # Handle rate limiting and timeout errors with exponential backoff
                  is_last_retry = (retry_attempt == MAX_RETRIES - 1)

                  if isinstance(e, httpx.HTTPStatusError) and e.response.status_code == 429:
                      # Rate limit hit
                      logger.warning(f"Rate limit hit for {self.patch_url}, attempt {retry_attempt + 1}/{MAX_RETRIES}")
                  else:
                      logger.warning(f"Request failed for {self.patch_url}: {e}, attempt {retry_attempt + 1}/{MAX_RETRIES}")

                  if not is_last_retry:
                      # Exponential backoff: 1s, 2s, 4s, etc. (capped at MAX_RETRY_DELAY)
                      retry_delay = min(INITIAL_RETRY_DELAY * (2 ** retry_attempt), MAX_RETRY_DELAY)
                      logger.info(f"Retrying in {retry_delay}s...")
                      await asyncio.sleep(retry_delay)
                  else:
                      # Final retry failed
                      logger.error(f"All retries exhausted for {self.patch_url}: {e}")
                      return ''

              except Exception as e:
                  # Other exceptions - don't retry
                  print("Exception on request to patch url!")
                  logger.error(f"Failed: {e}")
                  results = {
                      #"commit_id": commit_hash,
                      "patch_url": self.patch_url,
                      "message": f"Error: {e}",
                      "affected_files": [],
                      "subsystems": []
                  }
                  return ''
                  #raise
       else:
          print("No Description data or patch info. KEEP as Unfixed!")
          return ''

