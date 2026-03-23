import json
import sys
from pprint import pprint

try:
  fn = sys.argv[1]

  with open(fn,'r') as fp:
     data = json.load(fp)
  pprint(data)  
except:
  print("Failed to find a *.json file, specify a *.json file on command line.\nExamples:\n\tprettyJson.py yourFile.json\n\tprettyJson.py yourFile.json | more\n\tprettyJson.py yourFile.json > yourFile.txt" )
