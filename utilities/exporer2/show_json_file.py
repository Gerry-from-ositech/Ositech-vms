# load json file into python dict and print out
import os
import sys
import json

if len(sys.argv) !=  2:
    sys.exit('Missing json file argument!')

with open(sys.argv[1], encoding='utf-8') as fp:
  data = fp.read()


# load json file into python dict
parsed = json.loads(data)
print(json.dumps(parsed, indent=4))
