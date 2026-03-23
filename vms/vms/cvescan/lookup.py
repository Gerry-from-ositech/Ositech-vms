import os
import json
from .. import projConfig

# Lazy-load data to avoid issues when proj_file_path is None at import time
TitanLinuxDicks = None
dir_names = None
trie = None

def _load_data():
    """Load linux_components.json data if not already loaded"""
    print(f"_load_data: accessing {projConfig.proj_file_path}linux_components.json")
    global TitanLinuxDicks, dir_names, trie
    if TitanLinuxDicks is None:
        if projConfig.proj_file_path:
            with open(f"{projConfig.proj_file_path}linux_components.json", encoding='utf-8') as fp:
                data = fp.read()
            TitanLinuxDicks = json.loads(data)
            dir_names = list(TitanLinuxDicks.keys())
            dir_names.sort()
            trie = build_trie(dir_names)
        else:
            # If proj_file_path not set, use empty data
            TitanLinuxDicks = {}
            dir_names = []
            trie = build_trie([])

# Define a node in the prefix tree (trie)
class TrieNode:
    def __init__(self):
        self.children = {}  # Dictionary to hold child nodes
        self.is_end = False  # Marks the end of a valid path

# Function to build a trie from a list of directory paths
def build_trie(paths):
    root = TrieNode()
    for path in paths:
        node = root
        parts = path.split("/")  # Split the path into parts
        for part in parts:
            if part not in node.children:
                node.children[part] = TrieNode()  # Create new node if it doesn't exist
            node = node.children[part]  # Move to the next node
        node.is_end = True  # Mark the end of a valid path
    return root

# Function to validate a dir path against the trie
def validate_path(dir_path):
    _load_data()  # Ensure data is loaded
    node = trie
    parts = dir_path.split("/")  # Break down the path into parts
    current_path = []  # Keeps track of the traversed path
    for i, part in enumerate(parts):
        if part in node.children:
            node = node.children[part]  # Move down the trie
            current_path.append(part)
        else:
            # Return the valid path up to the point of failure, including the invalid part
            return "/".join(current_path + [part])
    # If fully matched, check if it's a complete valid path
    return "" if node.is_end else "/".join(current_path)

def lookupLinuxComponent(name):  # name is expected to be a full path name dirRoot/otherDir/lastDir/file.c
     ''' return '' if name is in the code base and CVE should stay as Unfixed
         return "componentDir" if name is not in the codebase and CVE can be filterefd asN/A
     '''
     _load_data()  # Ensure data is loaded
     DEBUG = False
     foundIn = []
     if DEBUG: print(f"In lookupLinuxComponent with name = {name}")
     full_name = name.strip()

     #split path and name then look for name, if dirs found check them for path
     path, filename = os.path.split(full_name)
     if path not in dir_names:  #TitanLinuxDicks:
        return validate_path(path)

     if filename in TitanLinuxDicks[path]:
         return ''
     return full_name


