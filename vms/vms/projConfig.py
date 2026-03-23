import os

# Get the Reflex root directory (parent of vms package directory)
# /home/gerry/vms/vms -> /home/gerry/vms
_vms_package_dir = os.path.dirname(os.path.abspath(__file__))
_reflex_root = os.path.dirname(_vms_package_dir)

# Default project file path (set during user registration)
# Format: /home/gerry/vms/projects/Test1/
proj_file_path = os.path.join(_reflex_root, "projects", "Test1") + "/"
