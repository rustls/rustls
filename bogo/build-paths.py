import json
import os
import sys

aws_lc_target = sys.argv[1]
shim = None
aws_lc_packages = []
link_paths = {}
for line in sys.stdin:
    # Compiler tools can write their own output alongside Cargo's JSON.
    try:
        event = json.loads(line) if line.lstrip().startswith("{") else {}
    except (ValueError, RecursionError):
        event = {}

    reason = event.get("reason")
    package_id = event.get("package_id")
    if reason == "compiler-artifact" and isinstance(package_id, str):
        target = event.get("target")
        name = target.get("name") if isinstance(target, dict) else None
        executable = event.get("executable")
        if (
            isinstance(name, str)
            and "executable" in event
            and (executable is None or isinstance(executable, str))
        ):
            if name == "bogo" and executable:
                shim = executable
            elif name == aws_lc_target:
                aws_lc_packages.append(package_id)
            continue
    elif reason == "build-script-executed" and isinstance(package_id, str):
        paths = event.get("linked_paths")
        if isinstance(paths, list) and all(isinstance(path, str) for path in paths):
            link_paths[package_id] = paths
            continue
    elif reason == "compiler-message" and isinstance(event.get("message"), dict):
        continue
    elif reason == "build-finished" and isinstance(event.get("success"), bool):
        continue
    sys.stderr.write(line)

# Cargo resolves relative linker paths from the workspace root.
workspace = os.path.dirname(os.getcwd())
library_dirs = []
for package in aws_lc_packages:
    for path in link_paths.get(package, ()):
        if path.startswith(("native=", "all=")):
            path = path.split("=", 1)[1]
        elif "=" in path and not path.startswith("/"):
            continue
        if path:
            library_dirs.append(os.path.join(workspace, path))
if not shim or not library_dirs:
    sys.exit("Cargo did not report the BoGo shim and AWS-LC library search path")

print(shim)
print(":".join(dict.fromkeys(library_dirs)))
