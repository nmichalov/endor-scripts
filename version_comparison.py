import json
from packaging import version
from packaging.specifiers import SpecifierSet

def load_dependencies(file_path):
    with open(file_path) as f:
        data = json.load(f)
    deps = data.get("spec", {}).get("unresolved_dependencies", [])
    return {(d["group"], d["artifact"]): d["version"] for d in deps}

def is_version_allowed(parent_version_spec, child_version):
    try:
        if any(char in parent_version_spec for char in "<>=*"):
            spec = SpecifierSet(parent_version_spec)
            return version.parse(child_version) in spec
        else:
            return version.parse(child_version) == version.parse(parent_version_spec)
    except Exception as e:
        print(f"Error parsing versions: {parent_version_spec} vs {child_version}: {e}")
        return False

def compare_dependency_versions(parent_file, child_file):
    parent_deps = load_dependencies(parent_file)
    child_deps = load_dependencies(child_file)

    mismatches = []

    for key, child_ver in child_deps.items():
        if key in parent_deps:
            parent_ver = parent_deps[key]
            if not is_version_allowed(parent_ver, child_ver):
                mismatches.append({
                    "group": key[0],
                    "artifact": key[1],
                    "parent_version": parent_ver,
                    "child_version": child_ver,
                })

    return mismatches

# Example usage
if __name__ == "__main__":
    parent_json = "endorctl_parent.json"
    child_json = "endorctl_child.json"

    mismatches = compare_dependency_versions(parent_json, child_json)

    if mismatches:
        print("Found mismatches:")
        for m in mismatches:
            print(f"{m['group']}:{m['artifact']} - Parent: {m['parent_version']} / Child: {m['child_version']}")
    else:
        print("All dependency versions in the child are within allowed ranges.")
