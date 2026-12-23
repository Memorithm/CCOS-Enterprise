#!/usr/bin/env python3
"""Print the licences of every external crate linked into one workspace package.

Usage: scripts/third-party-notices.py PACKAGE

A binary archive must carry these texts. A crate that declares a licence but
ships no licence file is listed with its declaration, so nothing is hidden.
"""

import json
import pathlib
import re
import subprocess
import sys

LICENCE_FILE = re.compile(r"^(licen[cs]e|copying|copyright|notice|unlicense)", re.IGNORECASE)


def linked_packages(metadata, package):
    """Packages reachable through normal dependencies, workspace members excluded."""
    nodes = {node["id"]: node for node in metadata["resolve"]["nodes"]}
    packages = {entry["id"]: entry for entry in metadata["packages"]}
    members = set(metadata["workspace_members"])
    start = [key for key in members if packages[key]["name"] == package]
    if len(start) != 1:
        raise SystemExit(f"{package!r} is not one workspace package")
    seen, queue = set(start), list(start)
    while queue:
        for dependency in nodes[queue.pop()]["deps"]:
            linked = any(kind["kind"] is None for kind in dependency["dep_kinds"])
            if linked and dependency["pkg"] not in seen:
                seen.add(dependency["pkg"])
                queue.append(dependency["pkg"])
    external = [packages[key] for key in seen - members]
    return sorted(external, key=lambda entry: (entry["name"], entry["version"]))


def licence_texts(entry):
    directory = pathlib.Path(entry["manifest_path"]).parent
    paths = [path for path in directory.iterdir() if path.is_file() and LICENCE_FILE.match(path.name)]
    # Crates taken from a git workspace usually keep the licence at its root.
    if not paths and (entry["source"] or "").startswith("git+"):
        for parent in directory.parents:
            paths = [p for p in parent.iterdir() if p.is_file() and LICENCE_FILE.match(p.name)]
            if paths or (parent / ".git").exists() or (parent / ".cargo-ok").exists():
                break
    return [(path.name, path.read_text(encoding="utf-8", errors="replace")) for path in sorted(paths)]


def main():
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    target = next(
        line.removeprefix("host: ")
        for line in subprocess.check_output(["rustc", "-vV"], text=True).splitlines()
        if line.startswith("host: ")
    )
    command = ["cargo", "metadata", "--locked", "--format-version", "1", "--filter-platform", target]
    metadata = json.loads(subprocess.check_output(command))
    print("Third-party software linked into this distribution")
    for entry in linked_packages(metadata, sys.argv[1]):
        print("\n" + "=" * 78)
        print(f"{entry['name']} {entry['version']}")
        print(f"Declared licence: {entry['license'] or entry['license_file'] or 'none declared'}")
        print(f"Source: {entry['source']}")
        texts = licence_texts(entry)
        if not texts:
            print("(no licence file in the published crate)")
        for name, text in texts:
            print(f"\n--- {name} ---\n{text.strip()}")


if __name__ == "__main__":
    main()
