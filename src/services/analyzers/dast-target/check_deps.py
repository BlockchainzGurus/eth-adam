"""Compares the dependencies declared by a repository with the packages of this image.

Reads requirements.txt (with -r) and pyproject.toml, never runs code of the repository. Prints one JSON object.
"""
import json
import os
import re
import sys
import tomllib
from importlib import metadata

from pip._vendor.packaging.requirements import InvalidRequirement, Requirement
from pip._vendor.packaging.utils import canonicalize_name

MAX_FILE = 1 << 20
MAX_INCLUDES = 20

installed = {canonicalize_name(d.metadata["Name"]): d.version for d in metadata.distributions()}
missing, invalid, warnings = [], [], []


def note(target, text):
    text = re.sub(r"//[^/\s]*@", "//***@", text)[:120]  # credentials in a URL
    if text not in target and len(target) < 100:
        target.append(text)


def check(line):
    try:
        req = Requirement(line)
        if req.marker and not req.marker.evaluate({"extra": ""}):
            return
    except Exception:  # InvalidRequirement, or a marker that cannot be evaluated
        note(invalid, line)
        return
    version = installed.get(canonicalize_name(req.name))
    if version is None:
        note(missing, req.name)
        return
    if req.url:
        note(warnings, f"{req.name}: declared from a URL, tested with {version}")
    elif not req.specifier.contains(version, prereleases=True):
        note(warnings, f"{req.name}: declared {req.specifier}, tested with {version}")
    if req.extras:
        note(warnings, f"{req.name}: extras {','.join(sorted(req.extras))} not checked")


def read(path):
    with open(path, "rb") as f:
        data = f.read(MAX_FILE + 1)
    if len(data) > MAX_FILE:
        raise ValueError("file too large")
    return data.decode("utf-8-sig")


def requirements(root, rel, seen):
    path = os.path.normpath(os.path.join(root, rel))
    if path in seen:
        return
    if not path.startswith(root + os.sep) or len(seen) >= MAX_INCLUDES:
        note(invalid, rel)
        return
    seen.add(path)
    try:
        text = read(path)
    except (OSError, ValueError):
        note(invalid, rel)
        return
    for line in text.replace("\\\r\n", " ").replace("\\\n", " ").splitlines():
        line = line.split(" #")[0].strip()
        if not line or line.startswith("#"):
            continue
        for option in ("--requirement", "-r"):
            if line.startswith(option):
                name = line[len(option):].lstrip("= ").strip()
                requirements(root, os.path.join(os.path.dirname(rel), name), seen)
                break
        else:
            if line in (".", "-e .", "--editable ."):
                note(warnings, "the project itself is not installed as a package")
            elif line.startswith(("-e", "--editable")):
                note(invalid, line)
            elif not line.startswith("-"):  # constraints and index options install nothing
                check(line.split(" --")[0].strip())


def pyproject(root):
    try:
        data = tomllib.loads(read(os.path.join(root, "pyproject.toml")))
        for line in data.get("project", {}).get("dependencies", []):
            check(str(line))
        for name in data.get("tool", {}).get("poetry", {}).get("dependencies", {}):
            if name != "python":
                check(name)
    except (OSError, ValueError, AttributeError, TypeError, RecursionError):
        note(invalid, "pyproject.toml")


def main():
    root = os.path.realpath(sys.argv[1])
    if os.path.isfile(os.path.join(root, "requirements.txt")):
        requirements(root, "requirements.txt", set())
    if os.path.isfile(os.path.join(root, "pyproject.toml")):
        pyproject(root)
    runtime = ["python==" + ".".join(map(str, sys.version_info[:3]))]
    runtime += sorted(f"{n}=={v}" for n, v in installed.items())
    json.dump({"missing": missing, "invalid": invalid, "warnings": warnings, "runtime": runtime}, sys.stdout)


main()
