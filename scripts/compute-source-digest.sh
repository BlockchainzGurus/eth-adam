#!/usr/bin/env bash
# Computes sourceDigestSha256 (AC-INT-CODE-02) of a source tree, byte for byte as the eth-adam verifier does
# (pkg/crypto ComputeSourceDigest), so that a REQUESTER can check a certificate independently.
#
# Usage:
#   scripts/compute-source-digest.sh <directory>
#   scripts/compute-source-digest.sh --tarball <file.tar.gz>
#
# <directory> must be a clone checked out at the certified commit. Clone WITHOUT line-ending conversion,
# otherwise the file bytes (and the digest) change:
#   git -c core.autocrlf=false clone https://github.com/<owner>/<repo>.git repo
#   git -C repo checkout --detach <commitSha>
# Repositories whose .gitattributes rewrite line endings (text/eol) are not certifiable for the same reason.
#
# Algorithm: SHA-256 over the concatenation, for every regular file ordered by its slash-separated path
# compared byte by byte (not by locale), of:
#   relPath + "\0" + decimalSize + "\0" + fileBytes + "\n"
# Only the root ".git" is ignored. Symlinks, special files and any nested ".git" abort the computation.
# With --tarball the archive is read directly (nothing is extracted) and its single top-level directory,
# like the one in GitHub tarballs, is stripped. A GitHub tarball omits export-ignore files: if the digest
# differs from the certified one, compare with a real clone.
#
# Prints the lowercase hex digest. Requires python3 (standard library only).
set -euo pipefail

usage() {
  echo "Usage: $0 <directory> | --tarball <file.tar.gz>" >&2
  exit 2
}

if [[ $# -eq 1 && "$1" != -* ]]; then
  mode="dir"
  target="$1"
elif [[ $# -eq 2 && "$1" == "--tarball" ]]; then
  mode="tarball"
  target="$2"
else
  usage
fi

# -I: isolated mode, ignores PYTHON* variables and the user site.
python3 -I - "${mode}" "${target}" <<'PY'
import hashlib
import os
import stat
import sys
import tarfile

GIT = b".git"
CHUNK = 1 << 20


def fail(message):
    print("error: " + message, file=sys.stderr)
    sys.exit(1)


def classify(rel):
    """Returns 'skip' for the root .git entry, 'ok' otherwise; a nested .git is fatal."""
    parts = rel.split(b"/")
    if GIT in parts[1:]:
        fail("%r: nested .git (submodule or embedded repository) is not allowed" % rel)
    if parts[0] == GIT:
        return "skip"
    return "ok"


def walk_directory(root):
    root_b = os.fsencode(root)
    try:
        info = os.lstat(root_b)
    except OSError as exc:
        fail("cannot stat root: %s" % exc)
    if not stat.S_ISDIR(info.st_mode):
        fail("root must be a real directory (symlinks are rejected)")

    files = []
    stack = [(root_b, b"")]
    while stack:
        directory, prefix = stack.pop()
        with os.scandir(directory) as entries:
            for entry in entries:
                rel = prefix + entry.name
                if classify(rel) == "skip":
                    continue
                mode = entry.stat(follow_symlinks=False).st_mode
                if stat.S_ISLNK(mode):
                    fail("%r: symlinks are not allowed" % rel)
                elif stat.S_ISDIR(mode):
                    stack.append((entry.path, rel + b"/"))
                elif stat.S_ISREG(mode):
                    files.append((rel, entry.path))
                else:
                    fail("%r: non-regular file is not allowed" % rel)
    return files


def open_directory_file(path, rel):
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        fail("cannot open %r: %s" % (rel, exc))
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode):
        fail("%r changed while it was being read" % rel)
    return os.fdopen(fd, "rb"), info.st_size


def digest_directory(root):
    files = sorted(walk_directory(root), key=lambda item: item[0])
    digest = hashlib.sha256()
    for rel, path in files:
        stream, size = open_directory_file(path, rel)
        with stream:
            feed(digest, rel, size, stream)
    return digest.hexdigest()


def feed(digest, rel, size, stream):
    digest.update(rel + b"\x00" + str(size).encode() + b"\x00")
    remaining = size
    while remaining > 0:
        chunk = stream.read(min(CHUNK, remaining))
        if not chunk:
            fail("%r shrank while it was being read" % rel)
        digest.update(chunk)
        remaining -= len(chunk)
    if stream.read(1):
        fail("%r grew while it was being read" % rel)
    digest.update(b"\n")


def digest_tarball(path):
    try:
        archive = tarfile.open(path, "r:*", encoding="utf-8", errors="surrogateescape")
    except (OSError, tarfile.TarError) as exc:
        fail("cannot read tarball: %s" % exc)

    top = None
    files = {}
    with archive:
        for member in archive:
            name = member.name.encode("utf-8", "surrogateescape")
            parts = name.rstrip(b"/").split(b"/")
            if name.startswith(b"/") or any(part in (b"", b".", b"..") for part in parts):
                fail("unsafe tarball path %r" % name)
            if top is None:
                top = parts[0]
            if parts[0] != top:
                fail("tarball must contain a single top-level directory")
            if len(parts) == 1:
                if not member.isdir():
                    fail("tarball top level must be a directory")
                continue
            rel = b"/".join(parts[1:])
            verdict = classify(rel)
            if member.isdir() or verdict == "skip":
                continue
            if not member.isreg():
                fail("%r: only regular files are allowed (links and special files are rejected)" % rel)
            if rel in files:
                fail("%r: duplicate tarball entry" % rel)
            files[rel] = member

        digest = hashlib.sha256()
        for rel in sorted(files):
            member = files[rel]
            stream = archive.extractfile(member)
            if stream is None:
                fail("%r: cannot read tarball entry" % rel)
            with stream:
                feed(digest, rel, member.size, stream)
    return digest.hexdigest()


mode, target = sys.argv[1], sys.argv[2]
print(digest_directory(target) if mode == "dir" else digest_tarball(target))
PY
