"""Content hash of a directory tree: sha256 over the sorted lines
"<relative path>\\0<entry>\\n", one for every entry below <dir>, where <entry> is

    d               a directory (so empty directories and directory names count),
    f <sha256>      a regular file, "x <sha256>" when it is owner-executable,
    l <target>      a symlink of any kind (to a file, to a directory, dangling),
                    recorded by its target and never followed.

Any other file type (fifo, socket, device) is an error, as is a name with a
newline or <dir> itself being a symlink. Paths and targets are raw bytes.
Independent of tar/gzip encoding, mtimes and every permission bit except the
owner-x bit, so it pins the contents of a GitHub archive tarball (which has no
npm integrity hash) and of an extracted dependency on every later run.

usage: python3 -I tree_hash.py <dir>
"""
import hashlib
import os
import stat
import sys


def file_sha256(path: bytes) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def tree_hash(root: bytes) -> str:
    lines = []
    pending = [b""]
    while pending:
        rel_dir = pending.pop()
        with os.scandir(os.path.join(root, rel_dir) if rel_dir else root) as entries:
            for e in entries:
                if b"\n" in e.name:
                    sys.exit(f"tree_hash: newline in a name below {rel_dir!r}")
                rel = rel_dir + b"/" + e.name if rel_dir else e.name
                mode = e.stat(follow_symlinks=False).st_mode
                if stat.S_ISLNK(mode):
                    entry = b"l " + os.readlink(e.path)
                elif stat.S_ISDIR(mode):
                    entry = b"d"
                    pending.append(rel)
                elif stat.S_ISREG(mode):
                    kind = b"x " if mode & stat.S_IXUSR else b"f "
                    entry = kind + file_sha256(e.path).encode()
                else:
                    sys.exit(f"tree_hash: unsupported file type: {rel!r}")
                lines.append(rel + b"\0" + entry + b"\n")
    lines.sort()
    return hashlib.sha256(b"".join(lines)).hexdigest()


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: tree_hash.py <dir>")
    root = os.fsencode(sys.argv[1])
    if os.path.islink(root) or not os.path.isdir(root):
        sys.exit("tree_hash: <dir> must be a directory (not a symlink)")
    print(tree_hash(root))
