"""Check the trimmed monorepo clone's packages/contracts against the pinned commit, on disk.

Every file `git ls-tree -r <commit> -- packages/contracts` lists must be on disk with the
same git blob id (sha1 of "blob <len>\\0<content>" of the raw bytes, or of the link target
for a symlink) and the same mode (100644 file, 100755 owner-executable file, 120000
symlink) — except the files setup.sh trims, which must be absent:

    test/**                      (regular files) except test/helpers/MockERC20.sol
    script/<name>.s.sol          except Deploy.s.sol and DeployE2ELocal.s.sol

Nothing else may exist below packages/contracts (no untracked file or symlink: forge would
compile or remap it, and it reads .env), apart from what forge itself and setup.sh write:
the top-level node_modules/ (pinned by tree hash in setup.sh), out/, cache/ and
broadcast/. Empty directories are ignored.

The index and its flags (assume-unchanged, skip-worktree) are never consulted: only the
commit's tree objects and the bytes on disk. Exits non-zero with every difference listed.

usage: python3 -I verify_clone.py <repo> <commit>
"""
import hashlib
import os
import re
import stat
import subprocess
import sys

SUBDIR = b"packages/contracts"
GENERATED = {b"node_modules", b"out", b"cache", b"broadcast"}
KEPT_TEST = b"test/helpers/MockERC20.sol"
KEPT_SCRIPTS = {b"Deploy.s.sol", b"DeployE2ELocal.s.sol"}
TRIMMED_SCRIPT = re.compile(rb"script/[^/]+\.s\.sol")


def trimmed(rel: bytes, mode: bytes) -> bool:
    if rel.startswith(b"test/") and mode != b"120000":
        return rel != KEPT_TEST
    if TRIMMED_SCRIPT.fullmatch(rel):
        return rel.rsplit(b"/", 1)[1] not in KEPT_SCRIPTS
    return False


def blob_id(data: bytes) -> str:
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def tracked(repo: bytes, commit: str) -> dict:
    out = subprocess.run(
        ["git", "-C", repo, "ls-tree", "-r", "-z", "--full-tree", commit, "--", SUBDIR],
        check=True,
        capture_output=True,
    ).stdout
    entries = {}
    for rec in out.split(b"\0"):
        if not rec:
            continue
        meta, path = rec.split(b"\t", 1)
        mode, kind, oid = meta.split(b" ")
        if kind != b"blob":
            sys.exit(f"verify_clone: unexpected {kind!r} entry {path!r} (submodule?)")
        entries[path[len(SUBDIR) + 1 :]] = (mode, oid.decode())
    if not entries:
        sys.exit(f"verify_clone: {commit} has no {SUBDIR!r}")
    return entries


def main(repo: bytes, commit: str) -> int:
    base = os.path.join(repo, SUBDIR)
    entries = tracked(repo, commit)
    errors = []
    for rel, (mode, oid) in sorted(entries.items()):
        path = os.path.join(base, rel)
        if trimmed(rel, mode):
            if os.path.lexists(path):
                errors.append(f"trimmed file is present: {rel.decode()}")
            continue
        try:
            st = os.lstat(path)
        except FileNotFoundError:
            errors.append(f"missing: {rel.decode()}")
            continue
        if stat.S_ISLNK(st.st_mode):
            got_mode, data = b"120000", os.readlink(path)
        elif stat.S_ISREG(st.st_mode):
            got_mode = b"100755" if st.st_mode & stat.S_IXUSR else b"100644"
            with open(path, "rb") as f:
                data = f.read()
        else:
            errors.append(f"not a file or symlink: {rel.decode()}")
            continue
        if got_mode != mode:
            errors.append(f"mode {got_mode.decode()} != {mode.decode()}: {rel.decode()}")
        elif blob_id(data) != oid:
            errors.append(f"modified: {rel.decode()}")
    # Nothing untracked (outside forge's / setup.sh's own output directories).
    pending = [b""]
    while pending:
        rel_dir = pending.pop()
        with os.scandir(os.path.join(base, rel_dir) if rel_dir else base) as it:
            for e in it:
                rel = rel_dir + b"/" + e.name if rel_dir else e.name
                if not rel_dir and e.name in GENERATED:
                    continue
                if e.is_dir(follow_symlinks=False):
                    pending.append(rel)
                elif rel not in entries:  # a present trimmed file is reported above
                    errors.append(f"untracked: {rel.decode(errors='replace')}")
    for err in errors:
        print(f"verify_clone: {err}", file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    if len(sys.argv) != 3 or not re.fullmatch(r"[0-9a-f]{40}", sys.argv[2]):
        sys.exit("usage: verify_clone.py <repo> <40-hex commit>")
    sys.exit(main(os.fsencode(sys.argv[1]), sys.argv[2]))
