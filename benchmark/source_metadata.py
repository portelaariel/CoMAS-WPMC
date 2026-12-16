"""Capture the Git revision and identify the files in a modified checkout."""

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess


def source_metadata(root):
    metadata = {"commit": None, "source_dirty": None}
    if shutil.which("git") is None:
        return metadata
    git = ["git", "--no-optional-locks", "-C", str(root)]
    repo = subprocess.run([*git, "rev-parse", "--show-toplevel"],
                          capture_output=True, text=True, timeout=10)
    if repo.returncode or Path(repo.stdout.strip()).resolve() != root.resolve():
        return metadata
    head = subprocess.run([*git, "rev-parse", "--verify", "--quiet", "HEAD"],
                          capture_output=True, text=True, timeout=10)
    metadata["commit"] = head.stdout.strip() if head.returncode == 0 else None
    metadata["source_dirty"] = bool(
        subprocess.check_output(
            [*git, "status", "--porcelain=v1", "--untracked-files=normal"], timeout=35
        )
    )
    if not metadata["source_dirty"]:
        return metadata

    paths = subprocess.check_output(
        [*git, "ls-files", "-z", "--cached", "--others", "--exclude-standard"], timeout=35
    )
    snapshot = hashlib.sha256()
    for name in sorted(set(paths.split(b"\0")) - {b""}):
        path = root / os.fsdecode(name)
        snapshot.update(name + b"\0")
        if path.is_symlink():
            snapshot.update(b"link\0" + os.fsencode(os.readlink(path)) + b"\0")
        elif path.is_file():
            content = hashlib.sha256()
            with path.open("rb") as stream:
                for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                    content.update(chunk)
            mode = b"executable" if path.stat().st_mode & 0o100 else b"file"
            snapshot.update(mode + b"\0" + content.digest())
        else:
            snapshot.update(b"missing\0")
    metadata["source_tree_sha256"] = snapshot.hexdigest()
    return metadata


if __name__ == "__main__":
    print(json.dumps(source_metadata(Path(__file__).resolve().parent.parent)))
