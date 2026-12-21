#!/usr/bin/env python3
"""Compare local build outputs without executing them."""

import argparse
import hashlib
import html
import json
import os
from pathlib import Path
import re
import stat
import sys
import unicodedata


class InvalidInput(Exception):
    """The inputs cannot safely be compared."""


def _open_regular(path):
    # O_NONBLOCK prevents a raced replacement with a FIFO from blocking.
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    before = os.lstat(path)
    if not stat.S_ISREG(before.st_mode):
        raise OSError("not a regular file")
    fd = os.open(path, flags)
    try:
        after = os.fstat(fd)
        if not stat.S_ISREG(after.st_mode) or (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino):
            raise OSError("file changed")
        return os.fdopen(fd, "rb"), after
    except BaseException:
        os.close(fd)
        raise


def _digest(stream):
    digest = hashlib.sha256()
    while True:
        block = stream.read(1024 * 1024)
        if not block:
            return digest.hexdigest()
        digest.update(block)


def _inspect(path, expected_sha256, other_identity=None):
    try:
        stream, info = _open_regular(path)
        with stream:
            identity = (info.st_dev, info.st_ino)
            if identity == other_identity:
                return "same-file", identity
            if not info.st_size:
                return "missing-file", identity
            return ("recorded" if _digest(stream) == expected_sha256 else "digest-mismatch",
                    identity)
    except OSError:
        return "missing-file", None


def inspect_file(path: Path, expected_sha256: str) -> str:
    return _inspect(path, expected_sha256)[0]


def inspect_pair(first: Path, second: Path, expected_sha256: str) -> tuple[str, str]:
    """Inspect each file against a pin, marking a shared inode on the second."""
    first_state, first_identity = _inspect(first, expected_sha256)
    second_state, _ = _inspect(second, expected_sha256, first_identity)
    return first_state, second_state


def _portable(name):
    if (not name or name in (".", "..") or name[-1] in " ."
            or any(unicodedata.category(c).startswith("C")
                   or unicodedata.category(c) in ("Zl", "Zp")
                   or c in '<>:"/\\|?*' for c in name)):
        return False
    stem = name.split(".", 1)[0].upper()
    return not re.fullmatch(r"(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])", stem)


def _root(path):
    if ".." in Path(path).parts:
        raise InvalidInput("input roots must not contain parent traversal")
    path = Path(os.path.abspath(path))
    # Reject symlinks in every component, not just the final directory.
    current = Path(path.anchor)
    for part in path.parts[1:]:
        current = current / part
        info = os.lstat(current)
        if stat.S_ISLNK(info.st_mode):
            raise InvalidInput("input roots must not contain symlinks")
    if not stat.S_ISDIR(os.lstat(path).st_mode):
        raise InvalidInput("input roots must be directories")
    return path


def _inventory(root):
    result = {}
    stack = [(root, ())]
    while stack:
        directory, parts = stack.pop()
        with os.scandir(directory) as entries:
            for entry in entries:
                if not _portable(entry.name):
                    raise InvalidInput("input contains a non-portable name")
                relative = parts + (entry.name,)
                # Windows DirEntry.stat may omit file IDs; compare actual identities.
                info = os.stat(entry.path, follow_symlinks=False)
                if stat.S_ISDIR(info.st_mode):
                    stack.append((Path(entry.path), relative))
                elif stat.S_ISREG(info.st_mode):
                    result['/'.join(relative)] = (Path(entry.path), (info.st_dev, info.st_ino))
                else:
                    raise InvalidInput("input contains a symlink or special entry")
    return result


def compare_directories(first, second):
    """Return a path-redacted comparison of two independent directories.

    Missing paths exist only in the first directory; extra paths only in the second.
    """
    try:
        first, second = _root(first), _root(second)
        first_info, second_info = os.stat(first), os.stat(second)
        if (first == second or first in second.parents or second in first.parents
                or (first_info.st_dev, first_info.st_ino) == (second_info.st_dev, second_info.st_ino)):
            raise InvalidInput("input roots must be distinct and non-overlapping")
        a, b = _inventory(first), _inventory(second)
        if not a and not b:
            raise InvalidInput("both inputs contain no regular files")
        if {item[1] for item in a.values()} & {item[1] for item in b.values()}:
            raise InvalidInput("inputs contain files sharing an inode")
        missing = sorted(a.keys() - b.keys())
        extra = sorted(b.keys() - a.keys())
        changed, same = [], []
        def read_entry(entry, *, hash_bytes=True):
            path, identity = entry
            stream, info = _open_regular(path)
            with stream:
                if (info.st_dev, info.st_ino) != identity:
                    raise InvalidInput("input changed during comparison")
                return _digest(stream) if hash_bytes else None

        # Unmatched entries must be readable, but their contents cannot change the result.
        for name in missing:
            read_entry(a[name], hash_bytes=False)
        for name in extra:
            read_entry(b[name], hash_bytes=False)
        for name in sorted(a.keys() & b.keys()):
            (same if read_entry(a[name]) == read_entry(b[name]) else changed).append(name)
        counts = {"same": len(same), "changed": len(changed),
                  "missing": len(missing), "extra": len(extra)}
        return {"status": "different" if changed or missing or extra else "same",
                "counts": counts, "same": same, "changed": changed,
                "missing": missing, "extra": extra}
    except OSError:
        raise InvalidInput("input is inaccessible or changed during comparison") from None


def _markdown(report):
    lines = ["# Reproducibility comparison", "", "Status: **%s**" % report["status"], "",
             "| Result | Files |", "| --- | ---: |"]
    for key in ("same", "changed", "missing", "extra"):
        lines.append("| %s | %d |" % (key.capitalize(), report["counts"][key]))
    for key in ("changed", "missing", "extra"):
        if report[key]:
            lines.extend(["", "## " + key.capitalize(), ""])
            for name in report[key]:
                escaped = html.escape(name, quote=True)
                escaped = re.sub(r"([\\`*_{}\[\]()#+.!|~-])", r"\\\1", escaped)
                lines.append("- " + escaped)
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    formats = parser.add_mutually_exclusive_group()
    formats.add_argument("--json", action="store_true", help="output JSON (default)")
    formats.add_argument("--markdown", action="store_true", help="output Markdown")
    parser.add_argument("first", type=Path)
    parser.add_argument("second", type=Path)
    args = parser.parse_args(argv)
    try:
        report = compare_directories(args.first, args.second)
    except InvalidInput as exc:
        if args.markdown:
            print("# Reproducibility comparison\n\nStatus: **invalid**\n\n" + html.escape(str(exc)))
        else:
            print(json.dumps({"status": "invalid", "error": str(exc)}, sort_keys=True))
        return 2
    if args.markdown:
        print(_markdown(report), end="")
    else:
        print(json.dumps(report, ensure_ascii=True, sort_keys=True))
    return 0 if report["status"] == "same" else 1


if __name__ == "__main__":
    sys.exit(main())
