#!/usr/bin/env python3
"""The one reader of rollout/stage*.txt.

A line is `owner/name`, then any of `scan-only` and `go=1.26` in any order, and
perhaps a `#` comment. Prints `name fix|scan-only go|-` for each repository, and
fails on anything else: a word nobody reads must not change what is fixed.
"""
import glob
import re
import sys


def read(files):
    targets = {}
    for path in files:
        with open(path, encoding="utf-8") as f:
            for number, line in enumerate(f, 1):
                words = line.split()
                comment = next((i for i, w in enumerate(words) if w.startswith("#")), len(words))
                words = words[:comment]
                if not words:
                    continue
                where = f"{path}:{number}"
                name, mode, go = words[0], "fix", "-"
                if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", name):
                    raise ValueError(f"{where}: not owner/name")
                for word in words[1:]:
                    version = re.fullmatch(r"go=([0-9]+\.[0-9]+(\.[0-9]+)?)", word)
                    if word == "scan-only":
                        mode = "scan-only"
                    elif version and go == "-":
                        go = version[1]
                    else:
                        raise ValueError(f"{where}: unknown or repeated field {word!r}")
                # Listed twice, scan-only wins.
                old_mode, old_go = targets.get(name, ("fix", "-"))
                if "-" not in (go, old_go) and go != old_go:
                    raise ValueError(f"{where}: two go= versions for {name}")
                targets[name] = ("scan-only" if "scan-only" in (mode, old_mode) else "fix", old_go if go == "-" else go)
    return targets


if __name__ == "__main__":
    try:
        found = read(sys.argv[1:] or sorted(glob.glob("rollout/stage*.txt")))
    except (OSError, ValueError) as e:
        sys.exit(f"::error::{e}")
    for name, (mode, go) in found.items():
        print(name, mode, go)
