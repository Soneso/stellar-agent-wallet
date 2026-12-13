#!/usr/bin/env python3
"""Require positive libtest results for each named Cargo target and filter family."""

import argparse
from pathlib import Path
import re
import sys

ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
HEADER = re.compile(r"^\s*Running (unittests )?(.+?) \(([^\n]+)\)$")
SUMMARY = re.compile(r"^test result: (ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored; "
                     r"(\d+) measured; (\d+) filtered out; finished in [0-9.]+s$")
PASSED = re.compile(r"^test (\S+)(?: - should panic)? \.\.\. ok$")


def check(text, count, expected, prefixes):
    identities = [tuple(item.split("=")) for item in expected]
    if (count < 1 or len(identities) != count or len(set(identities)) != len(identities)
            or any(len(item) != 2 or not item[0]
                   or not re.fullmatch(r"lib|test:[\w-]+", item[1]) for item in identities)):
        raise ValueError("invalid expected result inventory")
    requirements = [tuple(item.split("=", 2)) for item in prefixes]
    if any(len(item) != 3 or item[:2] not in identities or not item[2] for item in requirements):
        raise ValueError("invalid required prefix inventory")
    current, seen, tests = None, set(), set()
    for line in ANSI.sub("", text).replace("\\", "/").splitlines():
        header = HEADER.fullmatch(line)
        if header:
            if current is not None:
                raise ValueError(f"missing summary for {current}")
            binary = re.sub(r"-[0-9a-f]+$", "", Path(header[3]).name.removesuffix(".exe"))
            source = header[2]
            integration = re.fullmatch(r"tests/([\w-]+)(?:\.rs|/main\.rs)", source)
            target = ("lib" if header[1] and source == "src/lib.rs"
                      else f"test:{integration[1]}" if not header[1] and integration else "unknown")
            current = (binary, target)
            if current not in identities:
                raise ValueError(f"unexpected target {current}")
            if current in seen:
                raise ValueError(f"duplicate result for {current}")
            tests = set()
            continue
        passed = PASSED.fullmatch(line)
        if passed:
            if current is None:
                raise ValueError("passed test without a target")
            tests.add(passed[1])
        if line.startswith("test result:"):
            summary = SUMMARY.fullmatch(line)
            if summary is None:
                raise ValueError(f"malformed summary: {line}")
            if current is None:
                raise ValueError("summary without a target")
            if summary[1] != "ok" or int(summary[2]) <= 0 or int(summary[3]) != 0:
                raise ValueError(f"{current}: expected positive passed count and zero failures")
            for binary, target, prefix in requirements:
                if (binary, target) == current and not any(name.startswith(prefix) for name in tests):
                    raise ValueError(f"{current}: no passed test for prefix {prefix}")
            seen.add(current)
            current = None
    if current is not None:
        raise ValueError(f"missing summary for {current}")
    if seen != set(identities):
        raise ValueError(f"missing results: {sorted(set(identities) - seen)}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", type=Path)
    parser.add_argument("--results", type=int, required=True)
    parser.add_argument("--expect", action="append", default=[])
    parser.add_argument("--require-prefix", action="append", default=[])
    args = parser.parse_args()
    try:
        check(args.log.read_text(encoding="utf-8"), args.results, args.expect, args.require_prefix)
    except (OSError, ValueError) as error:
        print(f"test results: {error}", file=sys.stderr)
        return 1
    print(f"test results: {args.results} named targets passed every required filter family")
    return 0


if __name__ == "__main__":
    sys.exit(main())
