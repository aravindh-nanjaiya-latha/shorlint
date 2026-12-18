"""Command line entry point."""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from typing import List, Optional

from . import __version__
from .report import FORMATS, to_text
from .rules import ALGORITHMS, RULES
from .scanner import apply_baseline, scan, scan_paths


GIT_URL = re.compile(r"(?:https?|ssh|git|file)://|git@[\w.-]+:")


def _force_remove(func, path, _exc):
    """git marks pack files read-only, which stops rmtree on Windows."""
    os.chmod(path, stat.S_IWRITE)
    func(path)


def _scan_git(url: str, options: dict):
    """Shallow-clone url into a temporary folder and scan it -> (result or None, error)."""
    tmp = tempfile.mkdtemp(prefix="shorlint-")
    try:
        dest = os.path.join(tmp, "repo")
        try:
            done = subprocess.run(
                ["git", "clone", "--depth", "1", "--quiet", "--", url, dest],
                capture_output=True, text=True, timeout=600)
        except (OSError, subprocess.SubprocessError) as exc:
            return None, str(exc)
        if done.returncode != 0:
            return None, done.stderr.strip()
        result = scan(dest, **options)
        result.root = url
        return result, ""
    finally:
        if sys.version_info >= (3, 12):
            shutil.rmtree(tmp, onexc=_force_remove)
        else:
            shutil.rmtree(tmp, onerror=_force_remove)


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="shorlint",
        description="Inventory quantum-vulnerable cryptography (RSA, ECDSA, ECDH, DH, ...) "
                    "in a code tree and export a CycloneDX CBOM.")
    p.add_argument("--version", action="version", version="shorlint " + __version__)
    sub = p.add_subparsers(dest="command")

    s = sub.add_parser("scan", help="scan a directory or file")
    s.add_argument("path", nargs="*", default=["."],
                   help="directories or files, or one git URL (default: .)")
    s.add_argument("-f", "--format", choices=sorted(FORMATS), default="text")
    s.add_argument("-o", "--output", help="write the report to this file instead of stdout")
    s.add_argument("--min-confidence", choices=["low", "medium", "high"], default="medium",
                   help="low also reports bare mentions such as the word RSA (default: medium)")
    s.add_argument("--exclude", action="append", default=[], metavar="GLOB",
                   help="path glob or directory prefix to skip (repeatable)")
    s.add_argument("--include-docs", action="store_true",
                   help="apply code rules to .md/.txt/.html too (keys in them are always found)")
    s.add_argument("--all", action="store_true",
                   help="text format: list every reference line instead of one line per file")
    s.add_argument("--skip-tests", action="store_true",
                   help="leave out test directories and test files")
    s.add_argument("--baseline", metavar="JSON",
                   help="an earlier `-f json` report; --fail-on then only counts new findings")
    s.add_argument("--include-comments", action="store_true",
                   help="also report matches on comment-only lines")
    s.add_argument("--include-vendored", action="store_true",
                   help="also scan vendor/ and third_party/ directories")
    s.add_argument("--no-git", action="store_true",
                   help="walk the directory instead of asking git for the file list")
    s.add_argument("--fail-on", choices=["none", "hndl", "vulnerable"], default="none",
                   help="exit 1 if such findings exist: hndl = key exchange/encryption only. "
                        "Imports and type names never fail the run")

    sub.add_parser("algorithms", help="list the algorithms and how many rules detect each")
    return p


def _algorithms() -> str:
    counts = {}
    for r in RULES:
        counts[r.algo] = counts.get(r.algo, 0) + 1
    lines = ["%-12s %-11s %-10s %s" % ("ALGORITHM", "STATUS", "PRIMITIVE", "RULES")]
    for a in ALGORITHMS.values():
        lines.append("%-12s %-11s %-10s %d" % (a.name, a.status, a.primitive,
                                               counts.get(a.id, 0)))
    return "\n".join(lines) + "\n"


def main(argv: Optional[List[str]] = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    if args.command == "algorithms":
        sys.stdout.write(_algorithms())
        return 0
    if args.command != "scan":
        parser.print_help()
        return 2
    options = dict(use_git=not args.no_git, excludes=args.exclude,
                   include_docs=args.include_docs, include_vendored=args.include_vendored,
                   min_confidence=args.min_confidence, include_comments=args.include_comments,
                   skip_tests=args.skip_tests)
    if any(GIT_URL.match(p) for p in args.path):
        if len(args.path) != 1:
            print("shorlint: a git URL cannot be combined with other paths", file=sys.stderr)
            return 2
        result, error = _scan_git(args.path[0], options)
        if result is None:
            print("shorlint: git clone failed: %s" % error, file=sys.stderr)
            return 2
    else:
        missing = [p for p in args.path if not os.path.exists(p)]
        if missing:
            print("shorlint: no such file or directory: %s" % missing[0], file=sys.stderr)
            return 2
        result = scan_paths(args.path, **options)
    if args.baseline:
        try:
            with open(args.baseline, encoding="utf-8") as fh:
                old = json.load(fh)
            apply_baseline(result, [f["fingerprint"] for f in old["findings"]])
        except (OSError, ValueError, KeyError, TypeError) as exc:
            print("shorlint: cannot read baseline %s: %s" % (args.baseline, exc), file=sys.stderr)
            return 2
    if args.format == "text":
        text = to_text(result, show_all=args.all)
    else:
        text = FORMATS[args.format](result)
    vulnerable = [f for f in result.findings if f.algo.status == "vulnerable"]
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(text)
        print("shorlint: wrote %s (%d findings, %d quantum-vulnerable)"
              % (args.output, len(result.findings), len(vulnerable)), file=sys.stderr)
    else:
        sys.stdout.write(text)
    # Only real uses that are not already in the baseline can fail a run.
    gating = [f for f in vulnerable if f.active and f.new]
    if args.fail_on == "vulnerable" and gating:
        return 1
    if args.fail_on == "hndl" and any(f.algo.hndl for f in gating):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
