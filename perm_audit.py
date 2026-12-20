#!/usr/bin/env python3
"""openvps-perm-audit: find risky file permissions under the paths you give.

Flags world-writable files, world-writable directories without the sticky bit,
setuid and setgid files, and (optionally) secret files that other users can
read. Anything in the allowlist is skipped. Exit code 1 when a high finding is
left, so it can run from cron.
"""

import argparse
import fnmatch
import json
import os
import stat
import sys

HIGH = "high"
MEDIUM = "medium"

CHECKS = {
    "world-writable-file": (HIGH, "any user can write this file"),
    "world-writable-dir": (HIGH, "any user can add or remove files here"),
    "sticky-world-writable-dir": (MEDIUM, "world-writable but sticky, usual for /tmp"),
    "setuid": (HIGH, "runs with the owner's privileges"),
    "setgid": (MEDIUM, "runs with the group's privileges"),
    "readable-secret": (MEDIUM, "readable by users outside the owner's group"),
}


def mode_string(mode):
    return stat.filemode(mode)


def matches_any(relative, patterns):
    for pattern in patterns:
        if fnmatch.fnmatch(relative, pattern) or fnmatch.fnmatch(os.path.basename(relative), pattern):
            return True
    return False


def iter_entries(paths, excludes, follow_links=False):
    seen = set()
    for entry in paths:
        absolute = os.path.abspath(entry)
        if not os.path.exists(absolute):
            sys.stderr.write("openvps-perm-audit: %s does not exist, skipped\n" % entry)
            continue
        if os.path.isfile(absolute) or os.path.islink(absolute):
            yield absolute, os.path.basename(absolute), absolute
            continue
        for directory, dirnames, filenames in os.walk(absolute, followlinks=follow_links):
            dirnames.sort()
            for name in sorted(dirnames) + sorted(filenames):
                full = os.path.join(directory, name)
                rel = os.path.relpath(full, absolute).replace(os.sep, "/")
                if rel in seen:
                    continue
                seen.add(rel)
                if matches_any(rel, excludes):
                    continue
                if os.path.islink(full) and not follow_links:
                    continue
                yield full, rel, absolute


def audit(paths, excludes, allow, secret_globs, follow_links=False):
    findings = []
    scanned = 0
    for full, rel, root in iter_entries(paths, excludes, follow_links):
        try:
            info = os.lstat(full)
        except OSError as exc:
            sys.stderr.write("openvps-perm-audit: cannot stat %s: %s\n" % (full, exc.strerror))
            continue
        if stat.S_ISLNK(info.st_mode):
            continue
        scanned += 1
        if matches_any(rel, allow):
            continue
        mode = info.st_mode
        is_dir = stat.S_ISDIR(mode)
        readable_by_others = bool(mode & stat.S_IROTH)
        group_readable = bool(mode & stat.S_IRGRP)

        def add(kind, detail):
            severity, description = CHECKS[kind]
            findings.append({
                "path": rel,
                "kind": kind,
                "severity": severity,
                "mode": mode_string(mode),
                "uid": info.st_uid,
                "gid": info.st_gid,
                "detail": detail,
                "why": description,
            })

        if mode & stat.S_IWOTH:
            if is_dir:
                if mode & stat.S_ISVTX:
                    add("sticky-world-writable-dir", "directory is world-writable with the sticky bit")
                else:
                    add("world-writable-dir", "directory is world-writable")
            else:
                add("world-writable-file", "file is world-writable")
        if not is_dir and mode & stat.S_ISUID:
            add("setuid", "file has the setuid bit")
        if not is_dir and mode & stat.S_ISGID:
            add("setgid", "file has the setgid bit")
        if secret_globs and not is_dir and matches_any(rel, secret_globs):
            if readable_by_others or group_readable:
                add("readable-secret", "secret file is group or world readable")
    findings.sort(key=lambda item: (item["severity"] != HIGH, item["path"], item["kind"]))
    return scanned, findings


def render_text(findings, scanned, paths):
    out = ["openvps-perm-audit",
           "  scanned: %d entr%s under %s"
           % (scanned, "y" if scanned == 1 else "ies", ", ".join(paths)), ""]
    if not findings:
        out.append("OK: nothing risky found")
        return "\n".join(out)
    for item in findings:
        out.append("%-6s %-26s %s  %s" % (item["severity"].upper(), item["kind"],
                                          item["mode"], item["path"]))
    high = len([item for item in findings if item["severity"] == HIGH])
    medium = len(findings) - high
    out.append("")
    out.append("summary: %d high, %d medium" % (high, medium))
    out.append("FAILED: %d high finding%s" % (high, "" if high == 1 else "s") if high
               else "OK: no high findings")
    return "\n".join(out)


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="openvps-perm-audit",
        description="Find risky file permissions.",
    )
    parser.add_argument("paths", nargs="+", help="files or directories to scan")
    parser.add_argument("--exclude", action="append", metavar="GLOB", default=[],
                        help="skip paths matching this glob (repeatable)")
    parser.add_argument("--allow", action="append", metavar="GLOB", default=[],
                        help="known-good path or glob to ignore (repeatable)")
    parser.add_argument("--secrets", action="append", metavar="GLOB", default=[],
                        help="treat matching files as secrets and flag group or world reads")
    parser.add_argument("--fail-on", choices=("high", "any", "none"), default="high",
                        help="which findings fail the run (default: high)")
    parser.add_argument("--json", action="store_true", help="JSON output")
    opts = parser.parse_args(argv)

    scanned, findings = audit(opts.paths, opts.exclude, opts.allow, opts.secrets)
    if scanned == 0:
        sys.stderr.write("openvps-perm-audit: nothing to scan, check the paths\n")
        return 2
    high = len([item for item in findings if item["severity"] == HIGH])
    medium = len(findings) - high

    if opts.json:
        print(json.dumps({
            "paths": opts.paths,
            "scanned": scanned,
            "high": high,
            "medium": medium,
            "fail_on": opts.fail_on,
            "findings": findings,
        }, indent=2))
    else:
        print(render_text(findings, scanned, opts.paths))

    if opts.fail_on == "none":
        return 0
    if opts.fail_on == "any":
        return 1 if findings else 0
    return 1 if high else 0


if __name__ == "__main__":
    sys.exit(main())
