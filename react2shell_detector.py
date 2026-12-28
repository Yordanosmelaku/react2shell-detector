#!/usr/bin/env python3
"""React2Shell Detector - find apps exposed to CVE-2025-55182 and exploitation attempts in HTTP logs.

  project DIR   check installed React Server Components and Next.js versions
  http FILE     check captured HTTP traffic (JSON lines) for exploit patterns
"""
import argparse
import json
import re
import sys
from pathlib import Path

RSC = {"react-server-dom-webpack", "react-server-dom-parcel", "react-server-dom-turbopack"}
RSC_VULNERABLE = {"19.0.0": "19.0.1", "19.1.0": "19.1.2", "19.1.1": "19.1.2", "19.2.0": "19.2.1"}
NEXT_FIXED = {(15, 0): 5, (15, 1): 9, (15, 2): 6, (15, 3): 6, (15, 4): 8, (15, 5): 7, (16, 0): 7}

FLIGHT_REFERENCE = re.compile(r"\$[0-9]+:\w+:\w+")
PROTOTYPE = re.compile(r"__proto__|constructor:constructor|\bprototype\b")


def check_package(name, version):
    """Return the advice for a vulnerable package, or None."""
    if name in RSC and version in RSC_VULNERABLE:
        return f"upgrade to {RSC_VULNERABLE[version]} or later"
    if name == "next":
        canary = re.match(r"14\.3\.0-canary\.(\d+)$", version)
        if canary:
            return "move to a fixed stable release" if int(canary[1]) >= 77 else None
        m = re.match(r"(\d+)\.(\d+)\.(\d+)", version)
        if m:
            major, minor, patch = map(int, m.groups())
            fixed = NEXT_FIXED.get((major, minor))
            if fixed is not None and patch < fixed:
                return f"upgrade to {major}.{minor}.{fixed} or later"
    return None


def installed_packages(root):
    """Yield (name, version, source) from package-lock.json files and node_modules."""
    for lock in Path(root).rglob("package-lock.json"):
        if "node_modules" in lock.relative_to(root).parts:
            continue
        for key, info in json.loads(lock.read_text()).get("packages", {}).items():
            if "node_modules/" in key:
                yield key.split("node_modules/")[-1], info.get("version", ""), str(lock)
    for name in sorted(RSC | {"next"}):
        for manifest in Path(root).rglob(f"node_modules/{name}/package.json"):
            yield name, json.loads(manifest.read_text()).get("version", ""), str(manifest)


def scan_project(root):
    seen, out = set(), []
    for name, version, source in installed_packages(root):
        advice = check_package(name, version)
        if advice and (name, version, source) not in seen:
            seen.add((name, version, source))
            out.append({"severity": "critical", "package": name, "version": version, "advice": advice, "source": source})
    return out


def scan_event(event):
    """Grade one HTTP event. The body is needed: normal access logs cannot show this attack."""
    if event.get("method", "").upper() != "POST":
        return None
    body = event.get("request_body", "")
    headers = {k.lower() for k in event.get("request_headers", {})}
    reference = bool(FLIGHT_REFERENCE.search(body))
    prototype = bool(PROTOTYPE.search(body))
    digest = 'E{"digest"' in event.get("response_body", "") and int(event.get("status", 0)) in (303, 500)
    if reference and digest:
        severity, reason = "critical", "exploit pattern and an error digest in the response: possible code execution"
    elif reference and prototype:
        severity, reason = "high", "Flight reference with prototype access: exploitation attempt"
    elif prototype and "next-action" in headers:
        severity, reason = "medium", "prototype keyword in a server action request"
    else:
        return None
    return {"severity": severity, "source_ip": event.get("source_ip", "?"), "url": event.get("url", "?"), "reason": reason}


def scan_http(lines):
    return [hit for line in lines if line.strip() for hit in [scan_event(json.loads(line))] if hit]


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("mode", choices=["project", "http"])
    p.add_argument("target")
    a = p.parse_args()
    if a.mode == "project":
        hits = scan_project(a.target)
        for h in hits:
            print(f"[CRITICAL] {h['package']} {h['version']}: {h['advice']} ({h['source']})")
    else:
        with open(a.target) as f:
            hits = scan_http(f)
        for h in hits:
            print(f"[{h['severity'].upper()}] {h['source_ip']} {h['url']}: {h['reason']}")
    print(f"{len(hits)} finding(s)")
    sys.exit(1 if hits else 0)


if __name__ == "__main__":
    main()
