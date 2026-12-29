#!/usr/bin/env python3
"""Static IAM least-privilege audit: flag wildcard actions/resources in policy-like files.

Exit 1 on findings so it can gate locally. Exceptions need a dated comment:
  iam-audit: allow <reason> <yyyy-mm-dd>
on the same or previous line.
"""
import re, sys
from pathlib import Path
PATTERNS = [
    (re.compile(r'"Action"\s*:\s*"(\*|[a-z0-9]+:\*)"', re.I), "wildcard action"),
    (re.compile(r'"Resource"\s*:\s*"\*"'), "wildcard resource"),
    (re.compile(r'actions\s*=\s*\[\s*"\*"'), "wildcard action (tf)"),
    (re.compile(r'resources\s*=\s*\[\s*"\*"'), "wildcard resource (tf)"),
    (re.compile(r'AdministratorAccess|PowerUserAccess'), "broad managed policy"),
]
SKIP = {".git", "node_modules", "vendor", ".terraform"}
EXT = {".json", ".yaml", ".yml", ".tf", ".hcl"}
def main(root="."):
    findings = []
    for p in Path(root).rglob("*"):
        if any(part in SKIP for part in p.parts) or p.suffix not in EXT or not p.is_file():
            continue
        try: lines = p.read_text(errors="ignore").splitlines()
        except OSError: continue
        for i, line in enumerate(lines, 1):
            prev = lines[i - 2] if i > 1 else ""
            if "iam-audit: allow" in line or "iam-audit: allow" in prev: continue
            for rx, label in PATTERNS:
                if rx.search(line): findings.append(f"{p}:{i}: {label}: {line.strip()[:120]}")
    for f in findings: print(f)
    print(f"iam-audit: {len(findings)} finding(s)")
    return 1 if findings else 0
if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "."))
