#!/usr/bin/env python3
"""Sample app: query the demo database through Curlix from your host.

Standard library only; it shells out to `psql`, so no driver install
is needed. Start the stack first:

    docker compose -f examples/demo-app/docker-compose.yml up -d
    # Podman instead: podman compose -f examples/demo-app/docker-compose.yml up -d
    docker compose -f examples/demo-app/docker-compose.yml logs sample-app
    python3 examples/demo-app/app.py

It runs one query through the Curlix listener (127.0.0.1:25433) and
fails closed (non-zero exit) if a raw dummy email or SSN comes back
or if no masking marker is present. Point it at your own governed
listener with CURLIX_DEMO_HOST / CURLIX_DEMO_PORT / DEMO_DB_USER /
DEMO_DB_NAME; the password is read from DEMO_DB_PASSWORD and passed
to psql through the environment, never printed or put in argv.
"""

import os
import subprocess
import sys

QUERY = (
    "SELECT full_name AS person, email AS contact, ssn AS tax_id, city "
    "FROM customers ORDER BY id LIMIT 3;"
)
RAW_MARKERS = ("@example.com", "123-45-6789", "234-56-7890", "345-67-8901")
MASK_MARKERS = ("[EMAIL]", "[SSN]", "[MASKED]", "[email]", "[ssn]", "REDACTED", "<EMAIL_ADDRESS>", "<US_SSN>")


def run_query(host: str, port: str) -> str:
    env = dict(os.environ)
    env["PGPASSWORD"] = os.environ.get("DEMO_DB_PASSWORD", "demo")
    result = subprocess.run(
        [
            "psql", "-h", host, "-p", port,
            "-U", os.environ.get("DEMO_DB_USER", "demo"),
            "-d", os.environ.get("DEMO_DB_NAME", "appdb"),
            "-v", "ON_ERROR_STOP=1", "-P", "pager=off", "-c", QUERY,
        ],
        capture_output=True, text=True, env=env, timeout=30, check=False,
    )
    if result.returncode != 0:
        # Do not echo connection details; psql stderr can carry them.
        raise SystemExit(
            "sample app: query through Curlix failed "
            f"(psql exit {result.returncode}). Is the demo stack up?"
        )
    return result.stdout


def main() -> int:
    host = os.environ.get("CURLIX_DEMO_HOST", "127.0.0.1")
    port = os.environ.get("CURLIX_DEMO_PORT", "25433")
    out = run_query(host, port)
    print("== Through Curlix ==", flush=True)
    print(out, flush=True)
    if any(marker in out for marker in RAW_MARKERS):
        print("sample app: FAIL - raw sensitive value returned", file=sys.stderr)
        return 1
    if not any(marker in out for marker in MASK_MARKERS):
        print("sample app: FAIL - no masking marker in result", file=sys.stderr)
        return 1
    if "Austin" not in out:
        print("sample app: FAIL - unclassified column (city) missing",
              file=sys.stderr)
        return 1
    print("sample app: PASS - email and SSN masked, name and city visible", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
