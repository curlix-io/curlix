#!/usr/bin/env python3
"""Native-client proof harness: real psql / mysql / mongosh / sqlcmd
clients against seeded local databases, through the Curlix agent.

For each database the harness:
  1. starts the seeded database (Docker or Podman Compose, this
     directory),
  2. starts `curlix agent` on the host with a statement gate
     (holdAt 30, blockAt 95; an unbounded MongoDB delete scores 90) in front of it,
  3. runs the native client inside the database container, pointed at
     the agent on the host (host.docker.internal, or
     host.containers.internal under Podman),
  4. asserts a masked read (raw email/ssn/phone absent, name visible),
  5. asserts an unbounded DELETE is held: it does not execute while
     pending, executes after approver approval, and the row count
     proves both halves.

Local fixture proof only: seeded containers on loopback, dummy data.
It does not prove a managed/cloud database or a GUI client.

Usage: python3 native.py [postgres|mysql|mongodb|mssql|all]
Env:   CURLIX_BIN (default bin/curlix), PROOF_KEEP=1 keeps containers,
       PROOF_COMPOSE ("docker compose" | "podman compose"; default:
       whichever is installed, Docker first), PROOF_HOST (host name
       clients use to reach the agent; default per compose CLI),
       PROOF_PORT_OFFSET (added to every listen/upstream/approver
       port; use it when the default ports are already taken, for
       example by a local stack using the same database ports),
       PROOF_MSSQL_IMAGE (override the MSSQL server image; default is
       architecture-matched, see MSSQL_IMAGE below).
"""
import json
import os
import platform
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
BIN = os.environ.get("CURLIX_BIN", os.path.join(ROOT, "bin", "curlix"))
APPROVER_TOKEN = "proof-approver-token-0123456789"
RAW = ["maya.patel@example.com", "123-45-6789", "555-014-2288"]

FAILURES = []


def check(cond, label):
    print(("PASS " if cond else "FAIL ") + label, flush=True)
    if not cond:
        FAILURES.append(label)


def compose_cmd():
    """Compose CLI as a list: PROOF_COMPOSE, else Docker, else Podman."""
    override = os.environ.get("PROOF_COMPOSE", "").split()
    if override:
        return override
    for cli in ("docker", "podman"):
        if shutil.which(cli):
            return [cli, "compose"]
    return None


COMPOSE = compose_cmd()
HOST = os.environ.get("PROOF_HOST") or (
    "host.containers.internal"
    if COMPOSE and COMPOSE[0] == "podman" else "host.docker.internal")
try:
    PORT_OFFSET = int(os.environ.get("PROOF_PORT_OFFSET", "0"))
except ValueError:
    PORT_OFFSET = -1  # rejected in main()

# The SQL Server container image is amd64-only; under arm64 emulation
# it segfaults before accepting connections. On arm64 hosts use the
# native-arm64 Azure SQL Database container image instead (same TDS
# wire protocol, same bundled sqlcmd path); amd64 keeps SQL Server
# 2022. PROOF_MSSQL_IMAGE overrides either default.
MSSQL_IMAGE = os.environ.get("PROOF_MSSQL_IMAGE") or (
    "mcr.microsoft.com/mssql/azure-sql-db-server:latest"
    if platform.machine().lower() in ("arm64", "aarch64")
    else "mcr.microsoft.com/mssql/server:2022-latest")


def run_group(argv, timeout, env=None):
    """subprocess.run that kills the whole process group on timeout.

    Compose CLIs spawn grandchildren that inherit the output pipes;
    killing only the direct child leaves communicate() blocked on
    those pipes long past the timeout.
    """
    proc = subprocess.Popen(
        argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        env=env, start_new_session=True)
    try:
        out, err = proc.communicate(timeout=timeout)
        return subprocess.CompletedProcess(argv, proc.returncode, out, err)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            proc.kill()
        out, err = proc.communicate()
        return subprocess.CompletedProcess(
            argv, 124, out, (err or "") + f"\ntimed out after {timeout}s")


def compose(*args, timeout=120):
    env = dict(os.environ)
    # docker-compose.yml interpolates the published upstream ports.
    for name, cfg in DATABASES.items():
        env[f"PROOF_{name.upper()}_PORT"] = str(cfg["upstream"])
    env["PROOF_MSSQL_IMAGE"] = MSSQL_IMAGE
    return run_group(
        [*COMPOSE, "-f", os.path.join(HERE, "docker-compose.yml"), *args],
        timeout=timeout, env=env)


def port_free(port):
    with socket.socket() as sock:
        try:
            sock.bind(("127.0.0.1", port))
            return True
        except OSError:
            return False


def client(service, argv, timeout=60):
    """Run a native client inside its database container."""
    r = compose("exec", "-T", service, *argv, timeout=timeout)
    return r.returncode, (r.stdout or "") + (r.stderr or "")


class Agent:
    def __init__(self, db_type, listen, upstream, approver_port):
        self.approver = f"http://127.0.0.1:{approver_port}"
        yaml = f"""identity:
  orgId: org-proof
  agentId: agent-proof-1
agent:
  dbType: {db_type}
  listen: "127.0.0.1:{listen}"
  upstream: "127.0.0.1:{upstream}"
  statementGate:
    holdAt: 30
    blockAt: 95
    approverToken: {{env: PROOF_APPROVER_TOKEN}}
    approverListen: "127.0.0.1:{approver_port}"
    approvalTtl: 5m
masking:
  mode: strict
  entities: [EMAIL_ADDRESS, US_SSN, PHONE_NUMBER]
observability:
  logLevel: info
"""
        self.dir = tempfile.mkdtemp(prefix="curlix-proof-native-")
        cfg = os.path.join(self.dir, "curlix.yaml")
        with open(cfg, "w") as f:
            f.write(yaml)
        env = {"PATH": os.environ.get("PATH", ""), "HOME": self.dir,
               "PROOF_APPROVER_TOKEN": APPROVER_TOKEN}
        # Log to a file, not a pipe: nobody drains a pipe here, and a
        # full pipe buffer would deadlock the agent mid-proof.
        self.log_path = os.path.join(self.dir, "agent.log")
        self._log = open(self.log_path, "w")
        self.proc = subprocess.Popen(
            [BIN, "agent", "--config", cfg], env=env,
            stdout=self._log, stderr=subprocess.STDOUT, text=True)
        self.listen = listen

    def wait_ready(self):
        deadline = time.time() + 20
        while time.time() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError(
                    f"agent exited early:\n{self.log_tail()}")
            try:
                self.pending()
                return
            except Exception:
                time.sleep(0.2)
        raise RuntimeError("agent approver API did not come up")

    def _req(self, method, path):
        req = urllib.request.Request(self.approver + path, method=method)
        req.add_header("Authorization", "Bearer " + APPROVER_TOKEN)
        with urllib.request.urlopen(req, timeout=5) as resp:
            return json.loads(resp.read() or b"{}")

    def pending(self):
        return self._req("GET", "/_curlix/statements").get("pending", [])

    def wait_pending(self):
        deadline = time.time() + 15
        while time.time() < deadline:
            pending = self.pending()
            if pending:
                return pending[0]["approval_id"]
            time.sleep(0.2)
        return None

    def approve(self, approval_id):
        self._req("POST", f"/_curlix/statements/{approval_id}/approve")

    def log_tail(self, lines=30):
        try:
            with open(self.log_path) as f:
                return "".join(f.readlines()[-lines:])
        except OSError:
            return "(no agent log)"

    def stop(self):
        self.proc.terminate()
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()


# Per-database client commands. Reads select name+email+phone (the ssn
# column name alone scores as a sensitive object, so it is read via a
# separate masked check only where the gate allows it: holdAt is 30 and
# sensitive_object is 25, so selecting ssn still runs).
DATABASES = {
    "postgres": {
        "service": "postgres",
        "listen": 15432 + PORT_OFFSET,
        "upstream": 15433 + PORT_OFFSET,
        "approver": 18091 + PORT_OFFSET,
        "read": ["psql", "-h", HOST, "-p", str(15432 + PORT_OFFSET),
                 "-U", "proof", "-d", "proof", "-t", "-A",
                 "-c", "SELECT name, email, ssn, phone FROM customers WHERE id = 1"],
        "count": ["psql", "-h", "127.0.0.1", "-p", "5432",
                  "-U", "proof", "-d", "proof", "-t", "-A",
                  "-c", "SELECT count(*) FROM customers WHERE id = 2"],
        "delete": ["psql", "-h", HOST, "-p", str(15432 + PORT_OFFSET),
                   "-U", "proof", "-d", "proof", "-t", "-A",
                   "-c", "DELETE FROM customers"],
        "env": {"PGPASSWORD": "proof-password"},
    },
    "mysql": {
        "service": "mysql",
        "listen": 13306 + PORT_OFFSET,
        "upstream": 13307 + PORT_OFFSET,
        "approver": 18092 + PORT_OFFSET,
        "read": ["mysql", "-h", HOST, "-P", str(13306 + PORT_OFFSET),
                 "--ssl-mode=DISABLED", "-uroot", "-pproof-password", "-N", "-B", "proof",
                 "-e", "SELECT name, email, ssn, phone FROM customers WHERE id = 1"],
        "count": ["mysql", "-h", "127.0.0.1", "-P", "3306",
                  "--ssl-mode=DISABLED",
                  "-uroot", "-pproof-password", "-N", "-B", "proof",
                  "-e", "SELECT count(*) FROM customers WHERE id = 2"],
        "delete": ["mysql", "-h", HOST, "-P", str(13306 + PORT_OFFSET),
                   "--ssl-mode=DISABLED", "-uroot", "-pproof-password", "-N", "-B", "proof",
                   "-e", "DELETE FROM customers"],
        "env": {},
    },
    "mongodb": {
        "service": "mongodb",
        "listen": 27018 + PORT_OFFSET,
        "upstream": 27019 + PORT_OFFSET,
        "approver": 18093 + PORT_OFFSET,
        # directConnection: without it the driver follows the
        # upstream hello topology (me/hosts) away from the agent and
        # the governed path is bypassed or the connection closes.
        # compressors=none: OP_COMPRESSED cannot be inspected,
        # so strict masking refuses it; keep the session OP_MSG.
        "read": ["mongosh", "--quiet",
                 f"mongodb://{HOST}:{27018 + PORT_OFFSET}/proof"
                 "?directConnection=true&compressors=none",
                 "--eval", "JSON.stringify(db.customers.findOne({_id: 1}))"],
        "count": ["mongosh", "--quiet",
                  "mongodb://127.0.0.1:27017/proof",
                  "--eval", "db.customers.countDocuments({_id: 2})"],
        "delete": ["mongosh", "--quiet",
                   f"mongodb://{HOST}:{27018 + PORT_OFFSET}/proof"
                   "?directConnection=true&compressors=none",
                   "--eval", "JSON.stringify(db.customers.deleteMany({}))"],
        "env": {},
    },
    "mssql": {
        "service": "mssql",
        "listen": 11433 + PORT_OFFSET,
        "upstream": 11434 + PORT_OFFSET,
        "approver": 18094 + PORT_OFFSET,
        # -N o: encryption optional, -C trusts the agent certificate.
        # In strict mode the agent negotiates prelogin up to full
        # TDS TLS and terminates it on both hops, so the session
        # stays inspectable for masking and the statement gate.
        "read": ["/opt/mssql-tools18/bin/sqlcmd", "-S", f"{HOST},{11433 + PORT_OFFSET}",
                 "-U", "sa", "-P", "Proof-Password-123", "-C", "-N", "o",
                 "-d", "proof", "-h", "-1", "-W",
                 "-Q", "SELECT name, email, ssn, phone FROM customers WHERE id = 1"],
        "count": ["/opt/mssql-tools18/bin/sqlcmd", "-S", "127.0.0.1",
                  "-U", "sa", "-P", "Proof-Password-123", "-C", "-N", "o",
                  "-d", "proof", "-h", "-1", "-W",
                  "-Q", "SELECT count(*) FROM customers WHERE id = 2"],
        "delete": ["/opt/mssql-tools18/bin/sqlcmd", "-S", f"{HOST},{11433 + PORT_OFFSET}",
                   "-U", "sa", "-P", "Proof-Password-123", "-C", "-N", "o",
                   "-d", "proof", "-h", "-1", "-W",
                   "-Q", "DELETE FROM customers"],
        "env": {},
    },
}


def with_env(argv, env):
    if not env:
        return argv
    prefix = ["env"] + [f"{k}={v}" for k, v in env.items()]
    return prefix + argv


def run_database(name):
    failures_before = len(FAILURES)
    cfg = DATABASES[name]
    agent = Agent(name, cfg["listen"], cfg["upstream"], cfg["approver"])
    try:
        agent.wait_ready()
        env = cfg["env"]

        code, out = client(cfg["service"], with_env(cfg["read"], env))
        check(code == 0 and "Maya Patel" in out and
              all(raw not in out for raw in RAW),
              f"native {name} masked read via native client "
              f"(exit {code}, raw absent, name visible)")
        if code != 0 or "Maya Patel" not in out:
            print(out[:2000], flush=True)

        # Held delete: run the client in a thread; while it waits, the
        # row must still exist; after approval it must be gone.
        result = {}

        def do_delete():
            result["code"], result["out"] = client(
                cfg["service"], with_env(cfg["delete"], env), timeout=90)

        thread = threading.Thread(target=do_delete, daemon=True)
        thread.start()
        approval_id = agent.wait_pending()
        check(approval_id is not None,
              f"native {name} unbounded DELETE held for approval")
        if approval_id is None:
            return
        # While held, the delete has not executed: the row still exists.
        code, out = client(cfg["service"], with_env(cfg["count"], env))
        # Exact-line match: compose banners may follow the value in
        # merged stdout+stderr (Podman prints one per exec).
        check(code == 0 and "1" in [ln.strip() for ln in out.splitlines()],
              f"native {name} held DELETE not executed while pending")
        agent.approve(approval_id)
        thread.join(timeout=90)
        code, out = client(cfg["service"], with_env(cfg["count"], env))
        check(code == 0 and "0" in [ln.strip() for ln in out.splitlines()],
              f"native {name} approved DELETE executed, rows gone")
    finally:
        if len(FAILURES) > failures_before:
            print(f"--- agent log tail ({name}) ---\n{agent.log_tail()}",
                  flush=True)
        agent.stop()


def main():
    names = sys.argv[1:] or ["all"]
    if names == ["all"]:
        names = list(DATABASES)
    unknown = [n for n in names if n not in DATABASES]
    if unknown:
        print(f"FAIL unknown database(s): {unknown}", flush=True)
        return 2
    if PORT_OFFSET < 0:
        print("FAIL PROOF_PORT_OFFSET must be a non-negative integer",
              flush=True)
        return 2
    compose_ok = COMPOSE is not None and run_group(
        [*COMPOSE, "version"], timeout=30).returncode == 0
    if not compose_ok:
        print("FAIL no compose CLI available; native harness needs "
              "Docker Compose or Podman Compose for seeded databases",
              flush=True)
        return 1
    print(f"native proof: {' '.join(COMPOSE)}, host {HOST}, "
          f"port offset {PORT_OFFSET}, mssql image {MSSQL_IMAGE}",
          flush=True)
    # Fail fast on taken ports: a local stack on the same database
    # ports otherwise surfaces as a bind error or a hung client.
    busy = [f"{name} {key} {DATABASES[name][key]}"
            for name in names
            for key in ("listen", "upstream", "approver")
            if not port_free(DATABASES[name][key])]
    if busy:
        print("FAIL proof ports already in use: " + ", ".join(busy) +
              "; stop the occupant or set PROOF_PORT_OFFSET", flush=True)
        return 1

    services = [DATABASES[n]["service"] for n in names]
    r = compose("up", "-d", "--wait", *services, timeout=600)
    if r.returncode != 0:
        print("FAIL seeded databases did not start:\n" +
              (r.stdout or "") + (r.stderr or ""), flush=True)
        return 1
    try:
        if "mssql" in names:
            # MSSQL has no initdb hook; seed explicitly once healthy.
            # Create the database from master, then seed connected to
            # it: the arm64 Azure SQL engine rejects USE <other db>.
            code, out = client("mssql", [
                "/opt/mssql-tools18/bin/sqlcmd", "-S", "127.0.0.1",
                "-U", "sa", "-P", "Proof-Password-123", "-C", "-d", "master",
                "-Q", "IF DB_ID('proof') IS NULL CREATE DATABASE proof",
                "-b"])
            if code == 0:
                code, out = client("mssql", [
                    "/opt/mssql-tools18/bin/sqlcmd", "-S", "127.0.0.1",
                    "-U", "sa", "-P", "Proof-Password-123", "-C",
                    "-d", "proof", "-i", "/seed.sql", "-b"])
            check(code == 0, f"native mssql seed loaded (exit {code})")
            if code != 0:
                print(out[:2000], flush=True)
        for name in names:
            run_database(name)
    finally:
        if os.environ.get("PROOF_KEEP") != "1":
            compose("down", "-v", timeout=120)
    if FAILURES:
        print(f"proof native FAIL ({len(FAILURES)} failed assertions)")
        return 1
    print("proof native OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())

