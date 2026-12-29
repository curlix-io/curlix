"""Golden-file template rendering tests for the curlix-agent Helm chart.

These render the chart with `helm template` against representative value combinations and assert
on the resulting manifests directly, so a future edit to the chart's agentKey/CA-bundle/
nativeProxy wiring can't silently regress without a live cluster to catch it. Each of these bugs
shipped once already (all found during a single live end-to-end deployment test) before it had
test coverage anywhere:
  - nativeProxy.caBundlePem documented in values.yaml but never wired to CURLIX_AGENT_NATIVE_MTLS_CA_BUNDLE_PEM
  - the CA-bundle auto-extraction (and its gating conditions) only ever checked the
    top-level `connectionKey`, never `connection.agentKey` (the stateless path)

Requires the `helm` CLI on PATH; tests are skipped (not failed) if it's unavailable, matching how
other environment-dependent suites in this repo behave.
"""

from __future__ import annotations

import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest
import yaml

CHART_DIR = Path(__file__).resolve().parent.parent
RELEASE_NAME = "test-release"
NAMESPACE = "curlix"

pytestmark = pytest.mark.skipif(
    shutil.which("helm") is None, reason="helm CLI not available on PATH"
)


def render(values: dict, expect_fail: bool = False) -> str | subprocess.CompletedProcess:
    """Runs `helm template` with the given values overlay.

    Returns the rendered manifest text, or (when expect_fail) the CompletedProcess so the caller
    can assert on the failure message.
    """
    with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False) as f:
        yaml.safe_dump(values, f)
        values_path = f.name
    try:
        proc = subprocess.run(
            [
                "helm",
                "template",
                RELEASE_NAME,
                str(CHART_DIR),
                "--namespace",
                NAMESPACE,
                "-f",
                values_path,
            ],
            capture_output=True,
            text=True,
        )
    finally:
        Path(values_path).unlink(missing_ok=True)

    if expect_fail:
        return proc
    if proc.returncode != 0:
        raise AssertionError(f"helm template failed unexpectedly:\n{proc.stderr}")
    return proc.stdout


def parse_docs(manifest_text: str) -> list[dict]:
    return [doc for doc in yaml.safe_load_all(manifest_text) if doc]


def find_secret(docs: list[dict], name_suffix: str) -> dict:
    for doc in docs:
        if doc.get("kind") == "Secret" and doc["metadata"]["name"].endswith(name_suffix):
            return doc
    raise AssertionError(f"no Secret found with name ending in {name_suffix!r}")


def find_deployment(docs: list[dict]) -> dict:
    for doc in docs:
        if doc.get("kind") == "Deployment":
            return doc
    raise AssertionError("no Deployment found in rendered manifests")


def container_env_names(deployment: dict, container_name: str = "curlix-agent") -> set[str]:
    containers = deployment["spec"]["template"]["spec"]["containers"]
    agent = next(c for c in containers if c["name"] == container_name)
    return {e["name"] for e in agent.get("env", [])}


# A real agent-key DSN shape: curlix://<org>:<token>@<host>?agent_id=<id>&ca=<base64 pem>
FAKE_CA_B64 = (
    "LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCmZha2UtY2VydC1jb250ZW50Ci0tLS0tRU5EIENFUlRJRklDQVRFLS0tLS0K"
)
AGENT_KEY_DSN = (
    f"curlix://00000000-0000-4000-8000-000000000002:tok-1@enroll.curlix.io"
    f"?agent_id=conn-1&ca={FAKE_CA_B64}"
)


def test_stateless_agent_key_extracts_ca_bundle_from_dsn():
    """Regression test: connection.agentKey's embedded ca= param must reach
    CURLIX_AGENT_CA_BUNDLE_PEM, not just the top-level connectionKey."""
    docs = parse_docs(
        render(
            {
                "connection": {
                    "orgId": "00000000-0000-4000-8000-000000000002",
                    "agentKey": AGENT_KEY_DSN,
                }
            }
        )
    )
    deployment = find_deployment(docs)
    env_names = container_env_names(deployment)
    assert "CURLIX_AGENT_CA_BUNDLE_PEM" in env_names, (
        "CURLIX_AGENT_CA_BUNDLE_PEM must be wired when connection.agentKey is a DSN with an "
        "embedded ca= param — it was previously silently dropped for the agentKey path"
    )

    ca_secret = find_secret(docs, "-ca-bundle")
    assert "ca.pem" in ca_secret["stringData"]
    assert "fake-cert-content" in ca_secret["stringData"]["ca.pem"]


def test_agent_key_dsn_still_extracts_ca_bundle():
    """Non-regression: connection.agentKey's embedded ca= param must still populate
    CURLIX_AGENT_CA_BUNDLE_PEM (the removed top-level connectionKey field used to do the same)."""
    docs = parse_docs(render({"connection": {"agentKey": AGENT_KEY_DSN}}))
    deployment = find_deployment(docs)
    assert "CURLIX_AGENT_CA_BUNDLE_PEM" in container_env_names(deployment)


def test_nativeproxy_tunnel_ca_bundle_wired_to_native_mtls_env():
    """Regression test: nativeProxy.caBundlePem must reach CURLIX_AGENT_NATIVE_MTLS_CA_BUNDLE_PEM —
    previously documented in values.yaml but never wired to any env var at all."""
    fake_ca_pem = "-----BEGIN CERTIFICATE-----\nfake\n-----END CERTIFICATE-----\n"
    docs = parse_docs(
        render(
            {
                "connection": {
                    "orgId": "00000000-0000-4000-8000-000000000002",
                    "agentKey": AGENT_KEY_DSN,
                },
                "nativeProxy": {
                    "enabled": True,
                    "mode": "tunnel",
                    "gateway": "enroll.curlix.io:8010",
                    "caBundlePem": fake_ca_pem,
                },
            }
        )
    )
    secret = find_secret(docs, RELEASE_NAME + "-curlix-agent")
    assert secret["stringData"].get("CURLIX_AGENT_NATIVE_MTLS_CA_BUNDLE_PEM") == fake_ca_pem
    # And it must NOT be confused with the agent-gateway's own CA bundle var.
    assert secret["stringData"].get("CURLIX_AGENT_NATIVE_GATEWAY") == "enroll.curlix.io:8010"


def test_nativeproxy_tunnel_without_org_id_fails():
    proc = render(
        {
            "connection": {"agentKey": "curlix://:tok@enroll.curlix.io"},
            "nativeProxy": {"enabled": True, "mode": "tunnel", "gateway": "enroll.curlix.io:8010"},
        },
        expect_fail=True,
    )
    assert proc.returncode != 0
    assert "connection.orgId" in proc.stderr


def test_stateless_agent_key_with_replica_count_gt_1_fails():
    proc = render(
        {
            "replicaCount": 2,
            "connection": {"agentKey": AGENT_KEY_DSN, "orgId": "org-1"},
        },
        expect_fail=True,
    )
    assert proc.returncode != 0
    assert "replicaCount" in proc.stderr


def test_skip_server_cert_verification_fails_fast():
    proc = render(
        {"connection": {"agentKey": AGENT_KEY_DSN, "skipServerCertVerification": True}},
        expect_fail=True,
    )
    assert proc.returncode != 0
    assert "MITM" in proc.stderr


def test_default_values_render_without_forcing_ca_bundle():
    """Sanity/non-regression: an agentKey DSN with no embedded ca= param and no nativeProxy must
    not force CURLIX_AGENT_CA_BUNDLE_PEM or CURLIX_AGENT_NATIVE_MTLS_CA_BUNDLE_PEM into the env — those
    are opt-in per the values documented for each mode."""
    no_ca_dsn = "curlix://00000000-0000-4000-8000-000000000002:tok-1@enroll.curlix.io?agent_id=conn-1"
    docs = parse_docs(render({"connection": {"agentKey": no_ca_dsn}}))
    deployment = find_deployment(docs)
    env_names = container_env_names(deployment)
    assert "CURLIX_AGENT_CA_BUNDLE_PEM" not in env_names
    assert "CURLIX_AGENT_NATIVE_MTLS_CA_BUNDLE_PEM" not in env_names


def test_gateway_addr_derives_gateway_host_from_enroll_dsn():
    """Canonical hosts are enroll/gateway only: the gateway dispatch addr
    derives gateway.curlix.io:8010 from an enroll DSN, no query host/env."""
    docs = parse_docs(render({"connection": {"agentKey": AGENT_KEY_DSN}}))
    secret = find_secret(docs, RELEASE_NAME + "-curlix-agent")
    assert secret["stringData"].get("CURLIX_AGENT_GATEWAY_ADDR") == "gateway.curlix.io:8010"
    assert not any("QUERY" in k for k in secret["stringData"])
    deployment = find_deployment(docs)
    assert not any("QUERY" in n for n in container_env_names(deployment))


def test_agent_dsn_image_and_agent_role():
    """Agent naming: curlix:// DSN with agent_id= derives org/agent/host,
    the image is ghcr.io/curlix-io/curlix, and the container runs the
    canonical "agent" role (chart name stays curlix-agent for upgrades)."""
    agent_dsn = (
        f"curlix://00000000-0000-4000-8000-000000000002:tok-1@enroll.curlix.io"
        f"?agent_id=conn-1&ca={FAKE_CA_B64}"
    )
    docs = parse_docs(render({"connection": {"agentKey": agent_dsn}}))
    deployment = find_deployment(docs)
    containers = deployment["spec"]["template"]["spec"]["containers"]
    agent = next(c for c in containers if c["name"] == "curlix-agent")
    assert agent["image"].startswith("ghcr.io/curlix-io/curlix:")
    assert agent["args"] == ["agent"]
    env = {e["name"]: e.get("value") for e in agent.get("env", [])}
    assert env.get("CURLIX_AGENT_ID") == "conn-1"


def test_recording_and_access_grants_config_wired_to_secret():
    docs = parse_docs(
        render(
            {
                "connection": {"agentKey": AGENT_KEY_DSN},
                "recording": {
                    "configJson": '{"enabled":true,"dir":"/var/lib/gateway/recordings"}'
                },
                "accessGrants": {
                    "configJson": '{"enabled":true,"listen":"127.0.0.1:18091",'
                    '"dir":"/var/lib/gateway/grants","approverToken":"x",'
                    '"resources":["demo-api"]}'
                },
            }
        )
    )
    secret = find_secret(docs, RELEASE_NAME + "-curlix-agent")
    assert "recordings" in secret["stringData"]["CURLIX_AGENT_RECORDING"]
    assert "demo-api" in secret["stringData"]["CURLIX_AGENT_ACCESS_GRANTS"]


def test_sql_listeners_wired_to_secret():
    docs = parse_docs(
        render(
            {
                "connection": {"agentKey": AGENT_KEY_DSN},
                "sqlListeners": {
                    "listenersJson": '[{"name":"analytics","dialect":"clickhouse"}]'
                },
            }
        )
    )
    secret = find_secret(docs, RELEASE_NAME + "-curlix-agent")
    assert "analytics" in secret["stringData"]["CURLIX_AGENT_SQL_LISTENERS"]
