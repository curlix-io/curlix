# Local proof harnesses

Reproducible, asserted proof that the agent's governed paths mask,
hold, and block — run locally or in CI, one command per harness,
`PASS`/`FAIL` lines, non-zero exit on any failed assertion.

```bash
bash e2e/proof/run.sh slack     # mock Slack Web API + signed callbacks
bash e2e/proof/run.sh teams     # mock Teams connector + callback JWTs
bash e2e/proof/run.sh mcp       # fixture MCP upstream: mask/hold/block
bash e2e/proof/run.sh idp       # local OIDC provider + SAML signer + SCIM
bash e2e/proof/run.sh grpc      # generic gRPC upstream: mask/hold/block
bash e2e/proof/run.sh native    # psql/mysql/mongosh/sqlcmd vs seeded DBs
bash e2e/proof/run.sh governance # recording + grants on MCP and gRPC
bash e2e/proof/run.sh ssh        # real OpenSSH client + sshd upstream
bash e2e/proof/run.sh rdp        # RDP connection-request policy fixture
bash e2e/proof/run.sh all-local # slack+teams+mcp+idp+grpc+governance, no Docker
```

`native` accepts one database: `bash e2e/proof/run.sh native postgres`
(also `mysql`, `mongodb`, `mssql`). It needs Docker Compose or Podman
Compose for the seeded databases (whichever is installed; override
with `PROOF_COMPOSE="podman compose"`); the agent and the assertions
run on the host, and the native clients run inside the database
containers. `PROOF_KEEP=1` leaves the containers up for inspection.
If the default ports are already taken (for example by a local stack
using the same database ports), the harness fails fast naming the
busy ports; shift every proof port with `PROOF_PORT_OFFSET=1000`.
Clients use inspectable plaintext sessions (MySQL `--ssl-mode=DISABLED`,
MongoDB `directConnection=true&compressors=none`, MSSQL encryption
optional; in strict mode the agent also rewrites the TDS PRELOGIN
encryption option so the login/session stays inspectable) because
strict masking refuses sessions it cannot inspect.
On arm64 hosts the MSSQL service uses a native arm64 server image
(the amd64 SQL Server image segfaults under emulation); override with
`PROOF_MSSQL_IMAGE`.

## What each harness proves

| Harness | Fixture | Assertions |
|---|---|---|
| `slack` | Mock Slack Web API (`chat.postMessage`) + fixture MCP upstream | Held call posts Approve/Reject buttons with no tool arguments; signed callback from a non-allowlisted user refused; bad signature refused; allowlisted approval arms one retry without executing; second click conflicts; identical retry runs once, masked |
| `teams` | Mock Bot Framework connector/token/JWKS + fixture MCP upstream | Held call posts approval card with no tool arguments; verified callback from a non-allowlisted user refused; invalid JWT refused; allowlisted approval arms one retry without executing; second click conflicts; identical retry runs once, masked |
| `mcp` | Fixture MCP server recording executed tools | Blocked tool hidden from `tools/list`; read masked; blocked call never reaches upstream; held export pending with upstream untouched; approval does not execute; changed retry held again; identical retry runs once, masked; risky allow-listed call held by analyzer risk score, exact-call permit runs identical retry once, replay held |
| `idp` | Local OIDC provider (discovery + JWKS, RS256) + SAML signer + SCIM | Admin-group OIDC token reads masked data; wrong-group and expired tokens refused; SCIM requires its bearer token, provisions user+group; signed SAML assertion accepted, replay refused, wrong-group assertion refused |
| `grpc` | Generic gRPC upstream (schema-free, raw protobuf) | Read masked (entities + field-number redaction); read-only caller write blocked; unknown token unauthenticated; held write waits, upstream untouched, completes once masked after approval |
| `governance` | Fixture MCP + gRPC upstreams, recording + grants dirs | No-grant MCP/gRPC calls refused before upstreams; approved grants authorize masked calls; recording lists MCP/gRPC/gate sessions and replays deny-then-allow with no payload; revoked grant refuses again |
| `ssh` | Real OpenSSH `ssh` client + real `sshd` upstream offering RSA and Ed25519 host keys, Ed25519 pinned | Allowed exec reaches sshd; blocked exec refused, upstream untouched; held exec pending with upstream untouched, runs once after approval; unauthorized caller key refused; wrong pinned host key fails closed; recording has decisions, no command text |
| `rdp` | Fixture TCP upstream recording connections/bytes; raw TPKT/X.224 connection requests | Allowed user requesting NLA proxied verbatim, bytes echo both ways; blocked user, user outside allow list, request without NLA, and malformed handshake refused before the upstream; recording has user/protocol metadata |
| `native` | Seeded Postgres/MySQL/MongoDB/MSSQL containers + real `psql`/`mysql`/`mongosh`/`sqlcmd` clients | Masked read through the agent (raw email/SSN/phone absent, name visible); unbounded `DELETE`/`deleteMany` held, not executed while pending, executed after approval |

All seed data is dummy: `example.com` addresses, `555-01xx` phones,
never-issued-style SSNs. Nothing contacts a cloud service, a real
Slack workspace, Teams tenant, or a real identity provider.

## Fixture proof is not live vendor proof

These harnesses prove the agent's behavior against faithful local
fixtures. They do **not** prove:

- a real Slack workspace (app installation, channel permissions,
  Slack's own callback delivery and retries),
- a real Teams tenant (bot app registration/installation, channel
  permissions, Bot Framework callback delivery and retries),
- a real identity provider (vendor discovery/JWKS quirks, SAML
  metadata exchange, SCIM sync from a vendor directory),
- a managed/cloud database or a GUI client (pgAdmin, Compass, SSMS),
- a production MCP or gRPC upstream,
- a live RDP client/server session: `rdp` proves connection-request
  policy (user, NLA, malformed refusal) against a fixture upstream;
  post-negotiation RDP is encrypted and is not decoded. The `ssh`
  harness does use the real OpenSSH client and server, on loopback,
  and needs `ssh`, `sshd`, and `ssh-keygen` installed (it fails
  rather than skips when they are missing); it is not part of
  `all-local` for that reason.

### Real Slack workspace steps (manual, when a workspace is available)

1. Create a Slack app with a bot token (`chat:write`) and
   interactivity enabled; point the interactivity request URL at
   `https://<agent-host>/_curlix/slack/callback` (TLS terminated in
   front of the listener).
2. Invite the bot to the approval channel; note the channel id and
   the approvers' user ids.
3. Configure `slack:` on the MCP listener with the real bot token and
   signing secret as `{env:}`/`{file:}` refs (drop `apiBaseUrl`).
4. Trigger a held tool call; approve from Slack; retry the identical
   call and confirm it runs once. Repeat with Reject and with a
   non-allowlisted approver.

### Real Teams tenant steps (manual, when a tenant is available)

1. Register a bot app; point its messaging endpoint at
   `https://<agent-host>/_curlix/teams/callback` (TLS terminated in
   front of the listener) and install it in the approval channel.
2. Note the conversation `serviceUrl`/`conversationId` from an
   activity in that channel and the approvers' Teams user ids
   (`from.id` values).
3. Configure `teams:` on the MCP listener with the app id and the app
   password as a `{env:}`/`{file:}` ref (drop the endpoint
   overrides).
4. Trigger a held tool call; approve from Teams; retry the identical
   call and confirm it runs once. Repeat with Reject and with a
   non-allowlisted approver.

### Real identity provider steps (manual, when an IdP tenant is available)

1. OIDC: register the agent audience with the IdP, set
   `callers[].oidc.issuer`/`audience`/`groups` (no
   `allowInsecureHttp`), and call the HTTP listener with a real
   IdP-issued token for a user in and out of the required group.
2. SAML: import `GET /saml/metadata` into the IdP, pin the IdP
   signing certificate as `idpCertFile`, and complete a browser
   login; confirm the ACS response carries only subject + groups.
3. SCIM: point the IdP's provisioning at `/scim/v2` with the SCIM
   bearer token; create, update, deactivate a user and confirm a
   deactivated user can no longer log in.

## Layout

- `harness.go` — black-box fixture harness (`slack|teams|mcp|idp|grpc|governance|ssh|rdp`).
  Build-ignored on purpose: it is run explicitly and stays out of
  `go test ./...` and the hand-written coverage gate.
- `native/` — compose file, seeds, and the native-client driver.
- `ci-proof.yml` — ready-to-copy CI workflow (see below).
- `run.sh` — one-command entry point; builds `bin/curlix` first
  unless `CURLIX_BIN` is set.

For CI, `ci-proof.yml` in this directory is a ready-to-copy GitHub
Actions workflow (copy it to `.github/workflows/proof.yml`): it runs
`all-local` in one job and the native harness in another, where
Docker is available. The harnesses themselves need nothing beyond
Go, Python 3, and (for `native`) Docker Compose or Podman Compose.
