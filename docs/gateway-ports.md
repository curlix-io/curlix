# Gateway ports and hosts

Ports, hosts, and environment configuration for the gateway and agent,
moved from the README. The agent is normally operated by the customer
with one enrollment key (`CURLIX_AGENT_KEY`); the gateway is operated by
Curlix or a self-hosting operator. Each role also documents its own
configuration:

```bash
curlix gateway --help    # gateway wire/mux config
curlix agent --help    # agent config, incl. CURLIX_AGENT_KEY
```

## Ports

Only the gateway operator exposes public listeners. A customer running the
agent needs outbound TCP access to the gateway endpoint in the enrollment
key; the customer network does not need an inbound listener. Do not expose the
internal dispatch or native-session ports directly to the internet.

Public gateway listeners, as deployed by Curlix:

| Port | Traffic |
| --- | --- |
| `8010` | Agent endpoint. Agent, control-plane, and native-session connections, SNI-routed (`enroll.*`, `gateway.*`). |
| `15433` | PostgreSQL native clients (pgAdmin, `psql`) |
| `13306` | MySQL native clients |
| `27019` | MongoDB native clients (`mongosh`) |
| `16443` | Kubernetes native clients (`kubectl`) |

Internal gateway listeners (env-configured, off unless set; not published
when the 8010 mux is on):

| Port | Traffic |
| --- | --- |
| `7102` | Agent dispatch (bearer) |
| `7202` | Control-plane dispatch (bearer) |
| `7100` / `7101` | Agent mTLS data / enroll — only when mTLS data plane is enabled |
| `7200` / `7201` | Control-plane mTLS data / enroll |
| `18010` | Native-session listener behind the mux |

Inside the gateway container the wire listeners bind `15432` (PostgreSQL),
`13306` (MySQL), `27018` (MongoDB), and `16443` (Kubernetes); the deployment
maps the public ports above onto them.

## Gateway configuration

The agent is normally operated by the customer. The gateway can be operated
by Curlix or a self-hosting operator; self-hosting requires the TLS certificates,
listener exposure, and control-plane integration described by the deployment
configuration. All configuration is by environment variable, and each role
documents its own:

```bash
curlix gateway --help   # CURLIX_GATEWAY_* wire/mux config
curlix agent --help          # agent config, incl. CURLIX_AGENT_KEY
```

| Host | Traffic |
| --- | --- |
| `enroll.curlix.io:8010` | Agent dispatch + native tunnel (ALPN) |
| `gateway.curlix.io:8010` | Control-plane dispatch |
| `<org>.gateway.curlix.io` | Native clients, on the protocol ports |

No other dispatch host — it fails closed.

Dispatch environment variables:

| Side | Variables |
| --- | --- |
| Agent | `CURLIX_AGENT_GATEWAY_ADDR`, `CURLIX_AGENT_GATEWAY_ENROLL_ADDR`, `CURLIX_AGENT_GATEWAY_ENROLLMENT_TOKEN`, `CURLIX_AGENT_GATEWAY_AGENT_ID`, `CURLIX_AGENT_GATEWAY_MAX_SESSIONS`, `CURLIX_AGENT_GATEWAY_TARGETS`, `CURLIX_AGENT_GATEWAY_DB_USER`, `CURLIX_AGENT_GATEWAY_DB_PASSWORD`, `CURLIX_AGENT_GATEWAY_TLS_DIR`, `CURLIX_AGENT_GATEWAY_IDENTITY_SECRET_ARN`, `CURLIX_AGENT_GATEWAY_AUTO`, `CURLIX_AGENT_NATIVE_MTLS_CA_BUNDLE_PEM`/`_FILE` |
| Gateway | `CURLIX_GATEWAY_DISPATCH_BEARER_PORT`, `CURLIX_GATEWAY_DISPATCH_PORT`, `CURLIX_GATEWAY_DISPATCH_ENROLL_PORT`, `CURLIX_GATEWAY_DISPATCH_TOKEN`, `CURLIX_GATEWAY_DISPATCH_DNS`, `CURLIX_GATEWAY_DISPATCH_EVENT_TIMEOUT`, `CURLIX_GATEWAY_DISPATCH_CA_CERT_PEM`, `CURLIX_GATEWAY_DISPATCH_CA_CERT_FILE`, `CURLIX_GATEWAY_DISPATCH_CA_KEY_PEM`, `CURLIX_GATEWAY_DISPATCH_CA_KEY_FILE`, `CURLIX_GATEWAY_DISPATCH_SERVER_CERT_PEM`, `CURLIX_GATEWAY_DISPATCH_SERVER_CERT_FILE`, `CURLIX_GATEWAY_DISPATCH_SERVER_KEY_PEM`, `CURLIX_GATEWAY_DISPATCH_SERVER_KEY_FILE`, `CURLIX_GATEWAY_AGENT_CERT_TTL_DAYS`, `CURLIX_GATEWAY_AGENT_ENROLLMENT_TOKENS` |
| Helm | `gateway.addr`, `gateway.enrollAddr` |
| CloudFormation | `CurlixGatewayAddr`, `CurlixGatewayTargetsJson` |

Mux and listeners:

- `CURLIX_GATEWAY_MUX_LISTEN=:8010` — public SNI mux.
- `CURLIX_GATEWAY_AGENT_LISTEN=:18010` — native-session listener, internal
  behind the mux. mTLS client certificates required; no bearer-token
  registration.
- Dispatch listeners open only when their port variables are set
  (`CURLIX_AGENT_GATEWAY_BEARER_PORT`,
  `CURLIX_GATEWAY_DISPATCH_BEARER_PORT`, and the mTLS/enroll ports in
  `gateway --help`).
