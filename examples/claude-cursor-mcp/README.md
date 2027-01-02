# Claude, Cursor, and generic MCP clients

Copy-paste setup for an MCP client talking to Curlix. Placeholders only:
replace `<your-curlix-host>` with the host shown in your deployment
(MCP -> Connect your agent in Curlix Cloud, or your self-hosted endpoint).
Do not paste a credential into a config file you commit.

Scope, stated plainly: on governed paths, reads return with configured
masking applied to supported results. A write, DDL statement, or a call
Curlix cannot prove is read-only is held for a human decision before it
runs. Masking and approval cover the governed path and configured rules;
traffic that bypasses Curlix is outside that scope.

## Before you start

- A Curlix account you can sign in with in the browser, in the
  organization the agent should act in.
- The MCP endpoint from your deployment: `https://<your-curlix-host>/api/v1/mcp`
  (streamable HTTP). Copy it from the console rather than typing it.
- No `Authorization` header in interactive client config. A stale token
  header can suppress OAuth sign-in in some clients; remove it first.

## Claude Code

```bash
claude mcp add --transport http curlix https://<your-curlix-host>/api/v1/mcp
```

Then run `/mcp` inside Claude Code, select `curlix`, and choose
Authenticate. Your browser opens the Curlix consent page. Project config
equivalent: [`claude-code.mcp.json`](claude-code.mcp.json) — copy its
contents into `.mcp.json` in your project.

## Cursor

Copy [`cursor.mcp.json`](cursor.mcp.json) into `~/.cursor/mcp.json`
(or `.cursor/mcp.json` in a project), then click Connect/Login next to
`curlix` in Cursor MCP settings. Your browser opens the consent page.

## Claude (chat) and other hosted clients

Add a custom MCP server with the endpoint URL and a name
(`Curlix`), choose OAuth sign-in, and keep automatic client registration
if the client offers it. Hosted chat clients connect from their
provider's infrastructure, so the endpoint must be reachable over public
HTTPS on port 443. A localhost or private endpoint suits local clients
such as Claude Code or Cursor only.

## Generic MCP client

Any OAuth-capable client: add the endpoint as a remote streamable-HTTP
server with no `Authorization` header — see
[`generic-mcp.json`](generic-mcp.json). The client discovers the
authorization server, registers itself, and opens browser sign-in.

Headless/CI clients that cannot open a browser use an API key from
Settings -> API Keys, sent server-side as a bearer token and kept in a
secret manager. Scope the key to the smallest group that reaches the
resources it needs, and deactivate it if a machine is lost. Prefer OAuth
for interactive clients.

## Exact-call approval and masking flow

```text
Agent proposes one exact call (tool + arguments)
        |
        v
Curlix checks identity, organization, policy, and risk for that call
        |
        +-- Provably read-only --> runs on the governed path
        |                          result returns with configured
        |                          masking on supported results
        |
        +-- Write / DDL / unproven --> held: pending_approval
        |                              a different authorized human
        |                              approves or denies in Curlix
        |                              |
        |                              +-- Denied or expired: does not run
        |                              +-- Approved: agent retries the
        |                                  identical call; approval is
        |                                  single-use and bound to that
        |                                  exact call
        v
Call and outcome recorded in Activity under the caller's identity
```

Rules that matter:

1. A changed statement is a new call. It does not run under an earlier
   approval; it needs its own decision.
2. The requester does not approve their own held call where separation
   of duties is configured.
3. `pending_approval` is a hold, not an error to retry blindly. Wait for
   the decision, then retry the identical call once.
4. Example read result on a governed path, with email masking configured:

   ```text
   name  | contact
   ------+---------
   Ada   | [EMAIL]
   Grace | [EMAIL]
   ```

5. Example held write: `DELETE FROM customers WHERE id = 42;` returns
   `pending_approval` with a review link and does not reach the database
   unless approved and retried identically.

## Verify

- The client lists the Curlix tools; compare with the count your
  deployment's Connect panel states.
- A read returns masked values where masking is configured.
- A test write in a non-production resource returns `pending_approval`,
  and completes only after approval plus the identical retry.
- Both calls appear in Activity under your identity.
- The client appears under Connected agents with scope and expiry;
  Revoke there ends its access.

## Related

- [MCP listener](../../docs/mcp-listener.md)
- [Connect a database](../../docs/connect-database.md)
- [Troubleshooting](../../docs/troubleshooting.md)
