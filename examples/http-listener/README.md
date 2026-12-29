# Managed-agent HTTP listener example

A vendor sandbox whose only allowed host is the Curlix Agent listener
calls a REST API through it. The listener authenticates the caller token to
an agent identity, enforces safety rules, masks the JSON response, holds
writes for approval, and audits every decision to stdout (no payloads).

## Run

```bash
python3 examples/http-listener/demo_api.py &          # upstream on :18081
DEMO_READER_TOKEN=reader-token-0123456789abcdef \
DEMO_WRITER_TOKEN=writer-token-0123456789abcdef \
DEMO_APPROVER_TOKEN=approver-token-0123456789abcd \
  curlix sidecar --config examples/http-listener/curlix.yaml
```

## Try it

```bash
# Read: masked email/ssn/phone in the response
curl -s -H "Authorization: Bearer reader-token-0123456789abcdef" \
  http://127.0.0.1:18080/customers

# Read-only caller write: 403 blocked_by_safety_rules
curl -s -X POST -H "Authorization: Bearer reader-token-0123456789abcdef" \
  -d '{"email":"x@example.com"}' http://127.0.0.1:18080/customers

# Writer write: 202 with approval_id; nothing reaches the upstream yet
curl -s -X POST -H "Authorization: Bearer writer-token-0123456789abcdef" \
  -d '{"name":"Grace Hopper","email":"grace@example.com"}' \
  http://127.0.0.1:18080/customers

# Approve (approver token): executes once, returns the masked response
curl -s -X POST -H "Authorization: Bearer approver-token-0123456789abcd" \
  http://127.0.0.1:18080/_curlix/approvals/<approval_id>/approve

# Poll status as the caller
curl -s -H "Authorization: Bearer writer-token-0123456789abcdef" \
  http://127.0.0.1:18080/_curlix/approvals/<approval_id>
```

Approvals are local to the Agent process in this release (in-memory,
TTL-bound, lost on restart — the write then never runs). There is no Cloud
Control Plane approval integration yet. See `docs/http-listener.md`.
