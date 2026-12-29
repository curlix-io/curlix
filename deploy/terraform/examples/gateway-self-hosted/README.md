# Curlix Gateway — self-hosted Terraform example

For operators running their own gateway. Most customers use Curlix Cloud
and deploy only the agent.

Before apply: create Secret `gateway-secrets` in namespace
`curlix` through your secret manager with the credentials and TLS
material your topology requires, and arrange DNS for the enroll/gateway
hosts agents will dial. This example creates neither.

Only TCP 8010 is exposed. Internal dispatch ports stay internal. Add
control-plane egress as a second, exactly-scoped NetworkPolicy in your
root module; the module policy allows DNS egress only and fails closed.
