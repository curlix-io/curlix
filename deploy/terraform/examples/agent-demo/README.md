# Curlix Agent — demo Terraform example

Short-lived evaluation in an isolated namespace only.

```bash
export TF_VAR_agent_key="<key-from-curlix>"
terraform init
terraform plan
terraform apply
```

The key is stored in Terraform state in this demo path. Destroy the demo
and rotate/revoke the key afterwards. For production use
[`../agent-production`](../agent-production).
