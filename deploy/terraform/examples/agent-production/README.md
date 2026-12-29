# Curlix Agent — production Terraform example

1. Enroll an agent in Curlix; note the org id, agent id, and the exact
   enroll/gateway hosts in the key.
2. Create Secret `curlix-agent-key` in namespace `curlix` through your
   secret manager (External Secrets / Sealed Secrets / Vault), key
   `CURLIX_AGENT_KEY`. Example shape only — do not commit a real key:

   ```yaml
   apiVersion: v1
   kind: Secret
   metadata:
     name: curlix-agent-key
     namespace: curlix
   type: Opaque
   stringData:
     CURLIX_AGENT_KEY: "<key-from-curlix>"
   ```

3. Copy `terraform.tfvars.example` to `terraform.tfvars`, replace values.
4. `terraform init && terraform plan` — read the plan, then apply through
   your normal change process.

The agent dials out on TCP 8010; no Ingress is created. The NetworkPolicy
allows DNS, the gateway CIDR on 8010, and one database CIDR/port. Verify
your CNI enforces NetworkPolicy. The image is private until Curlix
publishes it; arrange registry pull access through your platform.
