{{- define "curlix-agent.name" -}}
{{- .Chart.Name -}}
{{- end -}}

{{- define "curlix-agent.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default (include "curlix-agent.name" .) .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- /* The single-string curlix://org:token@host?agent_id=..&ca=.. DSN (curlix:// + agent_id=) (internal/config/dsn.go
     in curlix-io/curlix) — the agent's whole identity, minted by Curlix Administration →
     Agents (curlix_agents.py's _curlix_agent_key), reused as an opaque bearer
     credential. Input to every dsn* helper below. */ -}}
{{- define "curlix-agent.primaryDsn" -}}
{{- .Values.connection.agentKey -}}
{{- end -}}

{{- /* Decodes one field out of a curlix://  DSN (passed as the template context via `include
     ... .`). Returns "" for an empty/unset DSN — every caller treats that as "fall back to the
     discrete field," not a parse error, so a chart that never sets agentKey works the same way. */ -}}
{{- define "curlix-agent.dsnOrgId" -}}
{{- if . -}}
{{- $userinfo := . | replace "curlix://" "" | replace "curlix://" "" | splitList "@" | first -}}
{{- splitList ":" $userinfo | first -}}
{{- end -}}
{{- end -}}

{{- define "curlix-agent.dsnHost" -}}
{{- if . -}}
{{- $afterAt := . | replace "curlix://" "" | replace "curlix://" "" | splitList "@" | rest | join "@" -}}
{{- splitList "?" $afterAt | first -}}
{{- end -}}
{{- end -}}

{{- define "curlix-agent.dsnAgentId" -}}
{{- if . -}}
{{- $m := regexFind "[?&](agent_id|agent_id)=([^&]*)" . -}}
{{- if $m -}}{{- regexReplaceAll "[?&](agent_id|agent_id)=" $m "" -}}{{- end -}}
{{- end -}}
{{- end -}}

{{- define "curlix-agent.dsnCaBundlePem" -}}
{{- if . -}}
{{- $m := regexFind "[?&]ca=([^&]*)" . -}}
{{- if $m -}}{{- regexReplaceAll "[?&]ca=" $m "" | b64dec -}}{{- end -}}
{{- end -}}
{{- end -}}

{{- /* True when a CA bundle is available for ca-configmap.yaml to render — either an explicit
     connection.caBundlePem, or one embedded in the agentKey DSN's ca= query
     param (see curlix-agent.primaryDsn above). */ -}}
{{- define "curlix-agent.hasCaBundle" -}}
{{- if or .Values.connection.caBundlePem (and (include "curlix-agent.primaryDsn" .) (regexFind "[?&]ca=" (include "curlix-agent.primaryDsn" .))) -}}
true
{{- end -}}
{{- end -}}

{{- define "curlix-agent.labels" -}}
app.kubernetes.io/name: {{ include "curlix-agent.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version }}
{{- end -}}

{{- define "curlix-agent.selectorLabels" -}}
app.kubernetes.io/name: {{ include "curlix-agent.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "curlix-agent.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "curlix-agent.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{- define "curlix-agent.agentId" -}}
{{- $dsnAgentId := include "curlix-agent.dsnAgentId" (include "curlix-agent.primaryDsn" .) -}}
{{- .Values.connection.agentId | default $dsnAgentId | default (include "curlix-agent.fullname" .) -}}
{{- end -}}

{{- define "curlix-agent.orgId" -}}
{{- .Values.connection.orgId | default (include "curlix-agent.dsnOrgId" (include "curlix-agent.primaryDsn" .)) -}}
{{- end -}}

{{- /* Bearer data-plane ports (see docs/design/kubernetes-access-broker.md §12.1: no cert-based enrollment path). */ -}}
{{- define "curlix-agent.agentGateway" -}}
{{- $dsnHost := include "curlix-agent.dsnHost" (include "curlix-agent.primaryDsn" .) -}}
{{- .Values.connection.agentGateway | default (ternary (printf "%s" (ternary $dsnHost (printf "%s:8010" $dsnHost) (contains ":" $dsnHost))) "" (ne $dsnHost "")) -}}
{{- end -}}

{{- define "curlix-agent.gatewayAddr" -}}
{{- $dsnHost := include "curlix-agent.dsnHost" (include "curlix-agent.primaryDsn" .) -}}
{{- .Values.gateway.addr | default (ternary (printf "%s" (ternary (replace "enroll." "gateway." $dsnHost) (printf "%s:8010" (replace "enroll." "gateway." $dsnHost)) (contains ":" $dsnHost))) "" (ne $dsnHost "")) -}}
{{- end -}}

{{/*
This chart is always stateless (connection.agentKey is the only identity model — see
values.yaml) — a plain Deployment, nothing self-issued or written to disk.
*/}}
{{- define "curlix-agent.stateless" -}}
true
{{- end -}}

{{/*
Shared fail-fast validations for the workload template. Extracted here (rather than left inline
in workload.yaml) so they're easy to find/audit in one place.
*/}}
{{- define "curlix-agent.validate" -}}
{{- if and .Values.connection.agentKey .Values.connection.existingSecret.name }}
{{- fail "set exactly one of connection.agentKey / connection.existingSecret.name, not both — ambiguous identity source." }}
{{- end }}
{{- if and (not .Values.connection.agentKey) (not .Values.connection.existingSecret.name) }}
{{- fail "connection.agentKey is required — the reusable bearer credential from Curlix Administration → Agents. There is no cert-based enrollment fallback (see values.yaml's connection.agentKey comment)." }}
{{- end }}
{{- if and .Values.nativeProxy.enabled (eq .Values.nativeProxy.mode "tunnel") (not (include "curlix-agent.orgId" .)) }}
{{- fail "nativeProxy.enabled with mode=tunnel requires connection.orgId, or an org id embedded in connection.agentKey's DSN — the tunnel agent config path (config.LoadAgent) needs CURLIX_AGENT_ORG_ID one way or another." }}
{{- end }}
{{- if and .Values.nativeProxy.enabled (eq .Values.nativeProxy.mode "listener") (not .Values.nativeProxy.listener.upstreamAddr) }}
{{- fail "nativeProxy.enabled with mode=listener requires nativeProxy.listener.upstreamAddr — the real database host:port this agent relays to." }}
{{- end }}
{{- if and .Values.k8sApi.enabled (not .Values.serviceAccount.create) (not .Values.serviceAccount.name) }}
{{- fail "k8sApi.enabled needs a ServiceAccount (with RBAC, via rbac.create=true or an equivalent externally-managed binding) to mint scoped per-session credentials against this cluster's API server — set serviceAccount.create=true or serviceAccount.name to an existing one." }}
{{- end }}
{{- if and .Values.k8sExec.enabled (not .Values.serviceAccount.create) (not .Values.serviceAccount.name) }}
{{- fail "k8sExec.enabled needs a ServiceAccount (with RBAC, via rbac.create=true or an equivalent externally-managed binding) — the generated in-cluster kubeconfig authenticates as this ServiceAccount, and rbac.rules is what scopes what kubectl_exec/k8s_token_request dispatch can actually do. Set serviceAccount.create=true or serviceAccount.name to an existing one." }}
{{- end }}
{{- if and .Values.nativeProxy.enabled (eq .Values.nativeProxy.mode "listener") (.Values.k8sApi.enabled) (eq (.Values.nativeProxy.listener.containerPort | int) (.Values.k8sApi.containerPort | int)) }}
{{- fail "nativeProxy.listener.containerPort and k8sApi.containerPort collide — pick distinct ports." }}
{{- end }}
{{- /* SECURITY: Warn about TLS verification skipping (dev/test only) */ -}}
{{- if .Values.connection.skipServerCertVerification }}
{{- fail "⚠️  SECURITY: connection.skipServerCertVerification is set to true. This disables TLS server certificate verification and creates MITM vulnerabilities. This flag is for development/testing ONLY. It must NEVER be true in production. Set to false immediately." }}
{{- end }}
{{- if .Values.nativeProxy.skipServerCertVerification }}
{{- fail "⚠️  SECURITY: nativeProxy.skipServerCertVerification is set to true. This disables TLS server certificate verification and creates MITM vulnerabilities. This flag is for development/testing ONLY. It must NEVER be true in production. Set to false immediately." }}
{{- end }}
{{- if and .Values.networkPolicy.enabled (not .Values.networkPolicy.gatewayCidrs) }}
{{- fail "networkPolicy.enabled requires networkPolicy.gatewayCidrs (the gateway endpoint CIDR(s) from your enrollment key) — refusing to render a policy that blocks the gateway or allows everything." }}
{{- end }}
{{- if not (has .Values.rbac.scope (list "cluster" "namespace")) }}
{{- fail "rbac.scope must be \"cluster\" or \"namespace\"." }}
{{- end }}
{{- if and (or (eq (include "curlix-agent.stateless" .) "true") .Values.connection.existingSecret.name) (gt (.Values.replicaCount | int) 1) }}
{{- fail "connection.agentKey (stateless mode) sets replicaCount > 1, but a single reusable bearer credential shared across replicas causes gateway-side connection flapping (the same failure mode the reference product's own single-string key docs warn about) — keep replicaCount at 1 in this mode, matching the reference product's own reference deployment." }}
{{- end }}
{{- end -}}

{{/*
Resolved nativeProxy.listener port — explicit override, or the agent binary's own per-dbType
default (matches internal/config/config.go's defaultListen: 15432 postgres, 13306 mysql,
27018 mongo), same convention the shared wire gateway's ports use.
*/}}
{{- define "curlix-agent.nativeListenerPort" -}}
{{- if .Values.nativeProxy.listener.containerPort }}
{{- .Values.nativeProxy.listener.containerPort -}}
{{- else if eq .Values.nativeProxy.listener.dbType "mysql" }}
{{- 13306 -}}
{{- else if eq .Values.nativeProxy.listener.dbType "mongo" }}
{{- 27018 -}}
{{- else }}
{{- 15432 -}}
{{- end }}
{{- end -}}
