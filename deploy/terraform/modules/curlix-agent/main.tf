locals {
  chart_path = var.chart_path != null ? var.chart_path : "${path.module}/../../../helm/curlix-agent"

  base_values = {
    replicaCount = 1
    image = {
      repository = var.image_repository
      tag        = var.image_tag
      pullPolicy = "IfNotPresent"
    }
    connection = {
      agentKey     = var.agent_key
      orgId        = var.org_id
      agentGateway = var.agent_gateway
      agentId      = var.agent_id
      existingSecret = {
        name = var.existing_secret_name
        key  = var.existing_secret_key
      }
      skipServerCertVerification = false
    }
    gateway = {
      enabled    = true
      addr       = var.gateway_addr
      enrollAddr = var.agent_gateway
    }
    k8sApi = {
      enabled = var.enable_kubernetes_broker
    }
    k8sExec = {
      enabled = var.enable_kubernetes_broker
    }
    serviceAccount = {
      create         = true
      automountToken = var.enable_kubernetes_broker
    }
    rbac = {
      create = var.enable_kubernetes_broker
      scope  = var.rbac_scope
      rules = [
        {
          apiGroups = [""]
          resources = ["pods", "pods/log", "services", "events"]
          verbs     = ["get", "list", "watch"]
        },
        {
          apiGroups = ["apps"]
          resources = ["deployments", "replicasets", "statefulsets", "daemonsets"]
          verbs     = ["get", "list", "watch"]
        },
      ]
    }
    networkPolicy = {
      enabled      = var.network_policy_enabled
      gatewayCidrs = var.gateway_cidrs
      httpsCidrs   = var.https_cidrs
      extraEgress  = var.extra_egress
    }
  }
}

resource "kubernetes_namespace_v1" "this" {
  count = var.create_namespace ? 1 : 0
  metadata {
    name = var.namespace
    labels = merge(var.labels, {
      "pod-security.kubernetes.io/enforce" = "restricted"
      "pod-security.kubernetes.io/audit"   = "restricted"
      "pod-security.kubernetes.io/warn"    = "restricted"
    })
  }
}

resource "helm_release" "this" {
  name             = var.release_name
  namespace        = var.namespace
  chart            = local.chart_path
  create_namespace = false
  atomic           = true
  cleanup_on_fail  = true
  wait             = true
  timeout          = 600

  values = compact([
    yamlencode(local.base_values),
    var.extra_values_yaml,
  ])

  depends_on = [kubernetes_namespace_v1.this]

  lifecycle {
    precondition {
      condition     = (var.existing_secret_name != "") != (var.agent_key != "")
      error_message = "Set exactly one of existing_secret_name (preferred) or agent_key (demo only)."
    }
    precondition {
      condition     = var.existing_secret_name == "" || (var.org_id != "" && var.agent_gateway != "" && var.gateway_addr != "")
      error_message = "With existing_secret_name, org_id, agent_gateway, and gateway_addr are required because the chart cannot derive them from the key."
    }
    precondition {
      condition     = !var.network_policy_enabled || length(var.gateway_cidrs) > 0
      error_message = "network_policy_enabled requires gateway_cidrs; refusing a policy that blocks the gateway or allows everything."
    }
  }
}
