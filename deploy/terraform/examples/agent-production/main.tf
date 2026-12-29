terraform {
  required_version = ">= 1.5.0"
  required_providers {
    helm = {
      source  = "hashicorp/helm"
      version = ">= 2.12.0, < 3.0.0"
    }
    kubernetes = {
      source  = "hashicorp/kubernetes"
      version = ">= 2.25.0, < 3.0.0"
    }
  }
  # Configure your organization's remote, encrypted, locked backend here.
}

# Providers use your existing kubeconfig / cloud identity. Configure them
# for your cluster; do not commit credentials.
provider "kubernetes" {
  config_path = var.kubeconfig_path
}

provider "helm" {
  kubernetes {
    config_path = var.kubeconfig_path
  }
}

module "curlix_agent" {
  source = "../../modules/curlix-agent"

  namespace            = "curlix"
  create_namespace     = true
  image_tag            = var.image_tag
  existing_secret_name = "curlix-agent-key"
  org_id               = var.org_id
  agent_gateway        = var.agent_gateway
  gateway_addr         = var.gateway_addr
  agent_id             = var.agent_id

  enable_kubernetes_broker = false
  rbac_scope               = "namespace"

  network_policy_enabled = true
  gateway_cidrs          = var.gateway_cidrs
  https_cidrs            = var.https_cidrs
  extra_egress = [
    {
      to    = [{ ipBlock = { cidr = var.database_cidr } }]
      ports = [{ protocol = "TCP", port = var.database_port }]
    }
  ]
}
