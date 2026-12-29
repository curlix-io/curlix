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
}

provider "kubernetes" {
  config_path = var.kubeconfig_path
}

provider "helm" {
  kubernetes {
    config_path = var.kubeconfig_path
  }
}

# DEMO ONLY. The key passes through Terraform state; use an isolated
# namespace/cluster, then destroy and rotate the key. Production uses
# ../agent-production with a pre-created Secret.
module "curlix_agent" {
  source = "../../modules/curlix-agent"

  namespace                = "curlix-demo"
  create_namespace         = true
  image_tag                = var.image_tag
  agent_key                = var.agent_key
  enable_kubernetes_broker = false
  network_policy_enabled   = false
}
