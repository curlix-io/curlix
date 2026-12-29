terraform {
  required_version = ">= 1.5.0"
  required_providers {
    kubernetes = {
      source  = "hashicorp/kubernetes"
      version = ">= 2.25.0, < 3.0.0"
    }
  }
  # Configure your organization's remote, encrypted, locked backend here.
}

provider "kubernetes" {
  config_path = var.kubeconfig_path
}

# Self-hosted gateway only. Most customers use Curlix Cloud and deploy only
# the agent. Create Secret "gateway-secrets" through your secret manager
# first, with the dispatch/control-plane credentials and TLS material your
# topology requires (docs/CONFIGURATION.md, curlix gateway --help).
module "gateway" {
  source = "../../modules/gateway"

  namespace            = "curlix"
  create_namespace     = true
  image_tag            = var.image_tag
  replicas             = 1
  existing_secret_name = "gateway-secrets"

  env = {
    CURLIX_GATEWAY_MUX_LISTEN = ":8010"
  }

  # ClusterIP by default. To expose to agents outside the cluster, set
  # LoadBalancer AND scope service_source_ranges to agent egress addresses.
  service_type          = var.service_type
  service_source_ranges = var.service_source_ranges

  network_policy_enabled = true
  allowed_ingress_cidrs  = var.allowed_ingress_cidrs
}
