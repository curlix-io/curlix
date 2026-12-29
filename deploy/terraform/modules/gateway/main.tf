locals {
  image = var.image_digest != "" ? "${var.image_repository}:${var.image_tag}@${var.image_digest}" : "${var.image_repository}:${var.image_tag}"
  selector_labels = {
    "app.kubernetes.io/name"     = var.name
    "app.kubernetes.io/instance" = var.name
  }
  labels = merge(var.labels, local.selector_labels, {
    "app.kubernetes.io/managed-by" = "terraform"
  })
  ports = merge({ mux = 8010 }, var.native_ports)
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

resource "kubernetes_service_account_v1" "this" {
  metadata {
    name      = var.name
    namespace = var.namespace
    labels    = local.labels
  }
  automount_service_account_token = false
  depends_on                      = [kubernetes_namespace_v1.this]
}

# No Role/ClusterRole is created: the gateway needs no Kubernetes API access.
# If your topology proves otherwise, add the narrowest rule in your root
# module and document why.

resource "kubernetes_deployment_v1" "this" {
  metadata {
    name      = var.name
    namespace = var.namespace
    labels    = local.labels
  }
  spec {
    replicas = var.replicas
    selector {
      match_labels = local.selector_labels
    }
    template {
      metadata {
        labels = local.selector_labels
      }
      spec {
        service_account_name            = kubernetes_service_account_v1.this.metadata[0].name
        automount_service_account_token = false
        security_context {
          run_as_non_root = true
          run_as_user     = 10001
          run_as_group    = 10001
          fs_group        = 10001
          seccomp_profile {
            type = "RuntimeDefault"
          }
        }
        container {
          name              = "gateway"
          image             = local.image
          image_pull_policy = "IfNotPresent"
          args              = ["gateway"]
          security_context {
            allow_privilege_escalation = false
            read_only_root_filesystem  = true
            capabilities {
              drop = ["ALL"]
            }
          }
          dynamic "port" {
            for_each = local.ports
            content {
              name           = port.key
              container_port = port.value
              protocol       = "TCP"
            }
          }
          dynamic "env" {
            for_each = var.env
            content {
              name  = env.key
              value = env.value
            }
          }
          env_from {
            secret_ref {
              name = var.existing_secret_name
            }
          }
          # TCP probe on the mux port: the gateway exposes no HTTP health
          # endpoint this module can assume.
          startup_probe {
            tcp_socket {
              port = 8010
            }
            period_seconds    = 5
            failure_threshold = 24
          }
          readiness_probe {
            tcp_socket {
              port = 8010
            }
            period_seconds    = 10
            failure_threshold = 3
          }
          liveness_probe {
            tcp_socket {
              port = 8010
            }
            period_seconds    = 30
            failure_threshold = 3
          }
          resources {
            requests = var.resources.requests
            limits   = var.resources.limits
          }
          volume_mount {
            name       = "tmp"
            mount_path = "/tmp"
          }
          volume_mount {
            name       = "home"
            mount_path = "/home/curlix"
          }
        }
        volume {
          name = "tmp"
          empty_dir {}
        }
        volume {
          name = "home"
          empty_dir {}
        }
      }
    }
  }
  depends_on = [kubernetes_namespace_v1.this]
}

resource "kubernetes_service_v1" "this" {
  metadata {
    name      = var.name
    namespace = var.namespace
    labels    = local.labels
  }
  spec {
    type                        = var.service_type
    selector                    = local.selector_labels
    load_balancer_source_ranges = var.service_type == "LoadBalancer" ? var.service_source_ranges : null
    dynamic "port" {
      for_each = local.ports
      content {
        name        = port.key
        port        = port.value
        target_port = port.value
        protocol    = "TCP"
      }
    }
  }
  depends_on = [kubernetes_namespace_v1.this]

  lifecycle {
    precondition {
      condition     = var.service_type != "LoadBalancer" || length(var.service_source_ranges) > 0
      error_message = "LoadBalancer requires service_source_ranges scoped to agent egress addresses; refusing an unrestricted public gateway."
    }
  }
}

resource "kubernetes_network_policy_v1" "this" {
  count = var.network_policy_enabled ? 1 : 0
  metadata {
    name      = var.name
    namespace = var.namespace
    labels    = local.labels
  }
  spec {
    pod_selector {
      match_labels = local.selector_labels
    }
    policy_types = ["Ingress", "Egress"]

    ingress {
      dynamic "from" {
        for_each = var.allowed_ingress_cidrs
        content {
          ip_block {
            cidr = from.value
          }
        }
      }
      dynamic "ports" {
        for_each = local.ports
        content {
          protocol = "TCP"
          port     = tostring(ports.value)
        }
      }
    }

    # Additional ingress peers / control-plane egress belong in a second
    # NetworkPolicy in the root module, scoped exactly. See README.

    egress {
      to {
        namespace_selector {
          match_labels = {
            "kubernetes.io/metadata.name" = "kube-system"
          }
        }
        pod_selector {
          match_labels = {
            "k8s-app" = "kube-dns"
          }
        }
      }
      ports {
        protocol = "UDP"
        port     = "53"
      }
      ports {
        protocol = "TCP"
        port     = "53"
      }
    }
  }
  depends_on = [kubernetes_namespace_v1.this]
}
