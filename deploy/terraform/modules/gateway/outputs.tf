output "namespace" {
  description = "Namespace the gateway runs in."
  value       = var.namespace
}

output "service_name" {
  description = "Gateway Service name."
  value       = kubernetes_service_v1.this.metadata[0].name
}

output "service_ports" {
  description = "Exposed gateway ports (name => port)."
  value       = local.ports
}
