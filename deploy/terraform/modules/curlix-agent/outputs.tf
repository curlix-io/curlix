output "namespace" {
  description = "Namespace the agent runs in."
  value       = var.namespace
}

output "release_name" {
  description = "Helm release name."
  value       = helm_release.this.name
}

output "service_account_name" {
  description = "ServiceAccount created by the chart (release-derived name; verify with kubectl if you override chart naming values)."
  value       = var.release_name
}
