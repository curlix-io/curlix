variable "kubeconfig_path" {
  type    = string
  default = "~/.kube/config"
}

variable "image_tag" {
  type    = string
  default = "0.3.3"
}

variable "agent_key" {
  description = "Enrollment key. Supply with TF_VAR_agent_key, never in a committed file."
  type        = string
  sensitive   = true
}
