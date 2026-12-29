variable "kubeconfig_path" {
  type    = string
  default = "~/.kube/config"
}

variable "image_tag" {
  type    = string
  default = "0.3.1"
}

variable "service_type" {
  type    = string
  default = "ClusterIP"
}

variable "service_source_ranges" {
  type    = list(string)
  default = []
}

variable "allowed_ingress_cidrs" {
  description = "CIDRs allowed to reach the gateway on TCP 8010."
  type        = list(string)
  default     = []
}
