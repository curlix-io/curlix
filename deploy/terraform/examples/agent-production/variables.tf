variable "kubeconfig_path" {
  description = "Path to kubeconfig for the target cluster."
  type        = string
  default     = "~/.kube/config"
}

variable "image_tag" {
  description = "Pinned Curlix release tag paired with the chart."
  type        = string
  default     = "0.3.0"
}

variable "org_id" {
  description = "Organization id from enrollment."
  type        = string
}

variable "agent_gateway" {
  description = "Enroll endpoint host:port from the enrollment key."
  type        = string
}

variable "gateway_addr" {
  description = "Gateway dispatch endpoint host:port from enrollment."
  type        = string
}

variable "agent_id" {
  description = "Stable agent instance id."
  type        = string
}

variable "gateway_cidrs" {
  description = "Gateway endpoint CIDR(s) allowed on TCP 8010."
  type        = list(string)
}

variable "https_cidrs" {
  description = "Optional scoped CIDRs allowed on TCP 443."
  type        = list(string)
  default     = []
}

variable "database_cidr" {
  description = "The one private database CIDR this agent may reach, e.g. 10.0.3.20/32."
  type        = string
}

variable "database_port" {
  description = "Database port."
  type        = number
  default     = 5432
}
