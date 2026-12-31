variable "namespace" {
  description = "Namespace for the Curlix Agent."
  type        = string
  default     = "curlix"
}

variable "create_namespace" {
  description = "Create the namespace with restricted Pod Security labels. Set false if your platform manages namespaces."
  type        = bool
  default     = true
}

variable "release_name" {
  description = "Helm release name."
  type        = string
  default     = "curlix-agent"
}

variable "chart_path" {
  description = "Path to the curlix-agent Helm chart in this repo, relative to the root module. Null uses the in-repo default relative to this module."
  type        = string
  default     = null
}

variable "image_repository" {
  description = "Agent image repository."
  type        = string
  default     = "ghcr.io/curlix-io/curlix"
}

variable "image_tag" {
  description = "Pinned image tag paired with the chart release. Floating tags are rejected."
  type        = string
  default     = "0.3.5"
  validation {
    condition     = var.image_tag != "latest" && length(trimspace(var.image_tag)) > 0
    error_message = "image_tag must be a pinned release tag, not \"latest\"."
  }
}

variable "existing_secret_name" {
  description = "Name of a pre-created Secret holding the enrollment key. Preferred in production; the key never enters Terraform state."
  type        = string
  default     = ""
}

variable "existing_secret_key" {
  description = "Key inside existing_secret_name that holds the enrollment DSN."
  type        = string
  default     = "CURLIX_AGENT_KEY"
}

variable "agent_key" {
  description = "Enrollment key DSN. Demo only: Terraform stores sensitive values in state. Prefer existing_secret_name."
  type        = string
  sensitive   = true
  default     = ""
}

variable "org_id" {
  description = "Organization id. Required with existing_secret_name when the chart cannot derive it from the key."
  type        = string
  default     = ""
}

variable "agent_gateway" {
  description = "Enroll endpoint host:port from the enrollment key, e.g. enroll.example.com:8010. Required with existing_secret_name."
  type        = string
  default     = ""
}

variable "gateway_addr" {
  description = "Gateway dispatch endpoint host:port, e.g. gateway.example.com:8010. Required with existing_secret_name."
  type        = string
  default     = ""
}

variable "agent_id" {
  description = "Stable agent instance id."
  type        = string
  default     = ""
}

variable "enable_kubernetes_broker" {
  description = "Enable in-cluster Kubernetes API proxy + exec broker. Mounts a ServiceAccount token and creates RBAC; enable only if this agent brokers its own cluster."
  type        = bool
  default     = false
}

variable "rbac_scope" {
  description = "RBAC scope when the Kubernetes broker is enabled: namespace (least privilege) or cluster."
  type        = string
  default     = "namespace"
  validation {
    condition     = contains(["namespace", "cluster"], var.rbac_scope)
    error_message = "rbac_scope must be \"namespace\" or \"cluster\"."
  }
}

variable "network_policy_enabled" {
  description = "Render the chart NetworkPolicy (default-deny ingress, scoped egress). Requires gateway_cidrs."
  type        = bool
  default     = false
}

variable "gateway_cidrs" {
  description = "CIDRs of the gateway endpoint from the enrollment key, allowed on TCP 8010."
  type        = list(string)
  default     = []
}

variable "https_cidrs" {
  description = "Optional scoped CIDRs allowed on TCP 443. Empty means no HTTPS egress."
  type        = list(string)
  default     = []
}

variable "extra_egress" {
  description = "Raw NetworkPolicy egress rules for the private resources this agent may reach."
  type        = any
  default     = []
}

variable "extra_values_yaml" {
  description = "Additional Helm values YAML, merged last. Do not put secrets here; they land in state and the Helm release record."
  type        = string
  default     = ""
}

variable "labels" {
  description = "Extra labels for the namespace."
  type        = map(string)
  default     = {}
}
