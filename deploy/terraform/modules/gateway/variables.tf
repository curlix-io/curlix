variable "namespace" {
  description = "Namespace for the Curlix Gateway."
  type        = string
  default     = "gateway"
}

variable "create_namespace" {
  description = "Create the namespace with restricted Pod Security labels."
  type        = bool
  default     = true
}

variable "name" {
  description = "Workload name."
  type        = string
  default     = "gateway"
}

variable "image_repository" {
  description = "Gateway image repository (same image as the agent, gateway role argument)."
  type        = string
  default     = "ghcr.io/curlix-io/curlix"
}

variable "image_tag" {
  description = "Pinned image tag. Floating tags are rejected."
  type        = string
  default     = "0.3.6"
  validation {
    condition     = var.image_tag != "latest" && length(trimspace(var.image_tag)) > 0
    error_message = "image_tag must be a pinned release tag, not \"latest\"."
  }
}

variable "image_digest" {
  description = "Optional image digest (sha256:...) to pin content, appended to the tag reference."
  type        = string
  default     = ""
}

variable "replicas" {
  description = "Gateway replicas. Keep 1 unless you have verified your gateway topology supports more."
  type        = number
  default     = 1
  validation {
    condition     = var.replicas >= 1 && var.replicas <= 3
    error_message = "replicas must be between 1 and 3."
  }
}

variable "existing_secret_name" {
  description = "Pre-created Secret with gateway credentials/certificates (dispatch token, TLS material, control-plane settings). Required; this module never creates secret values."
  type        = string
  validation {
    condition     = length(trimspace(var.existing_secret_name)) > 0
    error_message = "existing_secret_name is required; create the Secret through your secret manager first."
  }
}

variable "env" {
  description = "Non-secret gateway environment, e.g. CURLIX_GATEWAY_MUX_LISTEN. Secrets belong in existing_secret_name, never here."
  type        = map(string)
  default = {
    CURLIX_GATEWAY_MUX_LISTEN = ":8010"
  }
}

variable "service_type" {
  description = "Service type for the gateway endpoint. ClusterIP by default; LoadBalancer exposure is a deliberate operator decision."
  type        = string
  default     = "ClusterIP"
  validation {
    condition     = contains(["ClusterIP", "LoadBalancer", "NodePort"], var.service_type)
    error_message = "service_type must be ClusterIP, LoadBalancer, or NodePort."
  }
}

variable "service_source_ranges" {
  description = "LoadBalancer source ranges. Required in practice when service_type is LoadBalancer; scope to agent egress addresses."
  type        = list(string)
  default     = []
}

variable "native_ports" {
  description = "Optional native-client ports to expose on the Service, as name => port. Empty exposes only 8010. Do not expose internal dispatch ports."
  type        = map(number)
  default     = {}
}

variable "network_policy_enabled" {
  description = "Render a NetworkPolicy: ingress only on declared ports from allowed sources, egress DNS + declared rules."
  type        = bool
  default     = true
}

variable "allowed_ingress_cidrs" {
  description = "CIDRs allowed to reach gateway ports. Empty with NetworkPolicy enabled allows no ipBlock ingress (add namespace/pod rules in a second NetworkPolicy)."
  type        = list(string)
  default     = []
}

variable "resources" {
  description = "Container resources."
  type = object({
    requests = object({ cpu = string, memory = string })
    limits   = object({ cpu = string, memory = string })
  })
  default = {
    requests = { cpu = "250m", memory = "256Mi" }
    limits   = { cpu = "500m", memory = "512Mi" }
  }
}

variable "labels" {
  description = "Extra labels."
  type        = map(string)
  default     = {}
}
