variable "subscription_id" {
  description = "Subscription that holds the target key vaults."
  type        = string
}

variable "honey_apps" {
  description = "Map of decoy id => app registration display name. From build/infra/azure-honey-identity.auto.tfvars.json."
  type        = map(string)
  default     = {}
}

variable "kv_secrets" {
  description = "Honey secrets to create: decoy_id, secret_name, vault_name, resource_group."
  type = list(object({
    decoy_id       = string
    secret_name    = string
    vault_name     = string
    resource_group = string
  }))
  default = []
}

variable "manage_diagnostics" {
  description = "Create AuditEvent diagnostic settings on the target vaults."
  type        = bool
  default     = false
}

variable "log_analytics_workspace_id" {
  description = "Workspace resource ID for Key Vault diagnostics (when manage_diagnostics = true)."
  type        = string
  default     = null
}

variable "tags" {
  type    = map(string)
  default = { owner = "platform" }
}
