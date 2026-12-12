variable "subscription_id" {
  type = string
}

variable "log_analytics_workspace_id" {
  description = "Resource ID of the Sentinel-enabled Log Analytics workspace."
  type        = string
}

variable "rules_file" {
  description = "Path to rules.json rendered by `decoyctl detections`."
  type        = string
  default     = "../../../build/detections/sentinel/rules.json"
}

variable "query_frequency" {
  type    = string
  default = "PT5M"
}

variable "query_period" {
  description = "Look-back window; slightly longer than the frequency to absorb ingestion delay."
  type        = string
  default     = "PT10M"
}
