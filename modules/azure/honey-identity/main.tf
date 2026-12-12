# decoy-kit: Entra ID honey service principals and Key Vault honey secrets.
#
# - Honey app registrations get a client secret and NO API permissions or role
#   assignments. The secret is planted in decoy files; any sign-in attempt with
#   it shows up in AADServicePrincipalSignInLogs.
# - Honey Key Vault secrets sit next to real ones in existing vaults. No
#   workload reads them, so any SecretGet is malicious.

terraform {
  required_version = ">= 1.5"
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = ">= 4.0"
    }
    azuread = {
      source  = "hashicorp/azuread"
      version = ">= 3.0"
    }
    random = {
      source  = "hashicorp/random"
      version = ">= 3.5"
    }
  }
}

provider "azurerm" {
  features {}
  subscription_id = var.subscription_id
}

provider "azuread" {}

data "azuread_client_config" "current" {}

# ----------------------------------------------------------- service principals ----

resource "azuread_application" "honey" {
  for_each     = var.honey_apps
  display_name = each.value
  owners       = [data.azuread_client_config.current.object_id]
}

resource "azuread_service_principal" "honey" {
  for_each  = azuread_application.honey
  client_id = each.value.client_id
  owners    = [data.azuread_client_config.current.object_id]
}

resource "azuread_application_password" "honey" {
  for_each       = azuread_application.honey
  application_id = each.value.id
  display_name   = "deploy"
}

# ------------------------------------------------------------- key vault secrets ----

locals {
  kv_secrets = { for s in var.kv_secrets : "${s.decoy_id}-${s.vault_name}" => s }
}

data "azurerm_key_vault" "target" {
  for_each            = { for s in var.kv_secrets : s.vault_name => s... }
  name                = each.key
  resource_group_name = each.value[0].resource_group
}

resource "random_password" "kv" {
  for_each = local.kv_secrets
  length   = 32
  special  = true
}

resource "azurerm_key_vault_secret" "honey" {
  for_each     = local.kv_secrets
  name         = each.value.secret_name
  value        = random_password.kv[each.key].result
  key_vault_id = data.azurerm_key_vault.target[each.value.vault_name].id
  content_type = "password"
  tags         = var.tags
}

# Key Vault audit logs (AuditEvent) must reach the workspace your SIEM reads.
# Leave manage_diagnostics = false if your vaults already send them.
resource "azurerm_monitor_diagnostic_setting" "kv" {
  for_each                   = var.manage_diagnostics ? data.azurerm_key_vault.target : {}
  name                       = "decoy-kit-audit"
  target_resource_id         = each.value.id
  log_analytics_workspace_id = var.log_analytics_workspace_id
  enabled_log {
    category = "AuditEvent"
  }
}
