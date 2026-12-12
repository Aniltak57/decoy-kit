# decoy-kit: Microsoft Sentinel scheduled analytics rules.
#
# Reads build/detections/sentinel/rules.json, rendered by `decoyctl detections`
# with your decoys' exact names, IDs and GUIDs, and creates one scheduled rule
# per entry. Each rule runs every 5 minutes and raises one alert per result.

terraform {
  required_version = ">= 1.5"
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = ">= 4.0"
    }
  }
}

provider "azurerm" {
  features {}
  subscription_id = var.subscription_id
}

locals {
  rules = { for r in jsondecode(file(var.rules_file)) : r.name => r }
}

resource "azurerm_sentinel_alert_rule_scheduled" "decoy" {
  for_each                   = local.rules
  name                       = each.key
  log_analytics_workspace_id = var.log_analytics_workspace_id
  display_name               = each.value.display_name
  description                = each.value.description
  severity                   = each.value.severity
  query                      = each.value.query
  query_frequency            = var.query_frequency
  query_period               = var.query_period
  trigger_operator           = "GreaterThan"
  trigger_threshold          = 0
  tactics                    = each.value.tactics
  enabled                    = true

  event_grouping {
    aggregation_method = "AlertPerResult"
  }

  incident {
    create_incident_enabled = true
    grouping {
      enabled                 = true
      lookback_duration       = "PT1H"
      reopen_closed_incidents = false
      entity_matching_method  = "AllEntities"
    }
  }
}
