output "honey_apps" {
  description = "Per decoy id: tenant, client id and secret. Feed to `decoyctl generate --tf-outputs`."
  sensitive   = true
  value = {
    for id, app in azuread_application.honey : id => {
      display_name  = app.display_name
      tenant_id     = data.azuread_client_config.current.tenant_id
      client_id     = app.client_id
      client_secret = azuread_application_password.honey[id].value
    }
  }
}

output "honey_kv_secret_ids" {
  value = { for k, s in azurerm_key_vault_secret.honey : k => s.versionless_id }
}
