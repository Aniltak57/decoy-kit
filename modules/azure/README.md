# Azure and Microsoft Sentinel

| Module | What it does |
| --- | --- |
| `honey-identity` | Creates honey Entra ID app registrations (service principals with a secret and no permissions) and honey Key Vault secrets in existing vaults |
| `sentinel-rules` | Creates one scheduled analytics rule per detection rendered by `decoyctl detections` (all decoy types, not only Azure) |

## Order of operations

```bash
# 1. Honey identities and secrets
cd modules/azure/honey-identity
terraform init
terraform apply -var-file=../../../build/infra/azure-honey-identity.auto.tfvars.json -var subscription_id=<sub-id>
terraform output -json > ../../../build/tf-outputs/azure-honey-identity.json   # restricted: contains the client secret

# 2. Regenerate decoy files and detections with the real client IDs and secrets
cd ../../..
decoyctl generate --tf-outputs build/tf-outputs
decoyctl detections --tf-outputs build/tf-outputs --ad-values build/infra/ad-deployed.json

# 3. Sentinel analytics rules
cd modules/azure/sentinel-rules
terraform init
terraform apply -var subscription_id=<sub-id> -var log_analytics_workspace_id=<workspace-resource-id>
```

## Data sources the rules expect in the workspace

| Rule | Table | Connector |
| --- | --- | --- |
| Beacon events | `Syslog` (ProcessName `decoykit`) | Azure Monitor Agent with a syslog DCR, fed by the beacon's syslog sink |
| Honey service principal | `AADServicePrincipalSignInLogs` | Entra ID diagnostic settings: ServicePrincipalSignInLogs |
| Key Vault honey secret | `AzureDiagnostics` (AuditEvent) | Key Vault diagnostic settings (`manage_diagnostics = true` can create them) |
| AD decoys | `SecurityEvent` | Windows Security Events via AMA on domain controllers |
| AWS decoys | `AWSCloudTrail` | Amazon Web Services connector |
| Canary mailbox | `EmailEvents` | Microsoft Defender XDR connector |

If your Key Vaults send logs to resource-specific tables instead of `AzureDiagnostics`, edit `azure-honey-kv-secret-read.kql` before step 3.

## Permissions

- `honey-identity`: Application Administrator (or Cloud Application Administrator) in Entra ID; on each vault, permission to set secrets (Key Vault Secrets Officer, or an access policy with Set).
- `sentinel-rules`: Microsoft Sentinel Contributor on the workspace.

## Notes

- The honey app has no API permissions, so a stolen secret can obtain a token but reach nothing. The sign-in itself is the alert.
- Workload identity Conditional Access (if licensed) can block the honey principal outright; failed sign-ins are still logged and still alert.
