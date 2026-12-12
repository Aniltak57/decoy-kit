# Decoy catalogue

Every decoy has the common fields `id`, `type`, `owner` and `placement`. Type-specific fields are below. Defaults shown in brackets.

## Code layer

### `credential_file`

Credential files that embed powerless cloud credentials (from Terraform outputs), a database host that is a DNS token and a webhook URL that is an HTTP token.

| Field | Meaning |
| --- | --- |
| `formats` | Any of `env`, `aws_credentials`, `appsettings_json`, `ini` |
| `embeds` | IDs of `aws_iam_key` / `azure_service_principal` decoys whose credentials to include |
| `db_label` [`db-replica-01`] | Hostname label in front of the DNS token |
| `aws_region` [`eu-west-1`] | Region written into AWS config |

**Plant:** in 2-3 internal repos (`deploy/.env.production`, `config/config.bak`), a CI/CD variable, a jump host's home directory.
**Fires on:** any use of the AWS or Azure keys (cloud logs), any lookup of the DB host (DNS), any request to the webhook (HTTP).

### `canary_repo`

A Git repository with 6 backdated commits. A `.env.production` file is committed and later "removed", so it stays in history, which is exactly what secret scanners and agents look for.

| Field | Meaning |
| --- | --- |
| `repo_name` | Repository name |
| `months_of_history` [18] | How far back the first commit is dated |
| `authors` | `Name <email>` strings used for commits (use real-looking colleagues' formats, not real people) |
| `embeds` | As for `credential_file` |

## Cloud layer

### `aws_iam_key`

IAM user with explicit deny-all and one access key, in a dedicated empty account. `user_name`, optional `hook_name` for EventBridge push. Module: `modules/aws/honey-iam-key`.

### `aws_secret`

Secrets Manager secret that no workload reads. `secret_name`, optional `hook_name`. Module: `modules/aws/honey-secret`.

### `azure_kv_secret`

Key Vault secret placed next to real ones. `secret_name`, `vaults = [{ name, resource_group }]`. Module: `modules/azure/honey-identity`.

## Identity layer

### `azure_service_principal`

Entra ID app registration with a client secret and no permissions or role assignments. `display_name`. Module: `modules/azure/honey-identity`.

### `ad_service_account`

Kerberoastable user with an SPN and a 64-character random password (cracking fails; the ticket request is the alert). `sam_account_name`, `spn`, `ou`, optional `display_name`, `description`.

### `ad_admin`

Privileged-looking user in a privileged-looking group that is granted nothing; all logon hours denied. `sam_account_name`, `ou`, `display_name`, `group_name`, `deny_all_logon_hours` [true].

### `ad_laps_computer`

Computer object with a SACL auditing reads of the LAPS password attributes. `computer_name`, `ou`, `description`.

## Data layer

### `docx_token`

Word document with a linked (not embedded) 1x1 picture served by the beacon. Word requests it when the document is opened with content enabled.

| Field | Meaning |
| --- | --- |
| `filename` | e.g. `VPN-config-2025.docx`, `salary-review-2026.docx` |
| `title` | First line of the document |
| `body_lines` | Optional list of lines; defaults to a plausible VPN note |
| `author` [`IT Operations`], `age_days` [400] | Document metadata |

**Caveats:** Protected View (files marked as downloaded from the internet) blocks the request until editing is enabled. Viewers other than Microsoft Word may not fetch linked pictures. Test in your Office build before relying on it.

### `url_token`

An HTTP token URL for wiki pages, tickets, bookmarks and runbooks. `label`, `suffix` (e.g. `/runbook.pdf`).

### `dns_token`

A hostname under your delegated token zone. Fires when anything resolves it, even from hosts with no web egress. The source IP is the resolver's. `label`.

### `fake_win_data`

A synthetic customer export (CSV) with `canary_rows` rows whose emails are on `canary_domain`, plus a `portal_link` column of HTTP tokens. `filename`, `rows` [5000], `canary_rows` [20], `canary_domain`.

**Plant:** a share or bucket with a matching name. Route `canary_domain` (catch-all) to a monitored mailbox and enable object-read auditing (4663) on the folder.

## Web layer

### `web_route`

Canary paths served by the beacon and proxied from real sites. `paths`, `style` (`login` | `unauthorized`), `product_name`. Wire-in files: `build/web/frontend-config-snippet.js`, `robots.txt.append`, `nginx-decoy-locations.conf`.

### `api_decoy`

An API path listed in your public OpenAPI spec. With `tarpit = true` it returns endless, slow pages of synthetic records, with per-IP and global concurrency caps. `path`, `method`, `tarpit`.

### `honeypot_portal`

An internet-facing login portal on its own hostname. Page views are logged locally (internet noise); login attempts alert. `product_name`.
