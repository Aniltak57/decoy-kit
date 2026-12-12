# AWS decoys

| Module | Deploy into | Decoy type | What it catches | Primary detection |
| --- | --- | --- | --- | --- |
| `honey-iam-key` | A dedicated, empty decoy account | `aws_iam_key` | Use of leaked access keys from files, repos, CI variables | CloudTrail: any call by the decoy IAM user |
| `honey-secret` | Each production account, next to real secrets | `aws_secret` | Secret harvesting from Secrets Manager | CloudTrail: `GetSecretValue` on the decoy secret |

Both can also push matching events to the beacon (`/hook/<name>`) through EventBridge API destinations (`enable_beacon_push = true`). Treat that as a fast secondary path; your SIEM's CloudTrail detection is the primary control.

## Honey access keys

```bash
cd modules/aws/honey-iam-key
terraform init
terraform apply -var-file=../../../build/infra/aws-honey-iam-key.auto.tfvars.json
mkdir -p ../../../build/tf-outputs
terraform output -json > ../../../build/tf-outputs/aws-honey-iam-key.json   # restricted: contains the secret key
```

Then regenerate the decoy files so they embed the key:

```bash
decoyctl generate --tf-outputs build/tf-outputs
decoyctl detections --tf-outputs build/tf-outputs
```

Notes:

- Use a separate AWS account with nothing in it, inside your organisation so its CloudTrail lands in your log archive. Set `create_trail = false` if an organisation trail already covers it.
- The user has an explicit deny-all inline policy. A caller can still learn the account ID through `sts:GetCallerIdentity`, which can't be denied. That is acceptable for a decoy account, and keeps the account empty.
- Some read-only calls on a few services may not be logged by CloudTrail. Keep the key in files only, so the first realistic use (listing buckets, describing instances) is logged.

## Honey secrets

```bash
cd modules/aws/honey-secret
terraform init
terraform apply -var-file=../../../build/infra/aws-honey-secret.auto.tfvars.json -var region=eu-west-1
```

Set `decoy_db_host` to a DNS token hostname from `decoyctl tokens` so that anyone who reads the secret *and* tries the host trips a second wire.

## Optional beacon push

```hcl
enable_beacon_push   = true
beacon_hook_base_url = "https://assets-legacy.example.com"
beacon_hook_api_key  = "<value of DECOYKIT_HOOK_KEY>"
```

EventBridge receives CloudTrail management events in the region where they happen (global IAM and STS events arrive in `us-east-1`). Apply the module in each region you want covered.

## Detection without decoy-kit's beacon

If you only want the cloud decoys, the rendered rules in `build/detections/` cover them on their own: `aws-honey-key-used` and `aws-honey-secret-read`.
