output "honey_keys" {
  description = "Per decoy id: user name, access key id and secret. Feed to `decoyctl generate --tf-outputs`."
  sensitive   = true
  value = {
    for id, user in aws_iam_user.honey : id => {
      user_name         = user.name
      access_key_id     = aws_iam_access_key.honey[id].id
      secret_access_key = aws_iam_access_key.honey[id].secret
    }
  }
}

output "decoy_account_id" {
  value = data.aws_caller_identity.current.account_id
}
