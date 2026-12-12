output "honey_secret_arns" {
  description = "Per decoy id: ARN of the honey secret."
  value       = { for id, s in aws_secretsmanager_secret.honey : id => s.arn }
}
