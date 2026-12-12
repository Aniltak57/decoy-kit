# decoy-kit: AWS Secrets Manager honey secrets.
#
# Deploy into each PRODUCTION account, next to real secrets. No workload reads
# these secrets, so any GetSecretValue is an attacker (or automated agent)
# harvesting secrets. Detect it from CloudTrail in your SIEM; optionally push
# matching events to the beacon via EventBridge.

terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.0"
    }
    random = {
      source  = "hashicorp/random"
      version = ">= 3.5"
    }
  }
}

provider "aws" {
  region = var.region
}

resource "random_password" "value" {
  for_each = var.honey_secrets
  length   = 32
  special  = true
}

resource "aws_secretsmanager_secret" "honey" {
  for_each    = var.honey_secrets
  name        = each.value
  description = var.secret_description
  tags        = var.tags
}

resource "aws_secretsmanager_secret_version" "honey" {
  for_each  = var.honey_secrets
  secret_id = aws_secretsmanager_secret.honey[each.key].id
  secret_string = jsonencode({
    engine   = "sqlserver"
    host     = var.decoy_db_host
    port     = 1433
    username = "sa"
    password = random_password.value[each.key].result
  })
}

# ------------------------------------------------ optional push to the beacon ----

resource "aws_cloudwatch_event_connection" "beacon" {
  count              = var.enable_beacon_push ? 1 : 0
  name               = "decoy-beacon-secrets"
  authorization_type = "API_KEY"
  auth_parameters {
    api_key {
      key   = "X-Decoy-Key"
      value = var.beacon_hook_api_key
    }
  }
}

resource "aws_cloudwatch_event_api_destination" "beacon" {
  for_each                         = var.enable_beacon_push ? var.honey_secrets : {}
  name                             = "decoy-beacon-secret-${lower(each.key)}"
  connection_arn                   = aws_cloudwatch_event_connection.beacon[0].arn
  invocation_endpoint              = "${trimsuffix(var.beacon_hook_base_url, "/")}/hook/${var.hook_names[each.key]}"
  http_method                      = "POST"
  invocation_rate_limit_per_second = 5
}

resource "aws_cloudwatch_event_rule" "honey_secret" {
  for_each    = var.enable_beacon_push ? aws_secretsmanager_secret.honey : {}
  name        = "decoy-secret-${lower(each.key)}"
  description = "decoy-kit: read of decoy secret ${each.value.name}"
  event_pattern = jsonencode({
    source        = ["aws.secretsmanager"]
    "detail-type" = ["AWS API Call via CloudTrail"]
    detail = {
      eventSource = ["secretsmanager.amazonaws.com"]
      eventName   = ["GetSecretValue", "BatchGetSecretValue"]
      requestParameters = {
        secretId = [{ wildcard = "*${each.value.name}*" }]
      }
    }
  })
}

resource "aws_iam_role" "events" {
  count = var.enable_beacon_push ? 1 : 0
  name  = "decoy-events-invoke-api-destination-secrets"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "events.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
}

resource "aws_iam_role_policy" "events" {
  count = var.enable_beacon_push ? 1 : 0
  role  = aws_iam_role.events[0].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "events:InvokeApiDestination"
      Resource = [for d in aws_cloudwatch_event_api_destination.beacon : d.arn]
    }]
  })
}

resource "aws_cloudwatch_event_target" "honey_secret" {
  for_each = var.enable_beacon_push ? aws_cloudwatch_event_rule.honey_secret : {}
  rule     = each.value.name
  arn      = aws_cloudwatch_event_api_destination.beacon[each.key].arn
  role_arn = aws_iam_role.events[0].arn
}
