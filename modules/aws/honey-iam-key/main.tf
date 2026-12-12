# decoy-kit: AWS honeytoken access keys.
#
# Deploy into a DEDICATED, EMPTY AWS account that holds no resources. Each decoy
# IAM user gets an explicit deny-all policy and one access key. The key is then
# planted in decoy files by `decoyctl generate --tf-outputs`. Any use of the
# key is malicious: alert on it from CloudTrail in your SIEM (primary), and
# optionally push matching events straight to the beacon via EventBridge.

terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.0"
    }
  }
}

provider "aws" {
  region = var.region
}

resource "aws_iam_user" "honey" {
  for_each = var.honey_users
  name     = each.value
  path     = var.iam_path
  tags     = var.tags
}

# Deny everything. Note: sts:GetCallerIdentity cannot be denied by policy and
# some read-only calls may not be logged by every service; keep CloudTrail on
# for all regions in the decoy account.
resource "aws_iam_user_policy" "deny_all" {
  for_each = aws_iam_user.honey
  name     = "default"
  user     = each.value.name
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Deny", Action = "*", Resource = "*" }]
  })
}

resource "aws_iam_access_key" "honey" {
  for_each = aws_iam_user.honey
  user     = each.value.name
}

# ---------------------------------------------------------------- CloudTrail ----

resource "aws_s3_bucket" "trail" {
  count         = var.create_trail ? 1 : 0
  bucket_prefix = "decoy-trail-"
  force_destroy = false
  tags          = var.tags
}

resource "aws_s3_bucket_public_access_block" "trail" {
  count                   = var.create_trail ? 1 : 0
  bucket                  = aws_s3_bucket.trail[0].id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

data "aws_caller_identity" "current" {}

resource "aws_s3_bucket_policy" "trail" {
  count  = var.create_trail ? 1 : 0
  bucket = aws_s3_bucket.trail[0].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "AWSCloudTrailAclCheck"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "s3:GetBucketAcl"
        Resource  = aws_s3_bucket.trail[0].arn
      },
      {
        Sid       = "AWSCloudTrailWrite"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "s3:PutObject"
        Resource  = "${aws_s3_bucket.trail[0].arn}/AWSLogs/${data.aws_caller_identity.current.account_id}/*"
        Condition = { StringEquals = { "s3:x-amz-acl" = "bucket-owner-full-control" } }
      },
    ]
  })
}

resource "aws_cloudtrail" "decoy" {
  count                         = var.create_trail ? 1 : 0
  name                          = "decoy-account-trail"
  s3_bucket_name                = aws_s3_bucket.trail[0].id
  is_multi_region_trail         = true
  include_global_service_events = true
  enable_log_file_validation    = true
  tags                          = var.tags
  depends_on                    = [aws_s3_bucket_policy.trail]
}

# ------------------------------------------------ optional push to the beacon ----
# EventBridge receives CloudTrail management events in the region where they
# happen (IAM/STS global events arrive in us-east-1). Deploy this part in each
# region you want covered. SIEM-side CloudTrail detection remains the primary
# control; this push is a fast secondary path.

resource "aws_cloudwatch_event_connection" "beacon" {
  count              = var.enable_beacon_push ? 1 : 0
  name               = "decoy-beacon"
  authorization_type = "API_KEY"
  auth_parameters {
    api_key {
      key   = "X-Decoy-Key"
      value = var.beacon_hook_api_key
    }
  }
}

resource "aws_cloudwatch_event_api_destination" "beacon" {
  for_each                         = var.enable_beacon_push ? var.honey_users : {}
  name                             = "decoy-beacon-${lower(each.key)}"
  connection_arn                   = aws_cloudwatch_event_connection.beacon[0].arn
  invocation_endpoint              = "${trimsuffix(var.beacon_hook_base_url, "/")}/hook/${var.hook_names[each.key]}"
  http_method                      = "POST"
  invocation_rate_limit_per_second = 5
}

resource "aws_cloudwatch_event_rule" "honey_key" {
  for_each    = var.enable_beacon_push ? aws_iam_user.honey : {}
  name        = "decoy-key-${lower(each.key)}"
  description = "decoy-kit: API call by decoy IAM user ${each.value.name}"
  event_pattern = jsonencode({
    "detail-type" = ["AWS API Call via CloudTrail"]
    detail = {
      userIdentity = { type = ["IAMUser"], userName = [each.value.name] }
    }
  })
}

resource "aws_iam_role" "events" {
  count = var.enable_beacon_push ? 1 : 0
  name  = "decoy-events-invoke-api-destination"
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

resource "aws_cloudwatch_event_target" "honey_key" {
  for_each = var.enable_beacon_push ? aws_cloudwatch_event_rule.honey_key : {}
  rule     = each.value.name
  arn      = aws_cloudwatch_event_api_destination.beacon[each.key].arn
  role_arn = aws_iam_role.events[0].arn
}
