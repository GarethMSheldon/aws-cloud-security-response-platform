provider "aws" {
  region = var.aws_region

  default_tags {
    tags = {
      Project     = var.project_name
      Environment = var.environment
      ManagedBy   = "terraform"
      Repository  = "aws-cloud-security-response-platform"
    }
  }
}

data "aws_caller_identity" "current" {}
data "aws_region" "current" {}
data "aws_partition" "current" {}

locals {
  name       = "${var.project_name}-${var.environment}"
  account_id = data.aws_caller_identity.current.account_id
  region     = data.aws_region.current.name
  partition  = data.aws_partition.current.partition

  # Some ARNs are constructed rather than referenced. This breaks the dependency cycle
  # IAM -> Lambda -> Step Functions -> IAM that would otherwise exist.
  state_machine_arn = "arn:${local.partition}:states:${local.region}:${local.account_id}:stateMachine:${local.name}-response"
  alerts_topic_arn  = "arn:${local.partition}:sns:${local.region}:${local.account_id}:${local.name}-alerts"

  function_timeouts = {
    ingest      = { timeout = 30 }
    investigate = { timeout = 120 }
    score       = { timeout = 15 }
    contain     = { timeout = 60 }
    report      = { timeout = 60 }
  }
}

module "storage" {
  source = "./modules/storage"

  name               = local.name
  account_id         = local.account_id
  raw_retention_days = var.raw_evidence_retention_days
  protect_data       = var.protect_data
}

module "iam" {
  source = "./modules/iam"

  name                     = local.name
  account_id               = local.account_id
  region                   = local.region
  partition                = local.partition
  evidence_bucket_arn      = module.storage.bucket_arn
  table_arn                = module.storage.table_arn
  kms_key_arn              = module.storage.kms_key_arn
  state_machine_arn        = local.state_machine_arn
  alerts_topic_arn         = local.alerts_topic_arn
  protected_tag_key        = var.protected_tag_key
  permissions_boundary_arn = var.permissions_boundary_arn
}

module "functions" {
  source = "./modules/functions"

  name               = local.name
  src_dir            = "${path.root}/../src"
  role_arns          = module.iam.role_arns
  functions          = local.function_timeouts
  memory_mb          = var.lambda_memory_mb
  log_retention_days = var.log_retention_days

  environment = {
    FINDINGS_TABLE            = module.storage.table_name
    EVIDENCE_BUCKET           = module.storage.bucket_name
    STATE_MACHINE_ARN         = local.state_machine_arn
    SNS_TOPIC_ARN             = local.alerts_topic_arn
    DRY_RUN                   = tostring(var.dry_run)
    LOOKBACK_HOURS            = tostring(var.lookback_hours)
    AUTO_CONTAIN_MIN_SEVERITY = var.auto_contain_min_severity
    PROTECTED_PRINCIPALS      = jsonencode(var.protected_principals)
    ACCOUNT_CRITICALITY       = jsonencode(var.account_criticality)
    DEFAULT_CRITICALITY       = var.default_criticality
    LOG_LEVEL                 = "INFO"
  }
}

module "orchestration" {
  source = "./modules/orchestration"

  name                 = local.name
  function_arns        = module.functions.function_arns
  ingest_function_name = module.functions.function_names["ingest"]
  ingest_function_arn  = module.functions.function_arns["ingest"]
  log_retention_days   = var.log_retention_days
  alert_email          = var.alert_email
}
