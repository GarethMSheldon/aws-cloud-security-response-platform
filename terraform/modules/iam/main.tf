# One execution role per Lambda function. Each role gets only the actions its function needs.
# The full permission matrix and rationale are in docs/IAM.md.

locals {
  functions        = toset(["ingest", "investigate", "score", "contain", "report"])
  log_group_prefix = "arn:${var.partition}:logs:${var.region}:${var.account_id}:log-group:/aws/lambda/${var.name}-*"
  dlq_arn          = "arn:${var.partition}:sqs:${var.region}:${var.account_id}:${var.name}-dlq"
  iam_arn_base     = "arn:${var.partition}:iam::${var.account_id}"

  # The score function makes no AWS API calls beyond logging, so it has no entry here.
  statements = {
    ingest = [
      {
        Sid      = "WriteRawEvidence"
        Effect   = "Allow"
        Action   = ["s3:PutObject"]
        Resource = ["${var.evidence_bucket_arn}/raw/*"]
      },
      {
        Sid      = "RecordFinding"
        Effect   = "Allow"
        Action   = ["dynamodb:PutItem"]
        Resource = [var.table_arn]
      },
      {
        Sid      = "StartResponseWorkflow"
        Effect   = "Allow"
        Action   = ["states:StartExecution"]
        Resource = [var.state_machine_arn]
      },
      {
        Sid      = "EncryptEvidence"
        Effect   = "Allow"
        Action   = ["kms:GenerateDataKey", "kms:Encrypt"]
        Resource = [var.kms_key_arn]
      },
      {
        Sid      = "DeadLetterQueue"
        Effect   = "Allow"
        Action   = ["sqs:SendMessage"]
        Resource = [local.dlq_arn]
      },
    ]

    investigate = [
      {
        # CloudTrail LookupEvents does not support resource-level permissions.
        Sid      = "ReadCloudTrailEvents"
        Effect   = "Allow"
        Action   = ["cloudtrail:LookupEvents"]
        Resource = ["*"]
      },
      {
        Sid      = "ReadBaselines"
        Effect   = "Allow"
        Action   = ["s3:GetObject"]
        Resource = ["${var.evidence_bucket_arn}/baselines/*"]
      },
      {
        Sid      = "DecryptEvidence"
        Effect   = "Allow"
        Action   = ["kms:Decrypt"]
        Resource = [var.kms_key_arn]
      },
    ]

    contain = [
      {
        Sid      = "ContainUserCredentials"
        Effect   = "Allow"
        Action   = ["iam:ListAccessKeys", "iam:UpdateAccessKey", "iam:PutUserPolicy"]
        Resource = ["${local.iam_arn_base}:user/*"]
      },
      {
        Sid      = "RevokeRoleSessions"
        Effect   = "Allow"
        Action   = ["iam:PutRolePolicy"]
        Resource = ["${local.iam_arn_base}:role/*"]
      },
    ]

    report = [
      {
        Sid      = "WriteReports"
        Effect   = "Allow"
        Action   = ["s3:PutObject"]
        Resource = ["${var.evidence_bucket_arn}/reports/*"]
      },
      {
        Sid      = "UpdateFindingStatus"
        Effect   = "Allow"
        Action   = ["dynamodb:UpdateItem"]
        Resource = [var.table_arn]
      },
      {
        Sid      = "PublishAlerts"
        Effect   = "Allow"
        Action   = ["sns:Publish"]
        Resource = [var.alerts_topic_arn]
      },
      {
        Sid      = "EncryptReports"
        Effect   = "Allow"
        Action   = ["kms:GenerateDataKey", "kms:Encrypt"]
        Resource = [var.kms_key_arn]
      },
    ]
  }
}

data "aws_iam_policy_document" "assume_lambda" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "fn" {
  for_each             = local.functions
  name                 = "${var.name}-${each.key}"
  assume_role_policy   = data.aws_iam_policy_document.assume_lambda.json
  permissions_boundary = var.permissions_boundary_arn

  tags = {
    Function = each.key
  }
}

# Logging is scoped to this platform's own log groups only.
resource "aws_iam_role_policy" "logs" {
  for_each = local.functions
  name     = "own-log-group"
  role     = aws_iam_role.fn[each.key].id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid      = "WriteOwnLogs"
      Effect   = "Allow"
      Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
      Resource = ["${local.log_group_prefix}:*"]
    }]
  })
}

resource "aws_iam_role_policy_attachment" "xray" {
  for_each   = local.functions
  role       = aws_iam_role.fn[each.key].name
  policy_arn = "arn:${var.partition}:iam::aws:policy/AWSXRayDaemonWriteAccess"
}

resource "aws_iam_role_policy" "function" {
  for_each = local.statements
  name     = "${each.key}-least-privilege"
  role     = aws_iam_role.fn[each.key].id

  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = each.value
  })
}

# Defence in depth: an explicit deny on the containment role blocks changes to any
# principal tagged as protected, even if the allow statements above are widened later.
resource "aws_iam_role_policy" "contain_protected_guard" {
  name = "deny-protected-principals"
  role = aws_iam_role.fn["contain"].id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid    = "DenyProtectedPrincipals"
      Effect = "Deny"
      Action = [
        "iam:ListAccessKeys", "iam:UpdateAccessKey", "iam:PutUserPolicy", "iam:PutRolePolicy",
      ]
      Resource = ["*"]
      Condition = {
        StringEquals = {
          "aws:ResourceTag/${var.protected_tag_key}" = "true"
        }
      }
    }]
  })
}
