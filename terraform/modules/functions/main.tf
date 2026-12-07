data "archive_file" "bundle" {
  type        = "zip"
  source_dir  = var.src_dir
  output_path = "${path.root}/.build/${var.name}-bundle.zip"
  excludes    = ["__pycache__", "*.pyc"]
}

resource "aws_sqs_queue" "dlq" {
  name                      = "${var.name}-dlq"
  message_retention_seconds = 1209600
  sqs_managed_sse_enabled   = true
}

resource "aws_cloudwatch_log_group" "this" {
  for_each          = var.functions
  name              = "/aws/lambda/${var.name}-${each.key}"
  retention_in_days = var.log_retention_days
}

resource "aws_lambda_function" "this" {
  for_each = var.functions

  function_name    = "${var.name}-${each.key}"
  role             = var.role_arns[each.key]
  runtime          = "python3.12"
  handler          = "handlers.${each.key}.handler"
  filename         = data.archive_file.bundle.output_path
  source_code_hash = data.archive_file.bundle.output_base64sha256
  timeout          = each.value.timeout
  memory_size      = var.memory_mb
  architectures    = ["arm64"]

  environment {
    variables = var.environment
  }

  tracing_config {
    mode = "Active"
  }

  # Only the EventBridge-triggered (asynchronous) ingest function needs a dead-letter queue.
  dynamic "dead_letter_config" {
    for_each = each.key == "ingest" ? [1] : []
    content {
      target_arn = aws_sqs_queue.dlq.arn
    }
  }

  depends_on = [aws_cloudwatch_log_group.this]
}
