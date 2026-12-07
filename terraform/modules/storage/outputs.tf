output "bucket_name" {
  value = aws_s3_bucket.evidence.id
}

output "bucket_arn" {
  value = aws_s3_bucket.evidence.arn
}

output "table_name" {
  value = aws_dynamodb_table.findings.name
}

output "table_arn" {
  value = aws_dynamodb_table.findings.arn
}

output "kms_key_arn" {
  value = aws_kms_key.evidence.arn
}
