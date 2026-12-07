output "state_machine_arn" {
  description = "ARN of the response workflow (Step Functions)."
  value       = module.orchestration.state_machine_arn
}

output "ingest_function_name" {
  description = "Name of the ingest Lambda, used by scripts/replay_sample.py."
  value       = module.functions.function_names["ingest"]
}

output "evidence_bucket" {
  description = "S3 bucket holding raw evidence, investigations and reports."
  value       = module.storage.bucket_name
}

output "findings_table" {
  description = "DynamoDB table holding normalised findings and their status."
  value       = module.storage.table_name
}

output "alerts_topic_arn" {
  description = "SNS topic that receives incident notifications."
  value       = module.orchestration.topic_arn
}
