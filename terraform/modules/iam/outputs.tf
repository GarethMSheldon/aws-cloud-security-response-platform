output "role_arns" {
  description = "Map of function name to execution role ARN."
  value       = { for k, role in aws_iam_role.fn : k => role.arn }
}
