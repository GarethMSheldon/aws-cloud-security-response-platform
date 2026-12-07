output "state_machine_arn" {
  value = aws_sfn_state_machine.response.arn
}

output "topic_arn" {
  value = aws_sns_topic.alerts.arn
}
