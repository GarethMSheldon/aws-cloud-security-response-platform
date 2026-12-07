variable "name" {
  type = string
}

variable "function_arns" {
  type = map(string)
}

variable "ingest_function_name" {
  type = string
}

variable "ingest_function_arn" {
  type = string
}

variable "log_retention_days" {
  type = number
}

variable "alert_email" {
  type = string
}
