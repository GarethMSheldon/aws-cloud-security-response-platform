variable "name" {
  type = string
}

variable "src_dir" {
  description = "Directory containing the handlers/ and common/ packages to bundle."
  type        = string
}

variable "role_arns" {
  type = map(string)
}

variable "functions" {
  type = map(object({
    timeout = number
  }))
}

variable "memory_mb" {
  type = number
}

variable "log_retention_days" {
  type = number
}

variable "environment" {
  type = map(string)
}
