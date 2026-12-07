variable "name" {
  type = string
}

variable "account_id" {
  type = string
}

variable "region" {
  type = string
}

variable "partition" {
  type = string
}

variable "evidence_bucket_arn" {
  type = string
}

variable "table_arn" {
  type = string
}

variable "kms_key_arn" {
  type = string
}

variable "state_machine_arn" {
  type = string
}

variable "alerts_topic_arn" {
  type = string
}

variable "protected_tag_key" {
  type = string
}

variable "permissions_boundary_arn" {
  type    = string
  default = null
}
