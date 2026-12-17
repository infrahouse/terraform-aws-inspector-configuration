variable "region" {
  description = "The Region the test configures Inspector in."
  type        = string
}

variable "role_arn" {
  description = "The role the provider assumes. null uses the caller's credentials."
  type        = string
  default     = null
}

# The module's inputs the test sets. null leaves one unset, so the module's default applies.
variable "enable_ec2_scanning" {
  description = "Passed to the module's enable_ec2_scanning."
  type        = bool
  default     = null
}

variable "enable_ecr_scanning" {
  description = "Passed to the module's enable_ecr_scanning."
  type        = bool
  default     = null
}

variable "enable_lambda_scanning" {
  description = "Passed to the module's enable_lambda_scanning."
  type        = bool
  default     = null
}

variable "enable_lambda_code_scanning" {
  description = "Passed to the module's enable_lambda_code_scanning."
  type        = bool
  default     = null
}
