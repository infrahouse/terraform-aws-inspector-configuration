variable "region" {
  description = "The Region the test turns the new Security Hub on in."
  type        = string
}

variable "role_arn" {
  description = "The role the provider assumes. null uses the caller's credentials."
  type        = string
  default     = null
}
