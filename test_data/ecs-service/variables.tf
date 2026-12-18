variable "region" {
  description = "The Region the test runs the ECS service in."
  type        = string
}

variable "role_arn" {
  description = "The role the provider assumes. null uses the caller's credentials."
  type        = string
  default     = null
}

variable "subnet_ids" {
  description = <<-EOT
    The private subnets of pytest-infrahouse's service_network, for the task. They route to a NAT gateway,
    through which the task pulls its image.
  EOT
  type        = list(string)
}

variable "image" {
  description = "The task's image: the test's ECR repository's URL, @, and the image's digest."
  type        = string

  validation {
    condition     = can(regex("@sha256:[0-9a-f]{64}$", var.image))
    error_message = "image must name the image by digest: <repository URL>@sha256:<64 hex digits>. Got: ${var.image}"
  }
}

variable "name" {
  description = "The name of the cluster, the service and the task definition's family; the IAM role's prefix."
  type        = string
  default     = "inspector-finding-shape"
}

variable "container_name" {
  description = "The name of the task's container."
  type        = string
  default     = "finding-shape"
}
