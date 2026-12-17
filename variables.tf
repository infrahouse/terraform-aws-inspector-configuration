variable "enable_ec2_scanning" {
  description = <<-EOT
    Whether Inspector scans the account's EC2 instances for package vulnerabilities and network reachability issues
    (Inspector's scan type EC2).
    Turning it on adds Inspector's SSM associations and a resource data sync to the account, and sets hybrid scanning:
    Inspector takes EBS snapshots of eligible instances that Systems Manager doesn't manage, and deletes them after
    the scan. With false, the module turns EC2 scanning off.
  EOT
  type        = bool
  default     = true
  nullable    = false
}

variable "enable_ecr_scanning" {
  description = <<-EOT
    Whether Inspector scans the container images in the account's private ECR registry for package vulnerabilities
    (Inspector's scan type ECR).
    Turning it on changes the registry's scanning configuration from basic to enhanced scanning; turning it off
    returns it to basic scanning. With false, the module turns ECR scanning off.
  EOT
  type        = bool
  default     = true
  nullable    = false
}

variable "enable_lambda_code_scanning" {
  description = <<-EOT
    Whether Inspector scans the application code of the account's Lambda functions for code vulnerabilities
    (Inspector's scan type LAMBDA_CODE, Lambda code scanning).
    It needs enable_lambda_scanning, and isn't available in every Region. Its findings include snippets of the
    functions' code. With false, the module turns Lambda code scanning off.
  EOT
  type        = bool
  default     = false
  nullable    = false
}

variable "enable_lambda_scanning" {
  description = <<-EOT
    Whether Inspector scans the dependencies of the account's Lambda functions and layers for package vulnerabilities
    (Inspector's scan type LAMBDA, Lambda standard scanning).
    Turning it on adds a CloudTrail service-linked channel to the account; turning it off deletes the channel. With
    false, the module turns Lambda standard scanning off.
  EOT
  type        = bool
  default     = true
  nullable    = false
}
