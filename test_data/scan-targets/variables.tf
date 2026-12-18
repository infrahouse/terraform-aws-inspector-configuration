variable "region" {
  description = "The Region the test creates the instance and the repository in."
  type        = string
}

variable "role_arn" {
  description = "The role the provider assumes. null uses the caller's credentials."
  type        = string
  default     = null
}

variable "subnet_id" {
  description = <<-EOT
    A private subnet of pytest-infrahouse's service_network, for the instance. The subnet routes to a NAT
    gateway, through which the instance's SSM agent reaches Systems Manager.
  EOT
  type        = string
}

variable "name" {
  description = "The Name tag of the instance and its security group, and the prefix of its IAM role and profile."
  type        = string
  default     = "inspector-finding-shape"
}

variable "ami_ids" {
  description = <<-EOT
    The instance's AMI, by Region: al2023-ami-2023.9.20251208.0-kernel-6.1-x86_64, Amazon's Amazon Linux 2023
    AMI of 2025-12-03. Its packages are those of Amazon Linux 2023's release 2023.9.20251208, and the instance
    stays on that release unless someone upgrades it, so it keeps the vulnerabilities that later releases
    fixed. AWS deprecated the AMI on 2026-03-03, and a deprecated AMI still launches by its ID:
    https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ami-deprecate.html
    On 2026-12-18, Amazon's Amazon Linux 2023 AMIs back to February 2023 were still available in both Regions.
  EOT
  type        = map(string)
  default = {
    "us-east-1" = "ami-068c0051b15cdb816"
    "us-east-2" = "ami-00e428798e77d38d9"
  }
}

variable "instance_type" {
  description = <<-EOT
    The instance's type: 2 vCPUs, within the test account's on-demand standard quota of 5 vCPUs in us-east-2
    (read on 2026-12-18; 32 in us-east-1).
  EOT
  type        = string
  default     = "t3.small"
}

variable "repository_name" {
  description = "The name of the ECR repository the test copies its image into."
  type        = string
  default     = "inspector-finding-shape"
}
