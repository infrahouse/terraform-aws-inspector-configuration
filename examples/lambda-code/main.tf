terraform {
  required_version = "~> 1.5"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.8"
    }
  }
}

provider "aws" {
  region = var.region
}

# The module's defaults, and Lambda code scanning. It isn't available in every Region: see README.md.
module "inspector" {
  source  = "registry.infrahouse.com/infrahouse/inspector-configuration/aws"
  version = "0.2.0"

  enable_lambda_code_scanning = true
}
