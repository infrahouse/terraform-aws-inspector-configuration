terraform {
  required_version = ">= 1.5.0"

  required_providers {
    aws = {
      source = "hashicorp/aws"
      # aws_securityhub_account_v2 came in 6.43.0.
      version = "~> 6.43"
    }
  }
}
