terraform {
  required_version = "~> 1.5"

  required_providers {
    aws = {
      source = "hashicorp/aws"
      # 6.8.0 is the first release that can import aws_inspector2_enabler. An account where Inspector is already on
      # needs the import: creating the enabler there fails if a scan type the module doesn't enable is on
      # (https://github.com/hashicorp/terraform-provider-aws/issues/50430).
      version = ">= 6.8, < 7.0"
    }
  }
}
