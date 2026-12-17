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

# Amazon Inspector in one account and Region, with the module's defaults: EC2, ECR and Lambda standard scanning on.
module "inspector" {
  source  = "registry.infrahouse.com/infrahouse/inspector-configuration/aws"
  version = "0.1.0"
}
