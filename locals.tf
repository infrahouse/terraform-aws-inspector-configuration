locals {
  # The scan types of aws_inspector2_enabler that the module offers, each with the input that turns it on.
  scan_types = {
    EC2         = var.enable_ec2_scanning
    ECR         = var.enable_ecr_scanning
    LAMBDA      = var.enable_lambda_scanning
    LAMBDA_CODE = var.enable_lambda_code_scanning
  }

  resource_types = [for scan_type, enabled in local.scan_types : scan_type if enabled]
}
