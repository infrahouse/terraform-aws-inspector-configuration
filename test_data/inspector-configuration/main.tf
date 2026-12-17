module "inspector" {
  source = "./../../"

  enable_ec2_scanning         = var.enable_ec2_scanning
  enable_ecr_scanning         = var.enable_ecr_scanning
  enable_lambda_scanning      = var.enable_lambda_scanning
  enable_lambda_code_scanning = var.enable_lambda_code_scanning
}
