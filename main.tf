data "aws_caller_identity" "current" {}

# The enabler is authoritative for the account and Region: it turns on the listed scan types and turns off the others
# it knows, and its destroy turns off all of those. It doesn't know machine image scanning. docs/architecture.md says
# what each of these changes.
resource "aws_inspector2_enabler" "main" {
  account_ids    = [data.aws_caller_identity.current.account_id]
  resource_types = local.resource_types

  # Preconditions, not validation blocks: Terraform before 1.9 can't validate one variable against another, and the
  # module allows 1.5.
  lifecycle {
    precondition {
      condition = length(local.resource_types) > 0
      error_message = join(" ", [
        "Every scan type is off. Set at least one of enable_ec2_scanning, enable_ecr_scanning or",
        "enable_lambda_scanning to true. To turn Inspector off in this account and Region, remove the module.",
      ])
    }

    precondition {
      condition = var.enable_lambda_code_scanning ? var.enable_lambda_scanning : true
      error_message = join(" ", [
        "enable_lambda_code_scanning is true but enable_lambda_scanning is false. Lambda code scanning needs Lambda",
        "standard scanning: set enable_lambda_scanning to true, or enable_lambda_code_scanning to false.",
      ])
    }
  }
}
