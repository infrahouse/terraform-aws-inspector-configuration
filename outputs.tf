output "account_id" {
  description = "The ID of the AWS account Inspector is enabled in: the account of the caller's provider."
  value       = one(aws_inspector2_enabler.main.account_ids)
}

output "resource_types" {
  description = <<-EOT
    The scan types the module enables, as a sorted list of Inspector's names: EC2, ECR, LAMBDA and LAMBDA_CODE, or
    those of them the inputs ask for.
  EOT
  value       = sort(aws_inspector2_enabler.main.resource_types)
}
