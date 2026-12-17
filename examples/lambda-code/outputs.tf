output "account_id" {
  description = "The ID of the AWS account Inspector is enabled in."
  value       = module.inspector.account_id
}

output "resource_types" {
  description = "The scan types the module enables."
  value       = module.inspector.resource_types
}
