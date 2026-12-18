output "instance_id" {
  description = "The instance's ID."
  value       = aws_instance.this.id
}

output "instance_type" {
  description = "The instance's type."
  value       = aws_instance.this.instance_type
}

output "ami_id" {
  description = "The instance's AMI."
  value       = aws_instance.this.ami
}

output "repository_name" {
  description = "The ECR repository's name."
  value       = aws_ecr_repository.this.name
}

output "repository_url" {
  description = "The ECR repository's URL, without a tag or a digest."
  value       = aws_ecr_repository.this.repository_url
}

output "registry_id" {
  description = "The ID of the registry the repository is in: the account's ID."
  value       = aws_ecr_repository.this.registry_id
}
