# terraform-aws-inspector-configuration

A Terraform module that configures Amazon Inspector in one AWS account and Region.

It turns on Inspector's scanning of EC2 instances, ECR container images and Lambda functions. Each scan type has an
input, and Lambda code scanning is off unless you ask for it.

It is for an AWS account that manages its own Inspector, with no delegated administrator and no AWS Organizations
policy. The account's owner turns Inspector on from their own Terraform, and these pages say what that changes in the
account.

The module is authoritative. Know this before the first apply:

- An apply enables the scan types whose inputs are `true` and turns off the others, including any that someone turned
  on outside Terraform. It also turns off Inspector Code Security, which has no input here.
- A destroy turns Inspector off in the Region. AWS says that this deletes Inspector's findings, scan settings, filters
  and suppression rules there ([Deactivating Amazon Inspector][insp-off]).
- Machine image scanning is the exception to both: hashicorp/aws can't set it, so an apply leaves it as it is
  ([Architecture](architecture.md#the-module-is-authoritative)). While it is on, a destroy times out, and Inspector
  stays on for machine images
  ([Troubleshooting](troubleshooting.md#a-destroy-times-out-while-machine-image-scanning-is-on)).
- If Inspector is already on in the account and Region, import it before the first apply
  ([An account where Inspector is already on](getting-started.md#an-account-where-inspector-is-already-on)).

![Diagram of what the module configures. Your Terraform calls the module in one AWS account and Region. The module
creates one resource, Inspector's enabler. Amazon EC2, Amazon ECR and Lambda standard scanning are on by default, and
Lambda code scanning is off by default; each has an input. Turning EC2 scanning on adds Systems Manager associations,
ECR scanning moves the private registry to enhanced scanning, and Lambda standard scanning adds a CloudTrail
service-linked channel. The module has no input for the EC2 scan mode, the ECR re-scan durations, EC2 deep inspection,
suppression rules, machine image scanning and Code Security. Findings go to Inspector, EventBridge and Security
Hub.](assets/architecture.svg)

## Features

- EC2 scanning, on by default: `enable_ec2_scanning`.
- ECR scanning, on by default: `enable_ecr_scanning`.
- Lambda standard scanning, on by default: `enable_lambda_scanning`.
- Lambda code scanning, off by default: `enable_lambda_code_scanning`. It needs Lambda standard scanning, and isn't
  available in every Region ([Region-specific feature availability][insp-regions]).
- Every scan type off, and Lambda code scanning without Lambda standard scanning, fail at plan with a message that names
  the inputs.
- The outputs `account_id` and `resource_types`: the account Inspector is enabled in, and the scan types the module
  enables.

## Quick start

```hcl
module "inspector" {
  source  = "registry.infrahouse.com/infrahouse/inspector-configuration/aws"
  version = "0.2.0"
}
```

In an account and Region where Inspector is off, an apply creates one resource, the enabler. It turns on EC2, ECR and
Lambda standard scanning, and changes three other services:

- **ECR.** The private registry goes from basic to enhanced scanning ([Activating a scan type][insp-activate]). If your
  Terraform manages the registry's scanning configuration, read
  [Troubleshooting](troubleshooting.md#the-ecr-registry-flips-between-basic-and-enhanced-scanning) first.
- **Systems Manager.** Inspector adds SSM associations that collect the instances' software inventory
  ([SSM resources created for scanning][insp-ec2]).
- **CloudTrail.** Inspector adds a service-linked channel for Lambda scanning
  ([Scanning Lambda functions][insp-lambda]).

Inspector charges for what it scans ([Amazon Inspector pricing][insp-pricing]).

## Where to go next

- [Getting started](getting-started.md): the prerequisites, the first deployment, how to check the result, an account
  where Inspector is already on, and how to cover another Region.
- [Architecture](architecture.md): what the module creates, what each scan type changes in the account, what a destroy
  turns off, and where findings go.
- [Configuration](configuration.md): every input and output, what fails at plan, and the settings outside Terraform.
- [Findings](findings.md): what an instance's and an image's finding name, and how to check a finding in your own
  account.
- [Examples](examples.md): the two examples, and when to use each.
- [Troubleshooting](troubleshooting.md): problems, their causes and their fixes.
- [Testing](testing.md): what the tests do, and how to run them.
- [Changelog](changelog.md): what each release changed, made by git-cliff from Conventional Commits.

[insp-activate]: https://docs.aws.amazon.com/inspector/latest/user/activate-scans.html
[insp-off]: https://docs.aws.amazon.com/inspector/latest/user/deactivating-best-practices.html
[insp-regions]: https://docs.aws.amazon.com/inspector/latest/user/inspector_regions.html#ins-regional-feature-availability
[insp-ec2]: https://docs.aws.amazon.com/inspector/latest/user/scanning-ec2.html
[insp-lambda]: https://docs.aws.amazon.com/inspector/latest/user/scanning-lambda.html
[insp-pricing]: https://aws.amazon.com/inspector/pricing/
