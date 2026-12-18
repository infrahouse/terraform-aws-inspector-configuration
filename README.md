# terraform-aws-inspector-configuration

Amazon Inspector in one AWS account and Region, with an input for each scan type.

[![Need Help?](https://img.shields.io/badge/Need%20Help%3F-Contact%20Us-0066CC)](https://infrahouse.com/contact)
[![Docs](https://img.shields.io/badge/docs-github.io-blue)](https://infrahouse.github.io/terraform-aws-inspector-configuration/)
[![Registry](https://img.shields.io/badge/Terraform-Registry-purple?logo=terraform)](https://registry.terraform.io/modules/infrahouse/inspector-configuration/aws/latest)
[![Release](https://img.shields.io/github/release/infrahouse/terraform-aws-inspector-configuration.svg)](https://github.com/infrahouse/terraform-aws-inspector-configuration/releases/latest)
[![Amazon Inspector](https://img.shields.io/badge/AWS-Inspector-orange?logo=amazonaws)](https://aws.amazon.com/inspector/)
[![Security](https://img.shields.io/github/actions/workflow/status/infrahouse/terraform-aws-inspector-configuration/vuln-scanner-pr.yml?label=Security)](https://github.com/infrahouse/terraform-aws-inspector-configuration/actions/workflows/vuln-scanner-pr.yml)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

The module turns on Amazon Inspector's scanning of EC2 instances, ECR container images and Lambda functions in the
account and Region of your AWS provider. Each scan type has an input. Lambda code scanning is off unless you ask for it.

It is for an AWS account that manages its own Inspector, with no delegated administrator and no AWS Organizations
policy. The account's owner turns Inspector on from their own Terraform, and the documentation says what that changes
in the account.

The module is authoritative. Know this before the first apply:

- An apply enables the scan types whose inputs are `true` and turns off the others, including any that someone turned
  on outside Terraform. It also turns off Inspector Code Security, which has no input here.
- A destroy turns Inspector off in the Region. AWS says that this deletes Inspector's findings, scan settings, filters
  and suppression rules there ([Deactivating Amazon Inspector][insp-off]).
- Machine image scanning is the exception to both: hashicorp/aws can't set it, so an apply leaves it as it is
  ([Architecture][architecture]). While it is on, a destroy times out, and Inspector stays on for machine images
  ([Troubleshooting][troubleshooting]).
- If Inspector is already on in the account and Region, import it before the first apply
  ([An account where Inspector is already on][already-on]).

![Diagram of what the module configures. Your Terraform calls the module in one AWS account and Region. The module
creates one resource, Inspector's enabler. Amazon EC2, Amazon ECR and Lambda standard scanning are on by default, and
Lambda code scanning is off by default; each has an input. Turning EC2 scanning on adds Systems Manager associations,
ECR scanning moves the private registry to enhanced scanning, and Lambda standard scanning adds a CloudTrail
service-linked channel. The module has no input for the EC2 scan mode, the ECR re-scan durations, EC2 deep inspection,
suppression rules, machine image scanning and Code Security. Findings go to Inspector, EventBridge and Security
Hub.](docs/assets/architecture.svg)

## Why This Module?

What the module gives you over writing `aws_inspector2_enabler` yourself:

- One call finds the account and enables EC2, ECR and Lambda standard scanning in it.
- Two combinations the resource or AWS would refuse fail at plan, with a message that names the inputs: every scan type
  off, and Lambda code scanning without Lambda standard scanning.
- The tests apply the module in an AWS account with hashicorp/aws 6.8.0, the oldest provider it allows, and with the
  latest. They read each scan type's status through Inspector's API, and assert that a second plan is empty.
- A test covers an account where Inspector was already on: the enabler is imported and updated in place. The
  documentation gives the steps, and says why creating the enabler there can fail.
- The documentation says what turning each scan type on changes in the account, and what a destroy turns off
  ([Architecture][architecture]).
- It creates nothing but Inspector's enabler.

It is not for:

- Inspector across an AWS Organization, with a delegated administrator and member accounts or with an Organizations
  policy ([Managing multiple accounts][insp-multi]). Such a policy decides which scan types are on, and Inspector can
  answer the account's own changes with `BLOCKED_BY_ORGANIZATION_POLICY` ([FailedAccount][insp-failed-account]).
- An account that uses Inspector Code Security. The module turns it off, and AWS says that deletes its integrations,
  projects and scan configurations ([Deactivating a scan type][insp-deactivate]).

## Features

- EC2 scanning, on by default: `enable_ec2_scanning`.
- ECR scanning, on by default: `enable_ecr_scanning`.
- Lambda standard scanning, on by default: `enable_lambda_scanning`.
- Lambda code scanning, off by default: `enable_lambda_code_scanning`. It needs Lambda standard scanning, and isn't
  available in every Region ([Region-specific feature availability][insp-regions]).
- The outputs `account_id` and `resource_types`: the account Inspector is enabled in, and the scan types the module
  enables.
- A check of what Inspector's findings name, `scripts/check_finding_shape.py`, that you run in your own account. It
  reads a package vulnerability finding of an EC2 instance and one of an ECR image, and fails unless each names the
  resource, the CVE, the package, its installed version and the version that fixes it ([Findings][findings]).

## Quick Start

```hcl
module "inspector" {
  source  = "registry.infrahouse.com/infrahouse/inspector-configuration/aws"
  version = "0.2.0"
}
```

In an account and Region where Inspector is off, an apply creates one resource, the enabler. It turns on EC2, ECR and
Lambda standard scanning, and changes three other services:

- **ECR.** The private registry goes from basic to enhanced scanning ([Activating a scan type][insp-activate]). If your
  Terraform also manages the registry's scanning configuration, with `aws_ecr_registry_scanning_configuration`, that
  resource must declare `ENHANCED`: with `BASIC`, its next plan changes the registry back
  ([Troubleshooting][troubleshooting]).
- **Systems Manager.** Inspector adds SSM associations that collect the instances' software inventory
  ([SSM resources created for scanning][insp-ec2]).
- **CloudTrail.** Inspector adds a service-linked channel for Lambda scanning
  ([Scanning Lambda functions][insp-lambda]).

Inspector charges for what it scans ([Amazon Inspector pricing][insp-pricing]). [Getting Started][getting-started] goes
through the first deployment, and [examples/basic](examples/basic) is a complete root module.

## Settings outside Terraform

hashicorp/aws has no resource for the settings below, so the module doesn't set them. Inspector gave each the value
shown when the module's test first turned it on in InfraHouse's test account (observed on 2026-12-17, in us-east-1).
The test doesn't read the last one, the KMS key. Each `update-` command changes the setting in one Region.
`aws inspector2 get-configuration` and `aws inspector2 get-ec2-deep-inspection-configuration` show the current values of
all but the KMS key, which has its own command below.

AWS says that turning Inspector off deletes its scan settings ([Deactivating Amazon Inspector][insp-off]). After a
destroy and a new apply, check these settings again.

- **EC2 scan mode:** `EC2_HYBRID`. Inspector also scans instances that Systems Manager doesn't manage, from EBS
  snapshots. To scan only managed instances ([Managing scan mode][insp-scan-mode]):

    ```bash
    aws inspector2 update-configuration --ec2-configuration scanMode=EC2_SSM_AGENT_BASED
    ```

- **ECR re-scan durations:** `DAYS_7` after an image was pushed, and `DAYS_7` after it was last in use
  (`LAST_IN_USE_AT`). To monitor images for 30 days ([Configuring the re-scan duration][insp-ecr-duration]):

    ```bash
    aws inspector2 update-configuration --ecr-configuration \
      rescanDuration=DAYS_30,pullDateRescanDuration=DAYS_30,pullDateRescanMode=LAST_IN_USE_AT
    ```

- **EC2 deep inspection:** `ACTIVATED`, with no custom package paths. To add paths, up to 5 in an account
  ([Custom paths for deep inspection][insp-deep-paths]):

    ```bash
    aws inspector2 update-ec2-deep-inspection-configuration --package-paths /opt/app /srv/tools
    ```

- **Enhanced EC2 Scanning** (the Inspector VM Scanner): activated. AWS says it can't be turned back to the Inspector SSM
  plugin ([Enabling Inspector VM Scanner][insp-vm-scanner]). Where it is off, this turns it on:

    ```bash
    aws inspector2 update-configuration --ec2-configuration scanMode=EC2_HYBRID,activateVMScanner=true
    ```

- **KMS key for Lambda code snippets:** AWS says an AWS owned key encrypts the snippets of code that Lambda code
  scanning extracts, unless you set your own key, whose policy must allow it
  ([Encryption at rest for code][insp-encryption]). The first command shows your key, and fails with
  `ResourceNotFoundException` while the AWS owned key is in use. The second sets your key:

    ```bash
    aws inspector2 get-encryption-key --scan-type CODE --resource-type AWS_LAMBDA_FUNCTION
    aws inspector2 update-encryption-key --scan-type CODE --resource-type AWS_LAMBDA_FUNCTION \
      --kms-key-id arn:aws:kms:us-west-2:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab
    ```

[Configuration][configuration] has the details, and the machine image scan configuration, which applies only to a scan
type the module doesn't manage.

## Documentation

The documentation is on [GitHub Pages](https://infrahouse.github.io/terraform-aws-inspector-configuration/):

- [Getting Started][getting-started]: the prerequisites, the first deployment, an account where Inspector is already
  on, and another Region
- [Architecture][architecture]: what the module creates, what each scan type changes in the account, what a destroy
  turns off, and where findings go
- [Configuration][configuration]: every input and output, and the settings outside Terraform
- [Findings][findings]: what an instance's and an image's finding name, the image's in-use data, what the new Security
  Hub's copy carries, and how to check a finding in your own account
- [Examples][examples]: the two examples, and when to use each
- [Troubleshooting][troubleshooting]: problems, their causes and their fixes
- [Testing][testing]: what the tests do, and how to run them
- [Changelog][changelog]: what each release changed, made by git-cliff from Conventional Commits

<!-- BEGIN_TF_DOCS -->

## Requirements

| Name | Version |
|------|---------|
| <a name="requirement_terraform"></a> [terraform](#requirement\_terraform) | ~> 1.5 |
| <a name="requirement_aws"></a> [aws](#requirement\_aws) | >= 6.8, < 7.0 |

## Providers

| Name | Version |
|------|---------|
| <a name="provider_aws"></a> [aws](#provider\_aws) | >= 6.8, < 7.0 |

## Modules

No modules.

## Resources

| Name | Type |
|------|------|
| [aws_inspector2_enabler.main](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/inspector2_enabler) | resource |
| [aws_caller_identity.current](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/data-sources/caller_identity) | data source |

## Inputs

| Name | Description | Type | Default | Required |
|------|-------------|------|---------|:--------:|
| <a name="input_enable_ec2_scanning"></a> [enable\_ec2\_scanning](#input\_enable\_ec2\_scanning) | Whether Inspector scans the account's EC2 instances for package vulnerabilities and network reachability issues<br/>(Inspector's scan type EC2).<br/>Turning it on adds Inspector's SSM associations and a resource data sync to the account, and sets hybrid scanning:<br/>Inspector takes EBS snapshots of eligible instances that Systems Manager doesn't manage, and deletes them after<br/>the scan. With false, the module turns EC2 scanning off. | `bool` | `true` | no |
| <a name="input_enable_ecr_scanning"></a> [enable\_ecr\_scanning](#input\_enable\_ecr\_scanning) | Whether Inspector scans the container images in the account's private ECR registry for package vulnerabilities<br/>(Inspector's scan type ECR).<br/>Turning it on changes the registry's scanning configuration from basic to enhanced scanning; turning it off<br/>returns it to basic scanning. With false, the module turns ECR scanning off. | `bool` | `true` | no |
| <a name="input_enable_lambda_code_scanning"></a> [enable\_lambda\_code\_scanning](#input\_enable\_lambda\_code\_scanning) | Whether Inspector scans the application code of the account's Lambda functions for code vulnerabilities<br/>(Inspector's scan type LAMBDA\_CODE, Lambda code scanning).<br/>It needs enable\_lambda\_scanning, and isn't available in every Region. Its findings include snippets of the<br/>functions' code. With false, the module turns Lambda code scanning off. | `bool` | `false` | no |
| <a name="input_enable_lambda_scanning"></a> [enable\_lambda\_scanning](#input\_enable\_lambda\_scanning) | Whether Inspector scans the dependencies of the account's Lambda functions and layers for package vulnerabilities<br/>(Inspector's scan type LAMBDA, Lambda standard scanning).<br/>Turning it on adds a CloudTrail service-linked channel to the account; turning it off deletes the channel. With<br/>false, the module turns Lambda standard scanning off. | `bool` | `true` | no |

## Outputs

| Name | Description |
|------|-------------|
| <a name="output_account_id"></a> [account\_id](#output\_account\_id) | The ID of the AWS account Inspector is enabled in: the account of the caller's provider. |
| <a name="output_resource_types"></a> [resource\_types](#output\_resource\_types) | The scan types the module enables, as a sorted list of Inspector's names: EC2, ECR, LAMBDA and LAMBDA\_CODE, or<br/>those of them the inputs ask for. |
<!-- END_TF_DOCS -->

## Examples

- [examples/basic](examples/basic): the module with its defaults.
- [examples/lambda-code](examples/lambda-code): the defaults, and Lambda code scanning.

Each is a complete root module, and the test suite runs `terraform init` and `terraform validate` on each against this
checkout. The [Examples][examples] page says when to use each.

## Contributing

Contributions are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md). To report a vulnerability, see
[SECURITY.md](SECURITY.md).

## License

This module is licensed under the Apache License 2.0: see [LICENSE](LICENSE).

[getting-started]: https://infrahouse.github.io/terraform-aws-inspector-configuration/getting-started/
[already-on]: https://infrahouse.github.io/terraform-aws-inspector-configuration/getting-started/#an-account-where-inspector-is-already-on
[architecture]: https://infrahouse.github.io/terraform-aws-inspector-configuration/architecture/
[configuration]: https://infrahouse.github.io/terraform-aws-inspector-configuration/configuration/
[findings]: https://infrahouse.github.io/terraform-aws-inspector-configuration/findings/
[examples]: https://infrahouse.github.io/terraform-aws-inspector-configuration/examples/
[troubleshooting]: https://infrahouse.github.io/terraform-aws-inspector-configuration/troubleshooting/
[testing]: https://infrahouse.github.io/terraform-aws-inspector-configuration/testing/
[changelog]: https://infrahouse.github.io/terraform-aws-inspector-configuration/changelog/
[insp-activate]: https://docs.aws.amazon.com/inspector/latest/user/activate-scans.html
[insp-deactivate]: https://docs.aws.amazon.com/inspector/latest/user/deactivate-scans.html
[insp-off]: https://docs.aws.amazon.com/inspector/latest/user/deactivating-best-practices.html
[insp-multi]: https://docs.aws.amazon.com/inspector/latest/user/managing-multiple-accounts.html
[insp-failed-account]: https://docs.aws.amazon.com/inspector/v2/APIReference/API_FailedAccount.html
[insp-regions]: https://docs.aws.amazon.com/inspector/latest/user/inspector_regions.html#ins-regional-feature-availability
[insp-ec2]: https://docs.aws.amazon.com/inspector/latest/user/scanning-ec2.html
[insp-scan-mode]: https://docs.aws.amazon.com/inspector/latest/user/scanning-ec2.html#scan-mode
[insp-lambda]: https://docs.aws.amazon.com/inspector/latest/user/scanning-lambda.html
[insp-pricing]: https://aws.amazon.com/inspector/pricing/
[insp-ecr-duration]: https://docs.aws.amazon.com/inspector/latest/user/scanning_resources_configure_duration_setting_ecr.html
[insp-deep-paths]: https://docs.aws.amazon.com/inspector/latest/user/deep-inspection.html#deep-inspection-paths
[insp-encryption]: https://docs.aws.amazon.com/inspector/latest/user/encryption-rest.html#encryption-code-snippets
[insp-vm-scanner]: https://docs.aws.amazon.com/inspector/latest/user/inspector-vm-scanner-enabling.html
