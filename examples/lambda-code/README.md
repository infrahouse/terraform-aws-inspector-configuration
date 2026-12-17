# Lambda code scanning example

Amazon Inspector in one AWS account and Region, with the module's defaults and Lambda code scanning.

Lambda code scanning isn't available in every Region: choose one that AWS lists under
[Region-specific feature availability][insp-regions].

## What this example enables and changes

It creates one resource, Inspector's enabler (`module.inspector.aws_inspector2_enabler.main`), which turns on:

- EC2 scanning (`EC2`). Inspector adds SSM associations to the account ([Scanning Amazon EC2 instances][insp-ec2]).
- ECR scanning (`ECR`). The private ECR registry goes from basic to enhanced scanning
  ([Activating a scan type][insp-activate]).
- Lambda standard scanning (`LAMBDA`). Inspector adds a CloudTrail service-linked channel
  ([Scanning Lambda functions][insp-lambda]).
- Lambda code scanning (`LAMBDA_CODE`). Inspector scans the functions' own code. Its findings can show snippets of that
  code, which AWS says can include hardcoded credentials ([Lambda code scanning][insp-lambda-code]). You can have the
  snippets encrypted with your own KMS key ([Configuration][kms-key]).

It turns Code Security off, even if it was turned on outside Terraform.

## Prerequisites

- Terraform 1.5 or later (`~> 1.5`), and credentials for the account that may turn Inspector on and off:
  [Prerequisites][prerequisites] lists the permissions.
- An account where no AWS Organizations policy or delegated administrator manages Inspector.
- A Region that offers Lambda code scanning, with Inspector off.
  `aws inspector2 batch-get-account-status --region us-west-2` shows its status. If it is on, import it before the first
  apply: [An account where Inspector is already on][already-on].

## Usage

Create a `terraform.tfvars`:

```hcl
region = "us-west-2"
```

Then apply it:

```bash
terraform init
terraform apply
```

The plan has 1 resource to add. After the apply, read the statuses back with Inspector's API:

```bash
aws inspector2 batch-get-account-status --region us-west-2
```

`ec2`, `ecr`, `lambda` and `lambdaCode` are `ENABLED`.

## Remove it

```bash
terraform destroy
```

This turns Inspector off in the Region, and the private ECR registry goes back to basic scanning. AWS says that turning
Inspector off deletes its findings, scan settings, filters and suppression rules there
([Deactivating Amazon Inspector][insp-off]). To keep a record of the findings, export them first
([Exporting findings reports][insp-export]).

If machine image scanning is on, turn it off first: hashicorp/aws can't, and the destroy times out while it is on
([Troubleshooting][ami-destroy]).

## Outputs

| Name | Description |
|------|-------------|
| `account_id` | The ID of the AWS account Inspector is enabled in |
| `resource_types` | The scan types the module enables |

[insp-regions]: https://docs.aws.amazon.com/inspector/latest/user/inspector_regions.html#ins-regional-feature-availability
[insp-activate]: https://docs.aws.amazon.com/inspector/latest/user/activate-scans.html
[insp-off]: https://docs.aws.amazon.com/inspector/latest/user/deactivating-best-practices.html
[insp-ec2]: https://docs.aws.amazon.com/inspector/latest/user/scanning-ec2.html
[insp-lambda]: https://docs.aws.amazon.com/inspector/latest/user/scanning-lambda.html
[insp-lambda-code]: https://docs.aws.amazon.com/inspector/latest/user/scanning_resources_lambda_code.html
[kms-key]: https://infrahouse.github.io/terraform-aws-inspector-configuration/configuration/#kms-key-for-lambda-code-snippets
[insp-export]: https://docs.aws.amazon.com/inspector/latest/user/findings-managing-exporting-reports.html
[prerequisites]: https://infrahouse.github.io/terraform-aws-inspector-configuration/getting-started/#prerequisites
[ami-destroy]: https://infrahouse.github.io/terraform-aws-inspector-configuration/troubleshooting/#a-destroy-times-out-while-machine-image-scanning-is-on
[already-on]: https://infrahouse.github.io/terraform-aws-inspector-configuration/getting-started/#an-account-where-inspector-is-already-on
