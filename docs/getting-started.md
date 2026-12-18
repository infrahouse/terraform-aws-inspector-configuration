# Getting started

## Prerequisites

- **Terraform and the AWS provider.** The module requires Terraform `~> 1.5` and hashicorp/aws `>= 6.8, < 7.0`, in its
  `terraform.tf`.
- **An account that manages its own Inspector.** No AWS Organizations policy and no delegated administrator may manage
  Inspector there. An Organizations policy decides which scan types are on, and takes precedence over the account's own
  settings ([Managing multiple accounts][insp-multi]). A member account of a delegated administrator can't deactivate
  Inspector ([Deactivating Amazon Inspector][insp-off]), so a destroy can't turn it off.
- **No Inspector Code Security in the Region.** The module turns it off, and that deletes its integrations, projects and
  scan configurations ([Deactivating a scan type][insp-deactivate]).
- **Permissions.** Terraform calls `inspector2:Enable`, `inspector2:Disable` and `inspector2:BatchGetAccountStatus`.
  The first time Inspector is turned on, it also creates its service-linked roles, which needs
  `iam:CreateServiceLinkedRole`. AWS's managed policy `AmazonInspector2FullAccess_v2` allows all four
  ([AmazonInspector2FullAccess_v2][insp-full-access]).

See what is on in the Region before you start:

```bash
aws inspector2 batch-get-account-status --region us-west-2
```

If `state.status` is `DISABLED`, go on with the first deployment. If it is `ENABLED`, read
[An account where Inspector is already on](#an-account-where-inspector-is-already-on) first.

## First deployment

A root module with the module's defaults, and its outputs:

```hcl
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
  region = "us-west-2"
}

module "inspector" {
  source  = "registry.infrahouse.com/infrahouse/inspector-configuration/aws"
  version = "0.2.0"
}

output "account_id" {
  value = module.inspector.account_id
}

output "resource_types" {
  value = module.inspector.resource_types
}
```

[examples/basic][example-basic] is the same root, with the Region as a variable. Initialize it and plan:

```bash
terraform init
terraform plan
```

The plan creates one resource:

```text
  # module.inspector.aws_inspector2_enabler.main will be created

Plan: 1 to add, 0 to change, 0 to destroy.
```

The apply turns on EC2, ECR and Lambda standard scanning. It also changes the ECR registry's scanning configuration, and
adds SSM associations and a CloudTrail channel: [Architecture](architecture.md#what-each-scan-type-changes) says what
each scan type changes.

```bash
terraform apply
```

## Check the result

Read the statuses back with Inspector's API ([BatchGetAccountStatus][insp-status]):

```bash
aws inspector2 batch-get-account-status --region us-west-2
```

`state.status` is `ENABLED`. In `resourceState`, `ec2`, `ecr` and `lambda` are `ENABLED`, and `lambdaCode` and
`codeRepository` are `DISABLED`. The module's test asserts the same on every run.

The private ECR registry is on enhanced scanning ([GetRegistryScanningConfiguration][ecr-get-scanning]):

```bash
aws ecr get-registry-scanning-configuration --region us-west-2
```

`scanType` is `ENHANCED`. Findings appear in Inspector as it scans the account's resources: see
[Where findings go](architecture.md#where-findings-go).

## An account where Inspector is already on

Import the enabler, and the first apply updates it in place. Don't let Terraform create it: if a scan type that the
module doesn't enable is on, hashicorp/aws turns that type off, then waits for the whole account to be off. The account
stays on, so the apply fails after 5 minutes and the enabler is marked tainted. The next apply would replace it, which
turns Inspector off in the Region and on again, with
[what that deletes](architecture.md#the-module-is-authoritative). InfraHouse saw the failure and the planned
replacement in its test account with hashicorp/aws 6.75.0 (observed on 2026-12-17). It is
[hashicorp/terraform-provider-aws#50430][provider-50430], open on that date.

1. List the scan types that are on:

    ```bash
    aws inspector2 batch-get-account-status --region us-west-2
    ```

2. Decide which of them stay on, and set the inputs accordingly. The apply turns the others off, and you lose access to
   their findings ([Deactivating a scan type][insp-deactivate]). To keep a record, export them first
   ([Exporting findings reports][insp-export]). Machine image scanning (`ami`) is the exception: the module
   [leaves it as it is](architecture.md#the-module-is-authoritative), and it has no place in the import ID below.

3. Add an `import` block to the root. Its ID is the account's ID, a hyphen, and the scan types that are on, sorted and
   joined with colons:

    ```hcl
    import {
      to = module.inspector.aws_inspector2_enabler.main
      id = "123456789012-EC2:ECR:LAMBDA:LAMBDA_CODE"
    }
    ```

4. Plan, and read what changes. With the module's defaults and the four types above on, the plan imports the enabler and
   updates it in place, without `LAMBDA_CODE`:

    ```text
    Plan: 1 to import, 0 to add, 1 to change, 0 to destroy.
    ```

5. Apply it. Then remove the `import` block.

The module's test does the same on every run: it turns the four scan types on with Inspector's API, imports the
enabler, applies the defaults, and asserts that Lambda code scanning is off and that the other three are still on.

## Cover another Region

Inspector is on or off for each Region separately ([Activating a scan type][insp-activate]). The module manages the
Region of its provider, so call it once for each Region, with that Region's provider:

```hcl
provider "aws" {
  alias  = "us_east_1"
  region = "us-east-1"
}

module "inspector_us_east_1" {
  source  = "registry.infrahouse.com/infrahouse/inspector-configuration/aws"
  version = "0.2.0"

  providers = {
    aws = aws.us_east_1
  }
}
```

Lambda code scanning isn't available in every Region ([Region-specific feature availability][insp-regions]).

## Next steps

- [Architecture](architecture.md): what each scan type changes in the account, and what a destroy turns off.
- [Configuration](configuration.md): every input and output, and the settings outside Terraform.
- [Examples](examples.md): the two examples, and when to use each.

[insp-multi]: https://docs.aws.amazon.com/inspector/latest/user/managing-multiple-accounts.html
[insp-off]: https://docs.aws.amazon.com/inspector/latest/user/deactivating-best-practices.html
[insp-activate]: https://docs.aws.amazon.com/inspector/latest/user/activate-scans.html
[insp-deactivate]: https://docs.aws.amazon.com/inspector/latest/user/deactivate-scans.html
[insp-export]: https://docs.aws.amazon.com/inspector/latest/user/findings-managing-exporting-reports.html
[insp-regions]: https://docs.aws.amazon.com/inspector/latest/user/inspector_regions.html#ins-regional-feature-availability
[insp-full-access]: https://docs.aws.amazon.com/aws-managed-policy/latest/reference/AmazonInspector2FullAccess_v2.html
[insp-status]: https://docs.aws.amazon.com/inspector/v2/APIReference/API_BatchGetAccountStatus.html
[ecr-get-scanning]: https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_GetRegistryScanningConfiguration.html
[provider-50430]: https://github.com/hashicorp/terraform-provider-aws/issues/50430
[example-basic]: https://github.com/infrahouse/terraform-aws-inspector-configuration/tree/main/examples/basic
