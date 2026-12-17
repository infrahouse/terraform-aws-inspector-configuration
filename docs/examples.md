# Examples

Two complete root modules are in [examples/][examples-dir] in the repository. Each has a README that says what it
enables and changes, what it needs, how to apply it and how to remove it. The test suite runs `terraform init` and
`terraform validate` on each against the module's checkout.

In an account where Inspector is already on, import the enabler before you apply either of them
([An account where Inspector is already on](getting-started.md#an-account-where-inspector-is-already-on)).

## Basic: the module's defaults

[examples/basic][example-basic] calls the module with no input:

```hcl
module "inspector" {
  source  = "registry.infrahouse.com/infrahouse/inspector-configuration/aws"
  version = "0.1.0"
}
```

Use it to scan EC2 instances, the images in the private ECR registry, and the dependencies of Lambda functions. Lambda
code scanning stays off.

## Lambda code scanning

[examples/lambda-code][example-lambda-code] adds Lambda code scanning to the defaults:

```hcl
module "inspector" {
  source  = "registry.infrahouse.com/infrahouse/inspector-configuration/aws"
  version = "0.1.0"

  enable_lambda_code_scanning = true
}
```

Use it when Inspector should also look for vulnerabilities in the functions' own code, in a Region that offers it
([Region-specific feature availability][insp-regions]). Its findings can show snippets of that code
([Lambda code scanning][insp-lambda-code]).

## Patterns

Each pattern below is a change to one of the two examples.

### Only some scan types

Set the inputs of the others to `false`. This keeps EC2 scanning only. The ECR registry stays on basic scanning, or
returns to it:

```hcl
module "inspector" {
  source  = "registry.infrahouse.com/infrahouse/inspector-configuration/aws"
  version = "0.1.0"

  enable_ecr_scanning    = false
  enable_lambda_scanning = false
}
```

### Another Region

Call the module once for each Region, with that Region's provider
([Cover another Region](getting-started.md#cover-another-region)):

```hcl
provider "aws" {
  alias  = "us_east_1"
  region = "us-east-1"
}

module "inspector_us_east_1" {
  source  = "registry.infrahouse.com/infrahouse/inspector-configuration/aws"
  version = "0.1.0"

  providers = {
    aws = aws.us_east_1
  }
}
```

[examples-dir]: https://github.com/infrahouse/terraform-aws-inspector-configuration/tree/main/examples
[example-basic]: https://github.com/infrahouse/terraform-aws-inspector-configuration/tree/main/examples/basic
[example-lambda-code]: https://github.com/infrahouse/terraform-aws-inspector-configuration/tree/main/examples/lambda-code
[insp-regions]: https://docs.aws.amazon.com/inspector/latest/user/inspector_regions.html#ins-regional-feature-availability
[insp-lambda-code]: https://docs.aws.amazon.com/inspector/latest/user/scanning_resources_lambda_code.html
