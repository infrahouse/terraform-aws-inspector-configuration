# Architecture

![Diagram of what the module configures. Your Terraform calls the module in one AWS account and Region. The module
creates one resource, Inspector's enabler. Amazon EC2, Amazon ECR and Lambda standard scanning are on by default, and
Lambda code scanning is off by default; each has an input. Turning EC2 scanning on adds Systems Manager associations,
ECR scanning moves the private registry to enhanced scanning, and Lambda standard scanning adds a CloudTrail
service-linked channel. The module has no input for the EC2 scan mode, the ECR re-scan durations, EC2 deep inspection,
suppression rules, machine image scanning and Code Security. Findings go to Inspector, EventBridge and Security
Hub.](assets/architecture.svg)

`docs/assets/architecture.py` draws the diagram, with Python's standard library only. Change the script, never the
SVG: `python docs/assets/architecture.py` writes it, and `--check` fails when the two differ.

## What the module creates

The module creates one resource, `aws_inspector2_enabler.main`, for the account and the Region of the caller's provider.
It finds the account with the data source `aws_caller_identity`. The module's test asserts that it manages nothing but
Inspector resources.

Inspector has one state for each account and Region, so call the module once for each Region
([Cover another Region](getting-started.md#cover-another-region)).

## The module is authoritative

The enabler holds the whole list of scan types, and hashicorp/aws makes the account match it
([enabler.go at v6.75.0][provider-enabler]):

- **On an apply,** it enables the scan types whose inputs are `true`, and disables every other one it knows that is on.
  That includes a scan type someone turned on outside Terraform, and Inspector Code Security (`CODE_REPOSITORY`), which
  has no input in the module.
- **On a plan,** it reads which scan types are on. One that was turned on or off outside Terraform shows as a change,
  and the next apply undoes it.
- **On a destroy,** it disables every scan type it knows that is on, whoever turned it on, and waits until Inspector is
  off in the account. Inspector is off in the Region once every scan type is off. AWS says that Inspector then deletes
  the account's findings and all of its scan settings, with the filters and the suppression rules
  ([Deactivating Amazon Inspector][insp-off]). Replacing the enabler does the same: it is a destroy, then a create.

In an account where Inspector is already on, import the enabler before the first apply: creating it there can fail
([An account where Inspector is already on](getting-started.md#an-account-where-inspector-is-already-on)).

**Machine image scanning** is a scan type of its own ([Automated scan types][insp-scan-types]) that the enabler doesn't
accept: hashicorp/aws 6.75.0 knows `EC2`, `ECR`, `LAMBDA`, `LAMBDA_CODE` and `CODE_REPOSITORY`. The module leaves it as
it is. If it is on, turn it off before you destroy the module
([Troubleshooting](troubleshooting.md#a-destroy-times-out-while-machine-image-scanning-is-on)).

## What each scan type changes

AWS documents what Inspector changes when a scan type is turned on ([Activating a scan type][insp-activate]) and off
([Deactivating a scan type][insp-deactivate]). Turning any of them off loses access to the findings it produced.

### EC2 scanning

`enable_ec2_scanning`, on by default. Inspector scans instances for package vulnerabilities and network reachability
issues ([Scanning Amazon EC2 instances][insp-ec2]).

- **Turning it on** adds SSM associations and a resource data sync to the account
  ([SSM resources created for scanning][insp-ec2]). In the module's test runs, Inspector added four associations, whose
  names all end in `-do-not-delete`: `InspectorDistributor`, `InspectorInventoryCollection`, `InspectorLinuxDistributor`
  and `InspectorVmScannerDistributor`. In the first run it also added `InvokeInspectorLinuxSsmPlugin` (observed on
  2026-12-17).
- It also sets hybrid scanning: Inspector takes EBS snapshots of eligible instances that Systems Manager doesn't manage,
  reads their software inventory, and deletes the snapshots ([Agentless scanning][insp-agentless]).
- **Turning it off** deletes the SSM associations `InspectorDistributor-do-not-delete`,
  `InspectorInventoryCollection-do-not-delete`, `InspectorLinuxDistributor-do-not-delete`,
  `InvokeInspectorLinuxSsmPlugin-do-not-delete` and `InvokeInspectorSsmPlugin-do-not-delete`, and removes Inspector's
  SSM plugin from Windows hosts ([Deactivating a scan type][insp-deactivate]). In the module's test, none of
  Inspector's associations was left after a destroy (observed on 2026-12-17).

### ECR scanning

`enable_ecr_scanning`, on by default. Inspector scans the container images in the account's private registry for package
vulnerabilities ([Scanning Amazon ECR container images][insp-ecr]).

- **Turning it on** changes the registry's scanning configuration from basic to enhanced scanning
  ([Activating a scan type][insp-activate]). With basic scanning, Amazon ECR scans images itself, on push or when asked,
  and bills for it; with enhanced scanning, Inspector does ([Scanning Amazon ECR container images][insp-ecr]).
  In the module's test, the registry's rule covered every repository (`*`) with continuous scanning (observed on
  2026-12-17).
- **Turning it off** returns the registry to basic scanning ([Deactivating a scan type][insp-deactivate]).

Other Terraform that manages the registry's scanning configuration has to agree with the module:
[Troubleshooting](troubleshooting.md#the-ecr-registry-flips-between-basic-and-enhanced-scanning).

### Lambda standard scanning

`enable_lambda_scanning`, on by default. Inspector scans the dependencies of functions and layers for package
vulnerabilities, for the functions invoked or updated in the last 90 days
([Scanning Lambda functions][insp-lambda]).

- **Turning it on** adds a CloudTrail service-linked channel to the account ([Scanning Lambda functions][insp-lambda]).
- **Turning it off** deletes the channel, and turns Lambda code scanning off too
  ([Deactivating a scan type][insp-deactivate]).

### Lambda code scanning

`enable_lambda_code_scanning`, off by default. Inspector scans the functions' own code for code vulnerabilities
([Lambda code scanning][insp-lambda-code]).

- It needs Lambda standard scanning, and isn't available in every Region
  ([Region-specific feature availability][insp-regions]).
- **Turning it on** lets findings show snippets of the functions' code, which AWS says can include hardcoded credentials
  ([Lambda code scanning][insp-lambda-code]).

## What stays after a destroy

- **Enhanced EC2 Scanning.** In the module's test, Inspector reported it activated at the same time after each apply, so
  the destroys in between didn't reset it (observed on 2026-12-17).
- **Inspector's service-linked roles.** Inspector creates them when it is first turned on, and doesn't delete them when
  it is turned off ([Using service-linked roles][insp-slr]).
- **The ECR registry's rule.** In the module's test, the registry's scan type was `BASIC` again after a destroy, and its
  configuration still listed the continuous scanning rule that enhanced scanning had set (observed on 2026-12-17). It
  had no rule before the first apply.

## Where findings go

The module sends no notification and creates no EventBridge rule. Inspector sends its findings to:

- **Inspector's console and API.** Inspector deletes a closed finding after 3 days if the resource is gone or no longer
  scanned, and after 30 days otherwise ([Understanding findings][insp-findings]).
- **Amazon EventBridge.** Inspector publishes an event for new findings and for aggregated findings
  ([Custom responses to findings with EventBridge][insp-eventbridge]).
- **AWS Security Hub CSPM.** Once it is enabled, Inspector sends it all of its findings
  ([Integration with AWS Security Hub CSPM][insp-securityhub]).
- **The new AWS Security Hub.** It receives findings from Inspector, in OCSF ([What is AWS Security Hub?][sh-what-is]).

[Findings](findings.md) shows what a finding of an EC2 instance and one of an ECR image name, as Inspector's API and the
new Security Hub returned them in InfraHouse's test, and how to check a finding in your own account.

[provider-enabler]: https://github.com/hashicorp/terraform-provider-aws/blob/v6.75.0/internal/service/inspector2/enabler.go
[insp-activate]: https://docs.aws.amazon.com/inspector/latest/user/activate-scans.html
[insp-deactivate]: https://docs.aws.amazon.com/inspector/latest/user/deactivate-scans.html
[insp-off]: https://docs.aws.amazon.com/inspector/latest/user/deactivating-best-practices.html
[insp-scan-types]: https://docs.aws.amazon.com/inspector/latest/user/scanning-resources.html
[insp-ec2]: https://docs.aws.amazon.com/inspector/latest/user/scanning-ec2.html
[insp-agentless]: https://docs.aws.amazon.com/inspector/latest/user/scanning-ec2.html#agentless
[insp-ecr]: https://docs.aws.amazon.com/inspector/latest/user/scanning-ecr.html
[insp-lambda]: https://docs.aws.amazon.com/inspector/latest/user/scanning-lambda.html
[insp-lambda-code]: https://docs.aws.amazon.com/inspector/latest/user/scanning_resources_lambda_code.html
[insp-regions]: https://docs.aws.amazon.com/inspector/latest/user/inspector_regions.html#ins-regional-feature-availability
[insp-slr]: https://docs.aws.amazon.com/inspector/latest/user/using-service-linked-roles.html
[insp-findings]: https://docs.aws.amazon.com/inspector/latest/user/findings-understanding.html
[insp-eventbridge]: https://docs.aws.amazon.com/inspector/latest/user/findings-managing-automating-responses.html
[insp-securityhub]: https://docs.aws.amazon.com/inspector/latest/user/securityhub-integration.html
[sh-what-is]: https://docs.aws.amazon.com/securityhub/latest/userguide/what-is-securityhub-v2.html
