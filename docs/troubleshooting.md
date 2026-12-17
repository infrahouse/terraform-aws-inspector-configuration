# Troubleshooting

Each problem below has its cause, its fix, and the page that explains it.

## The first apply fails with a timeout after 5 minutes

The error ends like this:

```text
timeout while waiting for resource to be gone (last state: 'IN_PROGRESS', timeout: 5m0s)
```

**Cause.** Inspector was already on in the account and Region, with a scan type the module doesn't enable. Creating the
enabler turns that scan type off, then waits for the whole account to be off, which it never is. A longer timeout
doesn't help ([hashicorp/terraform-provider-aws#50430][provider-50430], open on 2026-12-17). Terraform marks the
enabler as tainted, so the next apply would replace it: turn Inspector off in the Region, and on again, with
[what that deletes](architecture.md#the-module-is-authoritative).

**Fix.** The scan types are already as the module wants them. Check that, then clear the mark:

```bash
aws inspector2 batch-get-account-status --region us-west-2
terraform untaint module.inspector.aws_inspector2_enabler.main
terraform plan
```

The plan then has no changes, as in InfraHouse's test account (observed on 2026-12-17, with hashicorp/aws 6.75.0). To
avoid the failure in another account or Region, import the enabler before the first apply.

**See** [An account where Inspector is already on](getting-started.md#an-account-where-inspector-is-already-on).

## A scan type turned on outside Terraform is turned off

**Cause.** The module is authoritative. A scan type whose input is `false` shows as a change on the next plan when
someone turns it on, and the apply turns it off. Inspector Code Security has no input in the module, so the module
always turns it off, and that deletes its integrations, projects and scan configurations
([Deactivating a scan type][insp-deactivate]).

**Fix.** To keep the scan type, set its input to `true`. In an account that uses Code Security, don't use the module.

**See** [The module is authoritative](architecture.md#the-module-is-authoritative).

## The ECR registry flips between basic and enhanced scanning

**Cause.** The registry's scanning configuration is managed in two places. Turning ECR scanning on in Inspector changes
the private registry to enhanced scanning, and turning it off returns it to basic scanning
([Activating a scan type][insp-activate], [Deactivating a scan type][insp-deactivate]). The resource
`aws_ecr_registry_scanning_configuration` sets the same configuration ([its documentation][tf-ecr-scanning]). If it
declares `BASIC` while the module turns ECR scanning on, that resource's next plan changes the registry back. Enhanced
scanning turned on through Amazon ECR also activates the integration with Inspector
([Integration with Amazon ECR][insp-ecr-integration]), which the module turns off when `enable_ecr_scanning` is `false`.

**Fix.** Make the two agree: `scan_type = "ENHANCED"` in that resource with `enable_ecr_scanning = true`, or `BASIC`
with `false`. If you don't need your own scan filters, remove the resource: the rule Inspector sets covers every
repository with continuous scanning (observed on 2026-12-17).

**See** [ECR scanning](architecture.md#ecr-scanning).

## Inspector refuses a change with `BLOCKED_BY_ORGANIZATION_POLICY`

**Cause.** An AWS Organizations policy manages Inspector in the account. It decides which scan types are on, and the
account can't turn them off through Inspector's console or API ([Deactivating Amazon Inspector][insp-off]).
`BLOCKED_BY_ORGANIZATION_POLICY` is the error code Inspector's API has for it ([FailedAccount][insp-failed-account]). A
member account of a delegated administrator can't turn Inspector off either
([Deactivating Amazon Inspector][insp-off]).

**Fix.** Set the scan types in the policy, or ask the delegated administrator. The module isn't for that account: remove
the enabler from Terraform's state instead of destroying it.

```bash
terraform state rm module.inspector.aws_inspector2_enabler.main
```

**See** [Prerequisites](getting-started.md#prerequisites).

## The plan fails because Lambda code scanning needs Lambda standard scanning

**Cause.** `enable_lambda_code_scanning` is `true` and `enable_lambda_scanning` is `false`. AWS requires Lambda standard
scanning first ([Activating a scan type][insp-activate]), and the module refuses the combination at plan.

**Fix.** Set `enable_lambda_scanning` to `true`, or `enable_lambda_code_scanning` to `false`.

**See** [What fails at plan](configuration.md#what-fails-at-plan).

## The apply fails with "Lambda code scanning is not supported"

**Cause.** The provider's Region doesn't offer Lambda code scanning. AWS's page has this error, an
`AccessDeniedException`, and the Regions that offer the scan type
([Region-specific feature availability][insp-regions]).

**Fix.** Set `enable_lambda_code_scanning` to `false` in that Region, or call the module with the provider of a Region
that offers it.

**See** [Lambda code scanning](architecture.md#lambda-code-scanning).

## An apply right after a destroy waits

**Cause.** Inspector may still be turning a scan type off. It then answers `DISABLE_IN_PROGRESS`. When hashicorp/aws
creates the enabler, it tries again until Inspector accepts the call, for 5 minutes by default
([enabler.go at v6.75.0][provider-enabler]). A destroy waits until the account is off, so this happens when something
else turned Inspector off, such as the console, or when a destroy was interrupted.

**Fix.** Wait. If the apply times out, wait until `aws inspector2 batch-get-account-status` shows no `DISABLING`, and
apply again.

**See** [The module is authoritative](architecture.md#the-module-is-authoritative).

## A destroy times out while machine image scanning is on

**Cause.** hashicorp/aws 6.75.0's enabler doesn't know machine image scanning, so a destroy leaves it on. It then waits
for the whole account to be off, which it never is ([enabler.go at v6.75.0][provider-enabler]). The other scan types
are off by then.

**Fix.** Turn machine image scanning off ([Deactivating a scan type][insp-deactivate]), and run the destroy again. To
keep it on, remove the enabler from Terraform's state after the failed destroy:

```bash
terraform state rm module.inspector.aws_inspector2_enabler.main
```

**See** [The module is authoritative](architecture.md#the-module-is-authoritative).

[insp-activate]: https://docs.aws.amazon.com/inspector/latest/user/activate-scans.html
[insp-deactivate]: https://docs.aws.amazon.com/inspector/latest/user/deactivate-scans.html
[insp-off]: https://docs.aws.amazon.com/inspector/latest/user/deactivating-best-practices.html
[insp-ecr-integration]: https://docs.aws.amazon.com/inspector/latest/user/ecr-integration.html
[insp-regions]: https://docs.aws.amazon.com/inspector/latest/user/inspector_regions.html#ins-regional-feature-availability
[insp-failed-account]: https://docs.aws.amazon.com/inspector/v2/APIReference/API_FailedAccount.html
[tf-ecr-scanning]: https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/ecr_registry_scanning_configuration
[provider-50430]: https://github.com/hashicorp/terraform-provider-aws/issues/50430
[provider-enabler]: https://github.com/hashicorp/terraform-provider-aws/blob/v6.75.0/internal/service/inspector2/enabler.go
