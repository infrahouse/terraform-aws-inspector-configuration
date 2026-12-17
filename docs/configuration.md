# Configuration

The module manages Inspector's scan types in the account and Region of its provider. Each input turns one scan type on
with `true` and off with `false`. An input set to `null` takes its default.

| Input | Default | Inspector's scan type |
|-------|---------|-----------------------|
| `enable_ec2_scanning` | `true` | `EC2` |
| `enable_ecr_scanning` | `true` | `ECR` |
| `enable_lambda_scanning` | `true` | `LAMBDA` |
| `enable_lambda_code_scanning` | `false` | `LAMBDA_CODE` |

An input at `false` turns its scan type off, even if it was turned on outside Terraform
([The module is authoritative](architecture.md#the-module-is-authoritative)). The module takes no tags: the enabler has
none.

## Example

A call that sets every input:

```hcl
module "inspector" {
  source  = "registry.infrahouse.com/infrahouse/inspector-configuration/aws"
  version = "0.1.0"

  # Package vulnerabilities and network reachability issues of EC2 instances.
  enable_ec2_scanning = true

  # Package vulnerabilities of the images in the private ECR registry. The registry goes to enhanced scanning.
  enable_ecr_scanning = true

  # Package vulnerabilities of the dependencies of Lambda functions and layers.
  enable_lambda_scanning = true

  # Code vulnerabilities of the functions' own code. Not available in every Region.
  enable_lambda_code_scanning = true
}
```

## `enable_ec2_scanning`

Whether Inspector scans the account's EC2 instances for package vulnerabilities and network reachability issues
([Scanning Amazon EC2 instances][insp-ec2]). Turning it on adds SSM associations and a resource data sync to the
account, and sets hybrid scanning. [EC2 scanning](architecture.md#ec2-scanning) says what else changes.

An instance tagged `InspectorEc2Exclusion` is left out ([Excluding instances][insp-ec2-exclude]).

## `enable_ecr_scanning`

Whether Inspector scans the container images in the account's private ECR registry for package vulnerabilities
([Scanning Amazon ECR container images][insp-ecr]). Turning it on changes the registry's scanning configuration from
basic to enhanced scanning, and turning it off returns it to basic scanning.
[ECR scanning](architecture.md#ecr-scanning) says more.

## `enable_lambda_scanning`

Whether Inspector scans the dependencies of the account's Lambda functions and layers for package vulnerabilities
([Scanning Lambda functions][insp-lambda]). Turning it on adds a CloudTrail service-linked channel, and turning it off
deletes it. [Lambda standard scanning](architecture.md#lambda-standard-scanning) says more.

## `enable_lambda_code_scanning`

Whether Inspector scans the functions' own code for code vulnerabilities ([Lambda code scanning][insp-lambda-code]).

- It needs `enable_lambda_scanning = true`.
- It isn't available in every Region ([Region-specific feature availability][insp-regions]).
- Its findings can show snippets of the functions' code ([Lambda code scanning][insp-lambda-code]). You can have them
  encrypted with [your own KMS key](#kms-key-for-lambda-code-snippets).

## What fails at plan

Two combinations fail at plan, through preconditions on the enabler:

- **Every scan type off.** The enabler needs at least one. To turn Inspector off in the account and Region, remove the
  module. The message starts:

    ```text
    Every scan type is off. Set at least one of enable_ec2_scanning, enable_ecr_scanning or
    enable_lambda_scanning to true.
    ```

- **Lambda code scanning on with Lambda standard scanning off.** AWS requires standard scanning first
  ([Activating a scan type][insp-activate]). The message starts:

    ```text
    enable_lambda_code_scanning is true but enable_lambda_scanning is false.
    ```

## Outputs

| Output | Value |
|--------|-------|
| `account_id` | The ID of the account Inspector is enabled in: the account of the caller's provider |
| `resource_types` | The scan types the module enables, sorted: with the defaults, `["EC2", "ECR", "LAMBDA"]` |

The module's test asserts both after each apply: the account's ID against AWS STS, and the scan types against the
inputs.

## Settings outside Terraform

hashicorp/aws has no resource for the settings below. Inspector's API sets them
([UpdateConfiguration][api-update-configuration], [UpdateEc2DeepInspectionConfiguration][api-update-deep],
[UpdateEncryptionKey][api-update-encryption-key]). The module doesn't set them, and doesn't notice when they change. The
observed values are what Inspector gave InfraHouse's test account when the module's test first turned it on there
(observed on 2026-12-17, in us-east-1). The test logs them after each apply. It doesn't read the KMS key.

AWS says that turning Inspector off deletes the account's scan settings, with the filters and the suppression rules
([Deactivating Amazon Inspector][insp-off]). After a destroy and a new apply, and after the enabler was replaced, check
these settings again.

Read the current values in a Region:

```bash
aws inspector2 get-configuration --region us-west-2
aws inspector2 get-ec2-deep-inspection-configuration --region us-west-2
aws inspector2 get-encryption-key --region us-west-2 --scan-type CODE --resource-type AWS_LAMBDA_FUNCTION
```

The last one is for the [KMS key](#kms-key-for-lambda-code-snippets). AWS says it fails with
`ResourceNotFoundException` while no key of yours is set, which means that the AWS owned key is in use
([Encryption at rest for code in your findings][insp-encryption]).

The commands below change the settings of one Region. They need a recent version 2 of the AWS CLI.

### EC2 scan mode

Observed: `EC2_HYBRID`. With hybrid scanning, Inspector uses the SSM agent on the instances Systems Manager manages, and
EBS snapshots for the other eligible instances. With agent-based scanning, it scans only the instances Systems Manager
manages ([Managing scan mode][insp-scan-mode]). To change to agent-based scanning:

```bash
aws inspector2 update-configuration --region us-west-2 --ec2-configuration scanMode=EC2_SSM_AGENT_BASED
```

### Enhanced EC2 Scanning

Observed: activated (`vmScannerState.activated` is `true`). Inspector installs its VM Scanner on the managed instances,
through an SSM association ([Enabling Inspector VM Scanner][insp-vm-scanner]). AWS says an account can't go back to the
Inspector SSM plugin once it is enabled. Where it is off, this turns it on:

```bash
aws inspector2 update-configuration --region us-west-2 \
  --ec2-configuration scanMode=EC2_HYBRID,activateVMScanner=true
```

`scanMode` is required in the command, so give it the mode you want.

### EC2 deep inspection

Observed: `ACTIVATED`, with no custom package paths. Deep inspection finds vulnerable packages of application
programming languages. An account can add up to 5 paths to the ones Inspector scans by default
([Custom paths for deep inspection][insp-deep-paths]):

```bash
aws inspector2 update-ec2-deep-inspection-configuration --region us-west-2 --package-paths /opt/app /srv/tools
```

### ECR re-scan durations

Observed: `rescanDuration` `DAYS_7`, `pullDateRescanDuration` `DAYS_7` and `pullDateRescanMode` `LAST_IN_USE_AT`.
Inspector monitors an image for 7 days after it was pushed, and for 7 days after it was last in use on a cluster.
After that it stops monitoring the image and closes its findings. AWS gives these as the defaults for ECR scanning
activated on or after October 15, 2026 ([Configuring the re-scan duration][insp-ecr-duration],
[Scan behaviors for Amazon ECR scanning][insp-ecr]). To monitor images for 30 days:

```bash
aws inspector2 update-configuration --region us-west-2 --ecr-configuration \
  rescanDuration=DAYS_30,pullDateRescanDuration=DAYS_30,pullDateRescanMode=LAST_IN_USE_AT
```

### KMS key for Lambda code snippets

Lambda code scanning extracts snippets of the code it finds a vulnerability in. AWS says an AWS owned key encrypts them
by default, and that you can use a customer managed key instead, whose policy must allow it
([Encryption at rest for code in your findings][insp-encryption]). The module's test doesn't read this setting. To use
your own key:

```bash
aws inspector2 update-encryption-key --region us-west-2 --scan-type CODE --resource-type AWS_LAMBDA_FUNCTION \
  --kms-key-id arn:aws:kms:us-west-2:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab
```

### Machine image scan configuration

Observed: images created or last launched within 14 days (`DAYS_14`), scan mode `SCAN_ALL`, with copied images and
backup images left out. Inspector returns these values also while machine image scanning is off, as it was in the test.
They apply once that scan type is on, and the module doesn't manage it
([The module is authoritative](architecture.md#the-module-is-authoritative)). To widen both windows to 30 days
([Configuring machine image scanning][insp-ami-configuration]):

```bash
aws inspector2 update-configuration --region us-west-2 --ami-configuration \
  'createdWithin=DAYS_30,lastLaunchedWithin=DAYS_30,scanModeConfiguration={scanMode=SCAN_ALL}'
```

[insp-activate]: https://docs.aws.amazon.com/inspector/latest/user/activate-scans.html
[insp-ec2]: https://docs.aws.amazon.com/inspector/latest/user/scanning-ec2.html
[insp-ec2-exclude]: https://docs.aws.amazon.com/inspector/latest/user/scanning-ec2.html#exclude-ec2
[insp-scan-mode]: https://docs.aws.amazon.com/inspector/latest/user/scanning-ec2.html#scan-mode
[insp-vm-scanner]: https://docs.aws.amazon.com/inspector/latest/user/inspector-vm-scanner-enabling.html
[insp-deep-paths]: https://docs.aws.amazon.com/inspector/latest/user/deep-inspection.html#deep-inspection-paths
[insp-ecr]: https://docs.aws.amazon.com/inspector/latest/user/scanning-ecr.html
[insp-ecr-duration]: https://docs.aws.amazon.com/inspector/latest/user/scanning_resources_configure_duration_setting_ecr.html
[insp-lambda]: https://docs.aws.amazon.com/inspector/latest/user/scanning-lambda.html
[insp-lambda-code]: https://docs.aws.amazon.com/inspector/latest/user/scanning_resources_lambda_code.html
[insp-regions]: https://docs.aws.amazon.com/inspector/latest/user/inspector_regions.html#ins-regional-feature-availability
[insp-ami-configuration]: https://docs.aws.amazon.com/inspector/latest/user/machine-image-scan-configuration.html
[insp-off]: https://docs.aws.amazon.com/inspector/latest/user/deactivating-best-practices.html
[insp-encryption]: https://docs.aws.amazon.com/inspector/latest/user/encryption-rest.html#encryption-code-snippets
[api-update-encryption-key]: https://docs.aws.amazon.com/inspector/v2/APIReference/API_UpdateEncryptionKey.html
[api-update-configuration]: https://docs.aws.amazon.com/inspector/v2/APIReference/API_UpdateConfiguration.html
[api-update-deep]: https://docs.aws.amazon.com/inspector/v2/APIReference/API_UpdateEc2DeepInspectionConfiguration.html
