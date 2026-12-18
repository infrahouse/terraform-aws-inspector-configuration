# Findings

Inspector reports a vulnerable package as a package vulnerability finding, of type `PACKAGE_VULNERABILITY` in its API
([Understanding finding details][insp-finding-details]). For such a finding to become a work item, it must say what
to fix and where: the resource, the package and its installed version, the version that fixes it, and the CVE. For a
container image, it helps to know whether a running workload uses the image.

This page shows what the findings of an EC2 instance and of an ECR image named in InfraHouse's test, as Inspector's
API and the new Security Hub returned them, and how to check a finding in your own account with the script that ships
with the module, `scripts/check_finding_shape.py`.

## What the test scanned

Observed on 2026-12-18 in InfraHouse's test, `tests/test_finding_shape.py`, in us-east-1, with the module's defaults
on hashicorp/aws 6.75.0 ([Testing](testing.md#the-finding-shape-test)):

- **An EC2 instance,** t3.small, from the AMI `al2023-ami-2023.9.20251208.0-kernel-6.1-x86_64` (Amazon Linux 2023,
  created on 2025-12-03), which Systems Manager manages.
- **A container image,** `public.ecr.aws/amazonlinux/amazonlinux:2023.9.20251208.0` for linux/amd64, digest
  `sha256:13708627c793bfb5a4a79b262fbb6c9fc21856e52e7f69ae8372e9e6a0c5617c`, copied into the private ECR repository
  `inspector-finding-shape` and running as one Amazon ECS task on AWS Fargate.

Inspector reported 1,391 active package vulnerability findings of the instance, which named 3,138 vulnerable packages,
and 267 of the image, which named 444. It first observed the instance's findings 1 minute 43 seconds after the instance
launched, and the image's 26 seconds after the push. AWS says that with continuous scanning Inspector scans an image
whenever it is pushed ([Scanning Amazon ECR container images][insp-ecr-scan]).

## What an instance's finding names

The finding-shape check read this finding from `ListFindings`; `vulnerablePackages[0]` stands for
`packageVulnerabilityDetails.vulnerablePackages[0]`:

| Field | Where the finding holds it | Value |
|---|---|---|
| instance ID | `resources[0].id` | the test's instance ID |
| CVE | `packageVulnerabilityDetails.vulnerabilityId` | `CVE-2026-99929` |
| package | `vulnerablePackages[0].name` | `kernel` |
| installed version | `vulnerablePackages[0].version` | `6.1.158` |
| fixed version | `vulnerablePackages[0].fixedInVersion` | `1:6.1.193-244.420.amzn2023` |

The resource's `type` was `AWS_EC2_INSTANCE`. The finding named a second package, `kernel-tools`, with the same
versions.

## What an image's finding names

`awsEcrContainerImage` stands for `resources[0].details.awsEcrContainerImage`:

| Field | Where the finding holds it | Value |
|---|---|---|
| repository | `awsEcrContainerImage.repositoryName` | `inspector-finding-shape` |
| image digest | `awsEcrContainerImage.imageHash` | `sha256:13708627…617c`, the image's digest |
| CVE | `packageVulnerabilityDetails.vulnerabilityId` | `CVE-2026-58012` |
| package | `vulnerablePackages[0].name` | `glib2` |
| installed version | `vulnerablePackages[0].version` | `2.82.2` |
| fixed version | `vulnerablePackages[0].fixedInVersion` | `0:2.82.2-770.amzn2023` |
| in use count | `awsEcrContainerImage.inUseCount` | not in the finding |
| last in use at | `awsEcrContainerImage.lastInUseAt` | not in the finding |

The resource's `type` was `AWS_ECR_CONTAINER_IMAGE`, and its `id` the image's ARN, which holds the repository and the
digest.

## What else the findings showed

Observed in the same run's 1,658 findings:

- **The installed version is the upstream version alone.** `version` held `2.82.2`, with the package's `epoch` (`0`)
  and `release` (`767.amzn2023`) in members of their own, while `fixedInVersion` held `epoch:version-release`. For
  glib2 the upstream version was the same on both sides, and only the release changed, from `767` to `770`. A work item
  that names the installed version needs `release` too. The package's `purl` holds the full installed version:
  `pkg:rpm/amazon/glib2@2.82.2-767.amzn2023?arch=x86_64&distro=2023&epoch=0&…`.
- **A finding can name several packages.** 1,257 of the instance's 1,391 findings named more than one, such as `kernel`
  and `kernel-tools`. The check shows the first package that names a fixed version.
- **The vulnerability ID was not always a CVE.** 5 findings named an Amazon Linux advisory there instead, such as
  `ALAS2023-2026-3600` for `libseccomp`, and listed no CVE in `relatedVulnerabilities`.
- **Every package had a fix.** Every finding's `fixAvailable` was `YES`, and every package's `fixedInVersion` held a
  version. AWS's page on the console's finding details says "Fix available" is `YES` when all the affected packages
  have a fixed version, `PARTIAL` when some do and `NO` when none does, and that the fixed version shows "None
  available" when there is no fix ([Understanding finding details][insp-finding-details]). The test didn't show what
  the API returns there, so the check counts a `fixedInVersion` as a version only if it holds a digit.
- **The remediation** at the finding's level was "None Provided"; each package's said "Update affected packages to
  fixed version (or newer)."
- **The instance was scanned by Inspector's agent.** `ListCoverage` reported its `scanMode` as
  `EC2_INSPECTOR_AGENT_BASED`, as the account has Enhanced EC2 Scanning
  ([Settings outside Terraform](configuration.md#enhanced-ec2-scanning)).

## Whether a running workload uses the image

AWS says Inspector maps the images in ECR to the containers that run them on Amazon ECS and Amazon EKS, AWS Fargate
included, and that for a new image or account the data can take up to 36 hours to be available, then is updated once
every 24 hours ([Mapping container images to running containers][insp-ecr-mapping]). Inspector's API holds it in two
places:

- the image's finding: `resources[].details.awsEcrContainerImage.inUseCount` and `lastInUseAt`;
- the image's entry in `ListCoverage`: `resourceMetadata.ecrImage.inUseCount` and `lastInUseAt`.

One minute after the ECS task started, neither held it (observed on 2026-12-18). The test records the data without
waiting for it. A separate run in us-east-2 keeps the task running, and repeats the check with `--require-in-use` until
the data arrives or 36 hours pass ([Testing](testing.md#the-in-use-evidence-run)).

## As the new Security Hub returns them

The new Security Hub receives findings from Amazon Inspector ([What is AWS Security Hub?][sh-integrations]). In the
same run, with the new Security Hub on in the account and Region, `GetFindingsV2` returned each finding as an OCSF
1.9.0 "Vulnerability Finding" of the product `Inspector`, with Inspector's finding ARN in `finding_info.uid`. Where it
held the check's values, found by value (observed on 2026-12-18). `affected_packages[0]` stands for
`vulnerabilities[0].affected_packages[0]`:

| Field | Where the instance's finding holds it | Where the image's finding holds it |
|---|---|---|
| instance ID | `resources[0].uid`, `resources[0].device.instance_uid` | - |
| repository | - | `resources[0].image.repository_name`, `resources[0].name` |
| image digest | - | `resources[0].image.uid`, `resources[1].uid` |
| CVE | `vulnerabilities[0].cve.uid` | `vulnerabilities[0].cve.uid` |
| package | `affected_packages[0].name` | `affected_packages[0].name` |
| installed version | `affected_packages[0].version` | `affected_packages[0].version` |
| fixed version | `affected_packages[0].fixed_in_version` | `affected_packages[0].fixed_in_version` |

In the image's copy, `resources[0]` is of type `AWS::ECR::Repository` and `resources[1]` of type
`AWS::ECR::ContainerImage`; in the instance's, `resources[0]` is of type `AWS::EC2::Instance`.

Also observed in both copies:

- `affected_packages[]` carried each package's `epoch`, `release` and `purl` too, and the finding named every package
  Inspector's did.
- `vulnerabilities[0].is_fix_available` was `true` and `fix_coverage` was `Complete`, for Inspector's `fixAvailable`
  `YES`.
- No member's name held "in_use" or "last_use", while Inspector's finding had no in-use data either.
- Security Hub processed the instance's finding 12 seconds after Inspector created it, and the image's 23 minutes 37
  seconds after (`metadata.processed_time`). In a run in us-east-2 the same day, it processed both within 16 seconds.

## Check a finding in your own account

From a clone of the [module's repository][repository], with Python 3, boto3 and credentials of the account:

```bash
pip install boto3
python3 scripts/check_finding_shape.py --region us-east-1
```

The check reads the Region's `ACTIVE` findings of type `PACKAGE_VULNERABILITY` through Inspector's `ListFindings`. For
the EC2 instances and for the ECR images, it takes the newest finding, by `firstObservedAt`, whose package has a fix:
`fixAvailable` `YES` or `PARTIAL`. It prints the tables above for both, with the image's in-use data, and fails unless
each names every field but the in-use data. It needs `inspector2:ListFindings`.

These options narrow the findings it reads:

- `--instance-id`: the findings of one EC2 instance;
- `--repository` and `--image-digest`: the findings of images in one ECR repository, or of one image;
- `--cve`: the findings of one vulnerability, for the instance and the image;
- `--require-in-use`: fail unless the image's finding shows the image in use, with an `inUseCount` of 1 or more and a
  `lastInUseAt`.

For example, for one image, once its in-use data should be there:

```bash
python3 scripts/check_finding_shape.py --region us-east-1 --repository my-service \
  --image-digest sha256:13708627c793bfb5a4a79b262fbb6c9fc21856e52e7f69ae8372e9e6a0c5617c --require-in-use
```

It exits with:

- 0 when both findings name every field;
- 1 when a finding lacks a field;
- 2 when the command line is wrong;
- 3 when the Region has no such finding of an instance or of an image, or none of the instance, the image or the CVE
  asked for;
- 4 when it has such findings, but none whose package has a fix;
- 5 when AWS answers with an error, such as missing credentials or a denied call;
- 6 when `--require-in-use` is given and the image's finding doesn't show the image in use.

When both findings fail, it says why for each, and exits with the instance's code.

[insp-finding-details]: https://docs.aws.amazon.com/inspector/latest/user/findings-understanding-details.html
[insp-ecr-scan]: https://docs.aws.amazon.com/inspector/latest/user/scanning-ecr.html#ecr-scan-behavior
[insp-ecr-mapping]: https://docs.aws.amazon.com/inspector/latest/user/scanning-ecr.html#ecr-mapping-container-images
[sh-integrations]: https://docs.aws.amazon.com/securityhub/latest/userguide/what-is-securityhub-v2.html#securityhub-v2-integrations
[repository]: https://github.com/infrahouse/terraform-aws-inspector-configuration
