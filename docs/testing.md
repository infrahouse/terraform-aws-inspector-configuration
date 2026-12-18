# Testing

The tests run in CI on every pull request: CI runs `make test`, the same as `make test-clean`. They run in us-east-1 of
InfraHouse's standalone test account, an AWS account outside InfraHouse's organization, so no Organizations policy and
no delegated administrator manages Inspector there. `TEST_ROLE` in the Makefile names the account's tester role, and
`TEST_REGION` the Region.

## What `make test` runs

`make test` runs these test files, in this order, and stops at the first failure, so a failure in the unit tests
changes nothing in AWS, and one in `tests/test_module.py` builds nothing for the finding-shape test:

1. The unit tests, which need no AWS:
    - `tests/test_check_finding_shape.py`: the finding-shape check, `scripts/check_finding_shape.py`, against made-up
      findings of an instance and of an image: findings that pass, each missing field, a package without a fix, no
      finding, the options that narrow the findings, the in-use data with and without `--require-in-use`, and the
      command's exit codes.
    - `tests/test_module_source.py`: every call of the module in README.md, docs/ and examples/ uses the source
      `registry.infrahouse.com/infrahouse/inspector-configuration/aws`, with the current version of
      `.bumpversion.cfg` on the next line. `.bumpversion.cfg` lists every file that shows the version, and each file it
      lists holds its search string, so a release rewrites them all.
    - `tests/test_architecture_diagram.py`: `docs/assets/architecture.svg` is what `docs/assets/architecture.py`
      draws. It names every input of `variables.tf` with its default, and every scan type the module can enable.
    - `tests/test_examples.py`: each example of examples/ pins the current version, and passes
      `terraform init -backend=false` and `terraform validate` against the checkout, with no AWS credentials.
      `terraform init` downloads hashicorp/aws.
    - `tests/test_install_hooks.py`: `make install-hooks`, run in a new Git repository with this Makefile and hooks/,
      installs both hooks as regular files, even where each hook is a symlink to hooks/, and leaves hooks/ unchanged.
      The symlink case skips where the test can't create a symlink.
2. `tests/test_module.py`, in the test account. A test that turns Inspector on first checks that it is off in the
   Region, with every scan type.
    - **Each configuration** (`defaults`, `inverted` and `ec2_only`) on each hashicorp/aws version (`6.8.0`, the oldest
      the module allows, and `~> 6.8`, the latest). Together the three set each input both ways.
    - **An update in place:** the defaults, then ECR scanning off and Lambda code scanning on. The plan updates the
      enabler and doesn't replace it.
    - **An account where Inspector is already on:** the test turns the four scan types on with Inspector's API, imports
      the enabler, and applies the defaults. Lambda code scanning ends up off, and the other three stay on.
    - **What fails at plan:** every scan type off, and Lambda code scanning without Lambda standard scanning.
3. `tests/test_finding_shape.py`, the finding-shape test, [below](#the-finding-shape-test).

After each apply, the test:

1. reads the account with Inspector's API (`BatchGetAccountStatus`), and asserts that the account is `ENABLED`, that
   each scan type is `ENABLED` or `DISABLED` as the inputs ask, and that Code Security is `DISABLED`;
2. asserts that the ECR registry's scan type is `ENHANCED` with ECR scanning on, and `BASIC` with it off;
3. asserts both outputs, that the module manages nothing but Inspector resources, and that a second plan has no changes;
4. logs the settings Inspector sets and the module doesn't
   ([Settings outside Terraform](configuration.md#settings-outside-terraform)), the ECR registry's scanning
   configuration, and Inspector's SSM associations.

After each destroy, it asserts that the account and every scan type are `DISABLED`, and that the registry's scan type is
`BASIC`.

The test applies without retries. A second apply could replace an enabler whose first apply failed, and pass
([The first apply fails with a timeout](troubleshooting.md#the-first-apply-fails-with-a-timeout-after-5-minutes)).

`tests/test_module.py` creates no instance, image or function: it checks the configuration. The finding-shape test
checks the findings.

## The finding-shape test

`tests/test_finding_shape.py` proves that Inspector's package vulnerability findings of an EC2 instance and of an ECR
image name the resource, the CVE, the package, its installed version and its fixed version
([Findings](findings.md)). In pytest-infrahouse's `service_network`, it:

1. checks that Inspector is off in the Region, with every scan type, and that the new Security Hub is off; then applies
   the module with its defaults, from this checkout (`test_data/inspector-configuration`), on the latest hashicorp/aws
   the module allows;
2. turns on the new Security Hub (`aws_securityhub_account_v2`, in `test_data/security-hub`);
3. builds, in `test_data/scan-targets`, an EC2 instance that Systems Manager manages, a t3.small from the Amazon Linux
   2023 AMI `al2023-ami-2023.9.20251208.0-kernel-6.1-x86_64` pinned by ID, and an ECR repository; copies
   `public.ecr.aws/amazonlinux/amazonlinux:2023.9.20251208.0` for linux/amd64, pinned by digest, into the repository
   with Python, through the registry's HTTP API and ECR's layer upload API; and runs the image as one ECS task on
   Fargate (`test_data/ecs-service`);
4. waits until Inspector's `ListCoverage` reports the instance and the image scanned, logging their scan status and
   scan mode;
5. waits for a package finding of each, runs the check on each, and asserts that the findings name the test's
   instance, and its repository and digest;
6. records the image's in-use data, from the finding and from `ListCoverage`. If `--in-use-wait` asks, it waits that
   many minutes for the image's finding to show the image in use, as `--require-in-use` requires it, and fails if it
   doesn't; by default it doesn't wait;
7. reads both findings through the new Security Hub's `GetFindingsV2`, and fails if either doesn't arrive within an
   hour. It records which of the check's values each holds, and where, found by value;
8. destroys what it made, in the reverse order, and checks that the Region has Inspector off with every scan type, and
   no new Security Hub, ECR repository, ECS cluster or running instance. Then the fixtures destroy the network and
   the ECS task definitions.

Every wait has a limit, logs its progress, and fails with a message that says what it waited for and for how long.
The test logs both field tables, Inspector's and Security Hub's. It writes its evidence as each step completes, to
`--evidence-dir` or to a temporary directory whose path it logs: the findings as `ListFindings` and `GetFindingsV2`
returned them, every package finding of the two resources, their entries in `ListCoverage`, the ECR registry's
scanning configuration, and `summary.json`, with the field tables, the in-use data, the timings, the module's inputs,
the provider's version, the AMI and the image. The evidence holds the account's resource IDs: keep it out of the
repository.

### How long it takes

In a run on 2026-12-18 in us-east-1, `make test-clean TESTS=tests/test_finding_shape.py` took 35 minutes: 5 to build
the network, apply the module and build what it scans, 1 until Inspector had scanned both and reported their findings,
23 until the image's finding reached the new Security Hub, and 6 to tear down. The instance's finding reached it in 12
seconds.

### What it needs in the account

- On-demand standard EC2 instances: 2 vCPUs, for the t3.small. The test account allows 32 in us-east-1 and 5 in
  us-east-2 (read on 2026-12-18).
- Fargate On-Demand vCPUs: 0.25, for the task. The test account allows 30 in us-east-1 and 6 in us-east-2 (read on
  2026-12-18).
- `service_network`'s VPC, with a NAT gateway and its Elastic IP address.
- No ECR repository named `inspector-finding-shape` and no ECS cluster of that name in the Region.

## The in-use evidence run

AWS says Inspector's in-use data of a new image can take up to 36 hours to appear
([Scanning Amazon ECR container images][insp-ecr-mapping]), so CI records it and doesn't wait. A separate run keeps
the ECS task running until it appears:

1. `make test-evidence` runs the check's unit tests and the finding-shape test in `EVIDENCE_REGION`, us-east-2 by
   default, and keeps what it made. `EVIDENCE_DIR` names the evidence directory. `IN_USE_WAIT` is how many minutes the
   test waits for the data before it fails; by default 0, and step 2 is the wait, because a test that waited 36 hours
   would outlive the credentials of whoever runs it.
2. The wait: every 3 hours, run the check with the Region, the image's repository and digest, and `--require-in-use`.
   It exits with 6 while the image's finding doesn't show the image in use, and with 0 once it does. Stop at 0, or 36
   hours after the task started (`timings.task_running` in the evidence's `summary.json`), whichever comes first, and
   go to step 3 either way. An exit code of 5 is an error from AWS, such as expired credentials: sign in again, and go
   on.

    ```bash
    python3 scripts/check_finding_shape.py --region us-east-2 --repository inspector-finding-shape \
      --image-digest sha256:13708627c793bfb5a4a79b262fbb6c9fc21856e52e7f69ae8372e9e6a0c5617c --require-in-use
    ```

3. `make test-evidence-destroy` destroys what the run kept, with `python -m tests.destroy_kept_run`:
   `test_data/ecs-service`, `test_data/scan-targets`, `test_data/security-hub` and
   `test_data/inspector-configuration`, in that order, then the ECS service's task definitions and `service_network`.
   It then checks that `EVIDENCE_REGION` has Inspector off with every scan type, and no new Security Hub, ECR
   repository, ECS cluster, running instance or NAT gateway. It refuses a root whose `terraform.tfvars` is for
   another Region.

The kept run leaves Inspector on in its Region for up to a day and a half, so it runs in another Region than
`TEST_REGION`, where CI's runs would fail on it. Run it from a clone and a virtualenv of its own: pytest-infrahouse
keeps Terraform's state where each root is, the test's roots in test_data/ and `service_network`'s in the installed
package (`pytest_infrahouse/data/service-network`), so another run from the same clone or virtualenv would read the
kept run's state.

## One test at a time

Inspector has one state per account and Region, so:

- Don't run the module's test while CI's test runs on any pull request of this repository.
- Don't run the finding-shape test while another test turns the new Security Hub on or off in the account, in any
  Region: whether one Region's change reaches another hasn't been checked.
- Never interrupt a running test: an interrupted destroy leaves Inspector on, and the next run fails on it. Turn it off
  with the credentials the test used:

    ```bash
    aws inspector2 disable --region us-east-1 --resource-types EC2 ECR LAMBDA LAMBDA_CODE CODE_REPOSITORY
    ```

- An interrupted finding-shape test can also leave the new Security Hub, an instance, an ECS service, an ECR
  repository or the network. `make test-evidence-destroy EVIDENCE_REGION=us-east-1`, with the credentials the test
  used, in the clone that ran it, destroys what its roots hold.

## Run it yourself

With credentials that may assume `TEST_ROLE`:

```bash
make bootstrap
make test-clean
```

Name one test, or one configuration, to run less:

```bash
make test-clean TESTS="tests/test_module.py -k defaults"
```

The unit tests alone need no AWS credentials, only Terraform and network access for `terraform init`, and Git and make
for `tests/test_install_hooks.py`:

```bash
pytest tests/test_check_finding_shape.py tests/test_module_source.py tests/test_architecture_diagram.py \
  tests/test_examples.py tests/test_install_hooks.py
```

`make test-keep` keeps what a test applies, for debugging. Inspector has one state per account and Region, so only one
test can keep it: give `make test-keep` a single test, and run
`terraform destroy -var-file=terraform.tfvars` in `test_data/inspector-configuration` afterwards.

## The Makefile's targets

- `make help` lists the targets. It is the default.
- `make bootstrap` installs the git hooks and the Python packages of `requirements.txt`. Run it in a virtualenv.
- `make install-hooks` installs the pre-commit and commit-msg hooks.
- `make test`, `make test-clean` and `make test-keep` run the tests, as above.
- `make test-evidence` and `make test-evidence-destroy` run and destroy the in-use evidence run, as above.
- `make format` formats the Terraform and Python files. `make lint` checks them, and that the diagram is what its script
  draws.
- `make docs` builds this site with `mkdocs build --strict`, which fails on a warning, such as a link to a page or an
  anchor that doesn't exist.
- `make clean` removes pytest's cache and `.terraform` directories.
- `make release-patch`, `make release-minor` and `make release-major` update the changelog and the version, on `main`.

After a change to the diagram's script, `python docs/assets/architecture.py` writes the SVG again.

[insp-ecr-mapping]: https://docs.aws.amazon.com/inspector/latest/user/scanning-ecr.html#ecr-mapping-container-images
