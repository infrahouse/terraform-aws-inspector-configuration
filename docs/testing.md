# Testing

The tests run in CI on every pull request: CI runs `make test`, the same as `make test-clean`. They run in us-east-1 of
InfraHouse's standalone test account, an AWS account outside InfraHouse's organization, so no Organizations policy and
no delegated administrator manages Inspector there. `TEST_ROLE` in the Makefile names the account's tester role, and
`TEST_REGION` the Region.

## What `make test` runs

`make test` runs these test files, in this order, and stops at the first failure, so a failure in the unit tests
changes nothing in AWS:

1. The unit tests, which need no AWS:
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

The test creates no instance, image or function, so it checks the configuration, not Inspector's findings.

## One test at a time

Inspector has one state per account and Region, so:

- Don't run the module's test while CI's test runs on any pull request of this repository.
- Never interrupt a running test: an interrupted destroy leaves Inspector on, and the next run fails on it. Turn it off
  with the credentials the test used:

    ```bash
    aws inspector2 disable --region us-east-1 --resource-types EC2 ECR LAMBDA LAMBDA_CODE CODE_REPOSITORY
    ```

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
pytest tests/test_module_source.py tests/test_architecture_diagram.py tests/test_examples.py \
  tests/test_install_hooks.py
```

`make test-keep` keeps what a test applies, for debugging. Inspector has one state per account and Region, so only one
test can keep it: give `make test-keep` a single test, and run
`terraform destroy -var-file=terraform.tfvars` in `test_data/inspector-configuration` afterwards.

## The Makefile's targets

- `make help` lists the targets. It is the default.
- `make bootstrap` installs the git hooks and the Python packages of `requirements.txt`. Run it in a virtualenv.
- `make install-hooks` installs the pre-commit and commit-msg hooks.
- `make test`, `make test-clean` and `make test-keep` run the tests, as above.
- `make format` formats the Terraform and Python files. `make lint` checks them, and that the diagram is what its script
  draws.
- `make docs` builds this site with `mkdocs build --strict`, which fails on a warning, such as a link to a page or an
  anchor that doesn't exist.
- `make clean` removes pytest's cache and `.terraform` directories.
- `make release-patch`, `make release-minor` and `make release-major` update the changelog and the version, on `main`.

After a change to the diagram's script, `python docs/assets/architecture.py` writes the SVG again.
