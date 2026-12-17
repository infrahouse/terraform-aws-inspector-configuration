"""
The module's test. It applies the module in a Region where Inspector is off, reads the account's
statuses back with Inspector's API, and destroys it. Inspector has one state per account and Region,
so the configurations and the provider versions run one after another.
"""

import json
from os import path as osp
from subprocess import CalledProcessError
from typing import Any, Dict, Optional

import pytest
from pytest_infrahouse import terraform_apply

from tests.conftest import LOG, TERRAFORM_ROOT_DIR
from tests.helpers import Inspector, ModuleInputs, RootModule

# The oldest hashicorp/aws the module allows, and the latest.
AWS_PROVIDER_VERSIONS = {"aws-6.8.0": "6.8.0", "aws-6-latest": "~> 6.8"}

CONFIGURATIONS = {
    # No input set.
    "defaults": ModuleInputs(),
    # EC2 and ECR scanning off, and Lambda code scanning on: the opposite of the defaults.
    "inverted": ModuleInputs(
        enable_ec2_scanning=False,
        enable_ecr_scanning=False,
        enable_lambda_code_scanning=True,
    ),
    # Lambda standard scanning off too, which neither configuration above has.
    "ec2_only": ModuleInputs(
        enable_ecr_scanning=False,
        enable_lambda_scanning=False,
    ),
}

# terraform_apply retries a failed command by default. When the enabler's create fails, Terraform marks it tainted and
# the next apply replaces it, which may pass: a retry would hide an apply that fails for the module's user.
MAX_RETRIES = 1


class ModuleCheck:
    """
    The root that calls the module, and what every apply and every destroy of it must leave.
    """

    def __init__(self, inspector: Inspector, label: str):
        """
        :param inspector: Inspector in the test's account and Region.
        :param label: What is tested, for the log and the assertions' messages.
        """
        self.root = RootModule(osp.join(TERRAFORM_ROOT_DIR, "inspector-configuration"))
        self._inspector = inspector
        self._label = label

    # --- Public methods ---

    def after_apply(self, inputs: ModuleInputs, outputs: Dict[str, Any]) -> None:
        """
        Check Inspector's statuses, the ECR registry's scan type, the outputs and the managed
        resources, and that a second plan has no changes.

        :param inputs: The module's inputs that were applied.
        :param outputs: The root's outputs, as ``terraform output -json`` writes them.
        """
        state = self._inspector.read()
        registry = self._inspector.registry_scanning
        LOG.info("%s: statuses after the apply: %s", self._label, state.statuses)
        LOG.info("%s: the ECR registry after the apply: %s", self._label, registry)
        LOG.info(
            "%s: settings Inspector sets, not the module: %s",
            self._label,
            json.dumps(
                self._inspector.unmanaged_settings,
                indent=2,
                sort_keys=True,
                default=str,
            ),
        )
        LOG.info(
            "%s: Inspector's SSM associations after the apply: %s",
            self._label,
            self._inspector.ssm_associations,
        )
        assert (
            state.mismatches(inputs) == {}
        ), f"Inspector's statuses don't match the module's inputs ({self._label})"
        assert (
            registry["scanType"] == inputs.expected_registry_scan_type
        ), f"The ECR registry's scan type doesn't match enable_ecr_scanning ({self._label})"
        assert outputs["account_id"]["value"] == self._inspector.account_id
        assert outputs["resource_types"]["value"] == inputs.expected_resource_types
        not_inspector = [
            address
            for address in self.root.managed_resources()
            if not address.startswith("module.inspector.aws_inspector2_")
        ]
        assert (
            not_inspector == []
        ), f"The module manages more than Inspector: {not_inspector}"
        assert (
            self.root.pending_changes() is None
        ), f"A plan after the apply has changes ({self._label})"

    def after_destroy(self) -> None:
        """
        Check that Inspector is off in the Region, and that the ECR registry is back on basic
        scanning.
        """
        state = self._inspector.read()
        registry = self._inspector.registry_scanning
        LOG.info("%s: statuses after the destroy: %s", self._label, state.statuses)
        LOG.info("%s: the ECR registry after the destroy: %s", self._label, registry)
        LOG.info(
            "%s: Inspector's SSM associations after the destroy: %s",
            self._label,
            self._inspector.ssm_associations,
        )
        assert (
            state.not_disabled == {}
        ), f"terraform destroy left Inspector on in {self._inspector.region} ({self._label})"
        assert (
            registry["scanType"] == "BASIC"
        ), f"terraform destroy left the ECR registry on enhanced scanning ({self._label})"


@pytest.mark.parametrize(
    "aws_provider_version",
    AWS_PROVIDER_VERSIONS.values(),
    ids=AWS_PROVIDER_VERSIONS.keys(),
)
@pytest.mark.parametrize(
    "configuration", CONFIGURATIONS.keys(), ids=CONFIGURATIONS.keys()
)
@pytest.mark.usefixtures("inspector_is_off")
def test_module(
    keep_after: bool,
    test_role_arn: Optional[str],
    aws_region: str,
    aws_provider_version: str,
    configuration: str,
    inspector: Inspector,
) -> None:
    """
    Apply the module where Inspector is off, check each scan type's status, the ECR registry's scan
    type, the outputs and the managed resources, check that a second plan has no changes, destroy it,
    and check that Inspector is off.
    """
    inputs = CONFIGURATIONS[configuration]
    check = ModuleCheck(
        inspector, f"{configuration}, hashicorp/aws {aws_provider_version}"
    )
    check.root.prepare(aws_region, test_role_arn, aws_provider_version, inputs)
    with terraform_apply(
        check.root.path,
        destroy_after=not keep_after,
        json_output=True,
        max_retries=MAX_RETRIES,
    ) as outputs:
        check.after_apply(inputs, outputs)
    if not keep_after:
        check.after_destroy()


@pytest.mark.usefixtures("inspector_is_off")
def test_update_in_place(
    keep_after: bool,
    test_role_arn: Optional[str],
    aws_region: str,
    inspector: Inspector,
) -> None:
    """
    Turn one scan type off and another on in a deployed module. Terraform updates the enabler in
    place: a replacement would turn every type off in between.
    """
    before = CONFIGURATIONS["defaults"]
    after = ModuleInputs(enable_ecr_scanning=False, enable_lambda_code_scanning=True)
    check = ModuleCheck(inspector, "update in place")
    check.root.prepare(
        aws_region, test_role_arn, AWS_PROVIDER_VERSIONS["aws-6-latest"], before
    )
    with terraform_apply(
        check.root.path,
        destroy_after=not keep_after,
        json_output=True,
        max_retries=MAX_RETRIES,
    ) as outputs:
        check.after_apply(before, outputs)
        check.root.set_inputs(aws_region, test_role_arn, after)
        assert check.root.planned_actions() == {RootModule.ENABLER: ["update"]}
        check.after_apply(after, check.root.apply_plan())
    if not keep_after:
        check.after_destroy()


@pytest.mark.usefixtures("all_scan_types_on")
def test_import_where_inspector_is_on(
    keep_after: bool,
    test_role_arn: Optional[str],
    aws_region: str,
    inspector: Inspector,
) -> None:
    """
    Bring an account where Inspector is already on under the module as the documentation says, with
    an ``import`` block. The apply updates the enabler in place, and turns off Lambda code scanning,
    which is on outside Terraform and off in the module's defaults.
    """
    inputs = CONFIGURATIONS["defaults"]
    check = ModuleCheck(inspector, "import where Inspector is on")
    check.root.prepare(
        aws_region,
        test_role_arn,
        AWS_PROVIDER_VERSIONS["aws-6-latest"],
        inputs,
        import_id=f"{inspector.account_id}-EC2:ECR:LAMBDA:LAMBDA_CODE",
    )
    check.root.init()
    assert check.root.planned_actions() == {RootModule.ENABLER: ["update"]}
    with terraform_apply(
        check.root.path,
        destroy_after=not keep_after,
        json_output=True,
        max_retries=MAX_RETRIES,
    ) as outputs:
        check.after_apply(inputs, outputs)
    if not keep_after:
        check.after_destroy()


@pytest.mark.parametrize(
    "inputs, message",
    [
        (
            ModuleInputs(
                enable_ec2_scanning=False,
                enable_ecr_scanning=False,
                enable_lambda_scanning=False,
            ),
            "Every scan type is off. Set at least one of enable_ec2_scanning, enable_ecr_scanning "
            "or enable_lambda_scanning to true.",
        ),
        (
            ModuleInputs(
                enable_lambda_scanning=False, enable_lambda_code_scanning=True
            ),
            "enable_lambda_code_scanning is true but enable_lambda_scanning is false.",
        ),
    ],
    ids=["every-type-off", "lambda-code-without-lambda"],
)
def test_invalid_inputs(
    test_role_arn: Optional[str], aws_region: str, inputs: ModuleInputs, message: str
) -> None:
    """
    Every scan type off, or Lambda code scanning without Lambda standard scanning, fails at plan with
    the module's message.
    """
    root = RootModule(osp.join(TERRAFORM_ROOT_DIR, "inspector-configuration"))
    root.prepare(
        aws_region, test_role_arn, AWS_PROVIDER_VERSIONS["aws-6-latest"], inputs
    )
    root.init()
    with pytest.raises(CalledProcessError) as error:
        root.planned_actions()
    # Terraform draws a box around a diagnostic and may wrap its lines.
    stderr = " ".join(error.value.stderr.replace("│", " ").split())
    assert message in stderr, stderr
