"""
Helpers of the module's test: the inputs a test configuration sets, the Terraform root that passes
them to the module, and Inspector as its API returns it.
"""

import json
from dataclasses import asdict, dataclass
from logging import getLogger
from os import path as osp, remove
from shutil import rmtree
from subprocess import CalledProcessError, CompletedProcess, run
from textwrap import dedent
from time import monotonic, sleep
from typing import Any, Dict, List, Optional, Sequence, Tuple

LOG = getLogger(__name__)

ENABLED = "ENABLED"
DISABLED = "DISABLED"

# The module's defaults, by input.
DEFAULTS = {
    "enable_ec2_scanning": True,
    "enable_ecr_scanning": True,
    "enable_lambda_scanning": True,
    "enable_lambda_code_scanning": False,
}

# Each input's scan type: its name in Inspector's Enable and in the module's resource_types output, and
# its key in BatchGetAccountStatus's resourceState.
SCAN_TYPES = {
    "enable_ec2_scanning": ("EC2", "ec2"),
    "enable_ecr_scanning": ("ECR", "ecr"),
    "enable_lambda_scanning": ("LAMBDA", "lambda"),
    "enable_lambda_code_scanning": ("LAMBDA_CODE", "lambdaCode"),
}

# The name AccountState gives the status of the account as a whole.
ACCOUNT = "account"


@dataclass(frozen=True)
class ModuleInputs:
    """
    The module's inputs that a test configuration sets. ``None`` leaves an input unset, so the
    module's default applies.
    """

    enable_ec2_scanning: Optional[bool] = None
    enable_ecr_scanning: Optional[bool] = None
    enable_lambda_scanning: Optional[bool] = None
    enable_lambda_code_scanning: Optional[bool] = None

    # --- Public properties ---

    @property
    def expected_registry_scan_type(self) -> str:
        """
        :return: The scan type the account's ECR registry must have: ``ENHANCED`` when ECR scanning
            is on, ``BASIC`` when it is off.
        """
        return "ENHANCED" if self._values["enable_ecr_scanning"] else "BASIC"

    @property
    def expected_resource_types(self) -> List[str]:
        """
        :return: The scan types the module must enable, as its ``resource_types`` output lists them.
        """
        return sorted(
            SCAN_TYPES[name][0] for name, enabled in self._values.items() if enabled
        )

    @property
    def expected_statuses(self) -> Dict[str, str]:
        """
        :return: The status the account and each scan type must have, named as in
            :py:attr:`AccountState.statuses`. Code Security, which the module doesn't offer, must be
            off.
        """
        expected = {ACCOUNT: ENABLED, "codeRepository": DISABLED}
        for name, enabled in self._values.items():
            expected[SCAN_TYPES[name][1]] = ENABLED if enabled else DISABLED
        return expected

    # --- Public methods ---

    def as_tfvars(self) -> Dict[str, Any]:
        """
        The inputs that are set, as ``.tfvars`` values.

        :return: Each input that is set, by name.
        """
        return {
            name: value for name, value in asdict(self).items() if value is not None
        }

    # --- Private properties ---

    @property
    def _values(self) -> Dict[str, bool]:
        """
        :return: Every input's value, with the module's default for those that are unset.
        """
        return {**DEFAULTS, **self.as_tfvars()}


@dataclass(frozen=True)
class AccountState:
    """
    Inspector's statuses in one account and Region, as ``BatchGetAccountStatus`` returns them.
    """

    statuses: Dict[str, str]

    # --- Public properties ---

    @property
    def not_disabled(self) -> Dict[str, str]:
        """
        :return: The statuses that aren't ``DISABLED``: the account's, as ``account``, and each scan
            type's. Empty when Inspector is off.
        """
        return {
            name: status for name, status in self.statuses.items() if status != DISABLED
        }

    # --- Public methods ---

    def mismatches(self, inputs: ModuleInputs) -> Dict[str, Dict[str, Optional[str]]]:
        """
        Compare the statuses with what the inputs ask for.

        :param inputs: The module's inputs.
        :return: Each status that differs, with its expected and actual value. Empty when all match.
        """
        return {
            name: {"expected": status, "actual": self.statuses.get(name)}
            for name, status in inputs.expected_statuses.items()
            if self.statuses.get(name) != status
        }


class Inspector:
    """
    Inspector in one AWS account and Region, and what it changes in other services there, read
    through their APIs.
    """

    def __init__(self, session: Any, region: str):
        """
        :param session: A boto3 session with credentials for the account.
        :param region: The Region.
        """
        self._region = region
        self._inspector2 = session.client("inspector2", region_name=region)
        self._ecr = session.client("ecr", region_name=region)
        self._ssm = session.client("ssm", region_name=region)
        self._sts = session.client("sts", region_name=region)

    # --- Public properties ---

    @property
    def account_id(self) -> str:
        """
        :return: The account's ID.
        """
        return self._sts.get_caller_identity()["Account"]

    @property
    def region(self) -> str:
        """
        :return: The Region.
        """
        return self._region

    @property
    def registry_scanning(self) -> Dict[str, Any]:
        """
        :return: The scanning configuration of the account's private ECR registry: ``scanType``,
            ``BASIC`` or ``ENHANCED``, and ``rules``.
        """
        response = self._ecr.get_registry_scanning_configuration()
        return response["scanningConfiguration"]

    @property
    def ssm_associations(self) -> List[str]:
        """
        :return: The names of the SSM associations Inspector made, sorted.
        """
        names = []
        for page in self._ssm.get_paginator("list_associations").paginate():
            for association in page["Associations"]:
                # An association made without a name has no AssociationName.
                names.append(association.get("AssociationName", ""))
        return sorted(name for name in names if "Inspector" in name)

    @property
    def unmanaged_settings(self) -> Dict[str, Any]:
        """
        The settings Inspector sets and the module doesn't: hashicorp/aws has no resource for them.

        :return: The responses of ``GetConfiguration`` and ``GetEc2DeepInspectionConfiguration``, by
            operation.
        """
        settings = {
            "GetConfiguration": self._inspector2.get_configuration(),
            "GetEc2DeepInspectionConfiguration": (
                self._inspector2.get_ec2_deep_inspection_configuration()
            ),
        }
        for response in settings.values():
            response.pop("ResponseMetadata", None)
        return settings

    # --- Public methods ---

    def disable(self, scan_types: Sequence[str]) -> None:
        """
        Turn scan types off with Inspector's ``Disable``, outside Terraform.

        :param scan_types: The types, such as ``EC2``.
        :raise RuntimeError: If Inspector refuses.
        """
        self._check(self._inspector2.disable(resourceTypes=list(scan_types)))

    def enable(self, scan_types: Sequence[str]) -> None:
        """
        Turn scan types on with Inspector's ``Enable``, outside Terraform.

        :param scan_types: The types, such as ``EC2``.
        :raise RuntimeError: If Inspector refuses.
        """
        self._check(self._inspector2.enable(resourceTypes=list(scan_types)))

    def read(self) -> AccountState:
        """
        Read the account's statuses with ``BatchGetAccountStatus``.

        :return: The account's status and each scan type's.
        :raise RuntimeError: If Inspector doesn't return the account.
        """
        response = self._inspector2.batch_get_account_status()
        self._check(response)
        account = response["accounts"][0]
        statuses = {ACCOUNT: account["state"]["status"]}
        for scan_type, state in account["resourceState"].items():
            statuses[scan_type] = state["status"]
        return AccountState(statuses)

    def wait_for(
        self, expected: Dict[str, str], timeout: float = 300, interval: float = 10
    ) -> None:
        """
        Wait until statuses have the values asked for, after a call outside Terraform.

        :param expected: The statuses to wait for, named as in :py:attr:`AccountState.statuses`.
        :param timeout: How many seconds to wait at most.
        :param interval: How many seconds to wait between two reads.
        :raise TimeoutError: If they don't have those values in time.
        """
        deadline = monotonic() + timeout
        while True:
            statuses = self.read().statuses
            if all(statuses.get(name) == status for name, status in expected.items()):
                return
            if monotonic() > deadline:
                raise TimeoutError(
                    f"After {timeout:.0f} seconds Inspector's statuses are {statuses}, "
                    f"not {expected}"
                )
            LOG.info("Waiting for %s. Inspector's statuses: %s", expected, statuses)
            sleep(interval)

    # --- Private methods ---

    @staticmethod
    def _check(response: Dict[str, Any]) -> None:
        """
        :param response: A response of ``Enable``, ``Disable`` or ``BatchGetAccountStatus``.
        :raise RuntimeError: If it lists a failed account.
        """
        if response.get("failedAccounts"):
            raise RuntimeError(f"Inspector refused: {response['failedAccounts']}")


class RootModule:
    """
    The Terraform root in ``test_data`` that calls the module.
    """

    # The address of the module's only resource in the root.
    ENABLER = "module.inspector.aws_inspector2_enabler.main"

    def __init__(self, path: str):
        """
        :param path: The root's directory.
        """
        self._path = path

    # --- Public properties ---

    @property
    def path(self) -> str:
        """
        :return: The root's directory.
        """
        return self._path

    # --- Public methods ---

    def apply_plan(self) -> Dict[str, Any]:
        """
        Apply the plan :py:meth:`planned_actions` saved.

        :return: The root's outputs, as ``terraform output -json`` writes them.
        :raise CalledProcessError: If Terraform fails. Its ``stdout`` and ``stderr`` are text.
        """
        self._terraform("apply", "-no-color", "-input=false", "tf.plan")
        return json.loads(self._terraform("output", "-no-color", "-json").stdout)

    def init(self) -> None:
        """
        Run ``terraform init`` in the root.

        :raise CalledProcessError: If it fails. Its ``stdout`` and ``stderr`` are text.
        """
        self._terraform("init", "-no-color", "-input=false")

    def managed_resources(self) -> List[str]:
        """
        The managed resources in the root's state: ``terraform state list``, without data sources.

        :return: Their addresses.
        :raise CalledProcessError: If ``terraform state list`` fails.
        """
        result = self._terraform("state", "list")
        return [
            address
            for address in result.stdout.split()
            if not (address.startswith("data.") or ".data." in address)
        ]

    def pending_changes(self) -> Optional[str]:
        """
        Plan the root, as it was last initialized, against what is deployed.

        :return: ``None`` when the plan has no changes, else the plan's text.
        :raise CalledProcessError: If ``terraform plan`` fails. Its ``stdout`` and ``stderr`` are text.
        """
        result = self._terraform(
            "plan",
            "-no-color",
            "-input=false",
            "-detailed-exitcode",
            "-var-file=terraform.tfvars",
            allowed_returncodes=(0, 2),
        )
        return None if result.returncode == 0 else result.stdout

    def planned_actions(self) -> Dict[str, List[str]]:
        """
        Plan the root, as it was last initialized, and save the plan for :py:meth:`apply_plan`.

        :return: What Terraform would do to each managed resource, by address, such as
            ``["update"]``, or ``["delete", "create"]`` for a replacement.
        :raise CalledProcessError: If ``terraform plan`` fails. Its ``stdout`` and ``stderr`` are text.
        """
        self._terraform(
            "plan",
            "-no-color",
            "-input=false",
            "-var-file=terraform.tfvars",
            "-out=tf.plan",
        )
        result = self._terraform(
            "show", "-no-color", "-json", "tf.plan", log_stdout=False
        )
        return {
            change["address"]: change["change"]["actions"]
            for change in json.loads(result.stdout)["resource_changes"]
            if change["mode"] == "managed"
        }

    def prepare(
        self,
        aws_region: str,
        test_role_arn: Optional[str],
        aws_provider_version: str,
        inputs: ModuleInputs,
        import_id: Optional[str] = None,
    ) -> None:
        """
        Write the root's ``terraform.tfvars`` and ``terraform.tf``, and remove what an earlier run
        left, so the root starts with the provider version asked for.

        :param aws_region: The Region the root configures Inspector in.
        :param test_role_arn: The role the provider assumes, or ``None`` for the caller's credentials.
        :param aws_provider_version: The hashicorp/aws version constraint, such as ``~> 6.8``.
        :param inputs: The module's inputs to set.
        :param import_id: The ID to import the module's enabler with, through an ``import`` block as
            the documentation gives it, or ``None`` to create the enabler.
        """
        self._remove_generated()
        self.set_inputs(aws_region, test_role_arn, inputs)
        self._write(
            "terraform.tf",
            f"""
            terraform {{
              required_providers {{
                aws = {{
                  source  = "hashicorp/aws"
                  version = "{aws_provider_version}"
                }}
              }}
            }}
            """,
        )
        if import_id is not None:
            self._write(
                "import.tf",
                f"""
                import {{
                  to = {self.ENABLER}
                  id = "{import_id}"
                }}
                """,
            )

    def set_inputs(
        self, aws_region: str, test_role_arn: Optional[str], inputs: ModuleInputs
    ) -> None:
        """
        Write the root's ``terraform.tfvars``, and leave what ``terraform init`` made.

        :param aws_region: The Region the root configures Inspector in.
        :param test_role_arn: The role the provider assumes, or ``None`` for the caller's credentials.
        :param inputs: The module's inputs to set.
        """
        values = {"region": aws_region}
        if test_role_arn:
            values["role_arn"] = test_role_arn
        values.update(inputs.as_tfvars())
        tfvars = self._render_tfvars(values)
        self._write("terraform.tfvars", tfvars)
        LOG.info("%s/terraform.tfvars:\n%s", self._path, tfvars)

    # --- Private methods ---

    def _remove_generated(self) -> None:
        """
        Remove what an earlier run left in the root: the ``.terraform`` directory and
        ``.terraform.lock.hcl``, so the next ``terraform init`` installs the provider version
        ``terraform.tf`` asks for, not the one the lock file holds; the saved plan; and
        ``import.tf``. Missing ones are skipped.
        """
        for name in (".terraform", ".terraform.lock.hcl", "tf.plan", "import.tf"):
            path = osp.join(self._path, name)
            if osp.isdir(path):
                rmtree(path)
            elif osp.isfile(path):
                remove(path)

    @staticmethod
    def _render_tfvars(values: Dict[str, Any]) -> str:
        """
        Render values as a ``.tfvars`` file, aligned as ``terraform fmt`` aligns them, so that the
        pre-commit hook's ``terraform fmt -check -recursive`` passes after a test run.

        :param values: The values, by name. Strings and booleans.
        :return: One ``name = value`` line per value.
        """
        width = max(len(name) for name in values)
        return "".join(
            f"{name.ljust(width)} = {json.dumps(value)}\n"
            for name, value in values.items()
        )

    def _terraform(
        self,
        *args: str,
        allowed_returncodes: Tuple[int, ...] = (0,),
        log_stdout: bool = True,
    ) -> CompletedProcess:
        """
        Run a Terraform command in the root, and log its output.

        :param args: The command's arguments, after ``terraform``.
        :param allowed_returncodes: The exit codes that aren't a failure.
        :param log_stdout: ``False`` to leave the command's stdout, such as a plan's JSON, out of the
            log.
        :return: The finished command, with ``stdout`` and ``stderr`` as text.
        :raise CalledProcessError: If it exits with any other code.
        """
        command = ["terraform", *args]
        result = run(
            command, cwd=self._path, capture_output=True, text=True, check=False
        )
        LOG.info(
            "%s:\n%s%s",
            " ".join(command),
            result.stdout if log_stdout else "",
            result.stderr,
        )
        if result.returncode not in allowed_returncodes:
            raise CalledProcessError(
                result.returncode, command, result.stdout, result.stderr
            )
        return result

    def _write(self, name: str, content: str) -> None:
        """
        Write a file of the root.

        :param name: The file's name.
        :param content: Its content. Common leading spaces and the first newline are removed.
        """
        with open(osp.join(self._path, name), "w", encoding="utf-8") as file:
            file.write(dedent(content).lstrip("\n"))
