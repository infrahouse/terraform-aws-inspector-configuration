"""
The finding-shape test. It applies the module with its defaults, turns on the new Security Hub,
builds an EC2 instance and an ECR image that have packages with known CVEs, runs the image as an ECS
task on Fargate, waits until Inspector scans both, and runs the finding-shape check on a finding of
each. It records the image's in-use data, and reads both findings as the new Security Hub returns
them. It writes the evidence of each step as the step completes.
"""

from os import path as osp
from typing import Any, Callable, Dict, List, Optional, Tuple

from pytest_infrahouse import terraform_apply

from scripts.check_finding_shape import (
    ACTIVE,
    EC2_INSTANCE,
    ECR_IMAGE,
    NO_FIX,
    PACKAGE_VULNERABILITY,
    FieldValue,
    FindingShape,
    FindingShapeCheck,
    InspectorFindings,
)
from tests.conftest import TERRAFORM_ROOT_DIR
from tests.finding_shape import (
    ECS_CONTAINER,
    ECS_NAME,
    LOG,
    SOURCE_DIGEST,
    SOURCE_PLATFORM,
    SOURCE_REGISTRY,
    SOURCE_REPOSITORY,
    SOURCE_TAG,
    BoundedWait,
    Evidence,
    ImageCopy,
    InspectorCoverage,
    RegionContents,
    SecurityHubV2,
    TerraformRoot,
)
from tests.helpers import Inspector, ModuleInputs, RootModule
from tests.test_module import AWS_PROVIDER_VERSIONS, MAX_RETRIES

# The module's defaults, from the repository's source, on the latest hashicorp/aws it allows.
MODULE_INPUTS = ModuleInputs()
AWS_PROVIDER_VERSION = AWS_PROVIDER_VERSIONS["aws-6-latest"]

# How long the test waits, at most, in seconds, and how often it checks.
COVERAGE_TIMEOUT = 60 * 60
COVERAGE_INTERVAL = 30
FINDING_TIMEOUT = 60 * 60
FINDING_INTERVAL = 60
# The new Security Hub processed the instance's finding 12 seconds after Inspector created it, and the
# image's 23 minutes after, in a run on 2026-12-18.
SECURITY_HUB_TIMEOUT = 60 * 60
SECURITY_HUB_INTERVAL = 60
IN_USE_INTERVAL = 10 * 60

# The words whose presence in a member's name of Security Hub's finding marks it as possible in-use data.
IN_USE_WORDS = ("in_use", "inuse", "last_use", "use_count")


class FindingShapeRun:
    """
    One run of the finding-shape test: its clients, what it made, and its evidence.
    """

    def __init__(
        self,
        session: Any,
        region: str,
        role_arn: Optional[str],
        evidence: Evidence,
    ):
        """
        :param session: pytest-infrahouse's ``boto3_session``, which refreshes its credentials.
        :param region: The test's Region.
        :param role_arn: The role Terraform assumes, or ``None`` for the caller's credentials.
        :param evidence: Where the run writes its evidence.
        """
        self.evidence = evidence
        self.region = region
        self._role_arn = role_arn
        self._ec2 = session.client("ec2", region_name=region)
        self._ecr = session.client("ecr", region_name=region)
        self._ecs = session.client("ecs", region_name=region)
        self._inspector2 = session.client("inspector2", region_name=region)
        self._coverage = InspectorCoverage(self._inspector2)
        self.security_hub = SecurityHubV2(
            session.client("securityhub", region_name=region)
        )
        self.targets: Dict[str, Any] = {}
        self.shapes: Dict[str, FindingShape] = {}

    # --- Public properties ---

    @property
    def image_digest(self) -> str:
        """
        :return: The digest of the test's image.
        """
        return SOURCE_DIGEST

    @property
    def image_uri(self) -> str:
        """
        :return: The test's image in its ECR repository, by digest.
        """
        return f"{self.targets['repository_url']}@{self.image_digest}"

    # --- Public methods ---

    def after_module(self, inspector: Inspector, module: RootModule) -> None:
        """
        Record what the module's apply turned on: Inspector's statuses and settings, the ECR
        registry's scanning configuration, the module's inputs and the provider's version.

        :param inspector: Inspector in the test's account and Region.
        :param module: The root that calls the module.
        """
        state = inspector.read()
        assert (
            state.mismatches(MODULE_INPUTS) == {}
        ), f"Inspector's statuses don't match the module's defaults: {state.statuses}"
        self.evidence.record("module_inputs", MODULE_INPUTS.as_tfvars())
        self.evidence.record(
            "versions",
            {"hashicorp_aws": TerraformRoot(module.path).provider_version()},
        )
        self.evidence.record("inspector_statuses", state.statuses)
        self.evidence.record("inspector_settings", inspector.unmanaged_settings)
        self.evidence.write(
            "ecr-registry-scanning-configuration.json",
            self._ecr.get_registry_scanning_configuration(),
        )

    def after_service(self, outputs: Dict[str, Any]) -> None:
        """
        Check that the ECS service runs one task of the test's image, and record it.

        :param outputs: The outputs of ``test_data/ecs-service``.
        """
        cluster = outputs["cluster_name"]
        arns = self._ecs.list_tasks(
            cluster=cluster, serviceName=outputs["service_name"]
        )["taskArns"]
        assert len(arns) == 1, f"The service runs {len(arns)} tasks: {arns}"
        task = self._ecs.describe_tasks(cluster=cluster, tasks=arns)["tasks"][0]
        container = task["containers"][0]
        assert task["lastStatus"] == "RUNNING", f"The task is {task['lastStatus']}"
        assert container["name"] == ECS_CONTAINER
        assert (
            container.get("imageDigest") == self.image_digest
        ), f"The task runs {container.get('imageDigest')}, not {self.image_digest}"
        self.evidence.record_timing("task_running", task.get("startedAt"))
        self.evidence.record(
            "task",
            {
                "cluster": cluster,
                "service": outputs["service_name"],
                "task_definition": outputs["task_definition_arn"],
                "container": container["name"],
                "image": container["image"],
                "launch_type": task.get("launchType"),
                "platform_version": task.get("platformVersion"),
                "cpu": task.get("cpu"),
                "memory": task.get("memory"),
            },
        )

    def after_targets(self, outputs: Dict[str, Any]) -> None:
        """
        Record the instance and its AMI, and copy the image into the repository.

        :param outputs: The outputs of ``test_data/scan-targets``.
        """
        self.targets = outputs
        instance = self._ec2.describe_instances(InstanceIds=[outputs["instance_id"]])[
            "Reservations"
        ][0]["Instances"][0]
        assert instance["State"]["Name"] == "running", instance["State"]
        self.evidence.record_timing(
            "instance_running",
            {"launch_time": instance["LaunchTime"], "seen_running_at": Evidence.now()},
        )
        image = self._ec2.describe_images(
            ImageIds=[outputs["ami_id"]], IncludeDeprecated=True
        )["Images"][0]
        self.evidence.record(
            "instance",
            {
                "ami_id": image["ImageId"],
                "ami_name": image["Name"],
                "ami_created": image["CreationDate"],
                "ami_deprecation_time": image.get("DeprecationTime"),
                "instance_type": outputs["instance_type"],
                "vulnerable_packages_come_from": (
                    f"the packages of the AMI {image['Name']}, which Amazon Linux 2023's later "
                    "releases update"
                ),
            },
        )

        ImageCopy(self._ecr, outputs["repository_name"]).copy()
        pushed = self._ecr.describe_images(
            repositoryName=outputs["repository_name"],
            imageIds=[{"imageDigest": self.image_digest}],
        )["imageDetails"][0]
        self.evidence.record_timing("image_pushed", pushed["imagePushedAt"])
        self.evidence.record(
            "image",
            {
                "source": f"{SOURCE_REGISTRY}/{SOURCE_REPOSITORY}@{SOURCE_DIGEST}",
                "source_tag": SOURCE_TAG,
                "platform": SOURCE_PLATFORM,
                "repository": outputs["repository_name"],
                "digest": self.image_digest,
                "tags": pushed.get("imageTags"),
                "size_in_bytes": pushed.get("imageSizeInBytes"),
            },
        )

    def check_findings(self) -> None:
        """
        Wait for a package finding of the instance and of the image, run the finding-shape check on
        each, and record them.
        """
        criteria = {
            "instance": InspectorFindings.criteria(
                EC2_INSTANCE, instance_id=self.targets["instance_id"]
            ),
            "image": InspectorFindings.criteria(
                ECR_IMAGE,
                repository=self.targets["repository_name"],
                image_digest=self.image_digest,
            ),
        }
        findings = InspectorFindings(self._inspector2)
        first_read: Dict[str, Dict[str, Any]] = {}

        def both_found() -> Tuple[Optional[bool], str]:
            """
            :return: ``True`` once each resource has a package finding, else ``None``; and what
                was seen.
            """
            for name, filters in criteria.items():
                if name not in first_read:
                    newest = next(iter(findings.newest_first(filters)), None)
                    if newest is not None:
                        first_read[name] = {
                            "first_observed_at": newest["firstObservedAt"],
                            "first_read_at": Evidence.now(),
                        }
            seen = ", ".join(
                f"{name}: {'a finding' if name in first_read else 'none yet'}"
                for name in criteria
            )
            return (True if len(first_read) == len(criteria) else None), seen

        BoundedWait(
            f"an {ACTIVE} {PACKAGE_VULNERABILITY} finding of instance "
            f"{self.targets['instance_id']} and of image "
            f"{self.targets['repository_name']}@{self.image_digest}",
            FINDING_TIMEOUT,
            FINDING_INTERVAL,
        ).until(both_found)

        check = FindingShapeCheck(
            self._inspector2,
            self.region,
            instance_id=self.targets["instance_id"],
            repository=self.targets["repository_name"],
            image_digest=self.image_digest,
        )
        runs: Dict[str, Callable[[], FindingShape]] = {
            "instance": check.check_instance,
            "image": check.check_image,
        }
        for name, method in runs.items():
            all_findings = list(findings.newest_first(criteria[name]))
            self.evidence.write(
                f"inspector-{name}-findings-all.json", {"findings": all_findings}
            )
            self.evidence.record(f"fix_survey_{name}", self.fix_survey(all_findings))
            shape = method()
            self.shapes[name] = shape
            self.evidence.write(
                f"inspector-{name}-finding.json", {"findings": [shape.finding]}
            )
            self.evidence.record_timing(
                f"{name}_finding",
                {
                    **first_read[name],
                    "checked_finding_first_observed_at": shape.finding[
                        "firstObservedAt"
                    ],
                },
            )
            LOG.info(
                "Inspector's finding %s of the %s:\n%s",
                shape.finding_arn,
                name,
                shape.table(),
            )
        self.evidence.record(
            "field_tables",
            {
                "inspector": {
                    name: self.rows(shape.values) for name, shape in self.shapes.items()
                }
            },
        )

    def read_security_hub(self) -> None:
        """
        Wait until both findings are in the new Security Hub, and record where its copy holds the
        check's values, found by value.
        """
        wanted = {
            name: shape.finding_arn.rsplit("/", 1)[-1]
            for name, shape in self.shapes.items()
        }
        arrived: Dict[str, Dict[str, Any]] = {}

        def both_arrived() -> Tuple[Optional[bool], str]:
            """
            :return: ``True`` once both findings are in Security Hub, else ``None``; and what was
                seen.
            """
            missing = [text for name, text in wanted.items() if name not in arrived]
            found = self.security_hub.findings_with(missing)
            for name, text in wanted.items():
                if name not in arrived and text in found:
                    arrived[name] = {
                        "document": found[text],
                        "first_read_at": Evidence.now(),
                    }
            seen = ", ".join(
                f"{name}: {'there' if name in arrived else 'not there yet'}"
                for name in wanted
            )
            return (True if len(arrived) == len(wanted) else None), seen

        BoundedWait(
            "Inspector's findings "
            + " and ".join(shape.finding_arn for shape in self.shapes.values())
            + " in the new Security Hub (GetFindingsV2)",
            SECURITY_HUB_TIMEOUT,
            SECURITY_HUB_INTERVAL,
        ).until(both_arrived)

        tables = {}
        for name, shape in self.shapes.items():
            document = arrived[name]["document"]
            self.evidence.write(
                f"securityhub-{name}-finding.json", {"Findings": [document]}
            )
            self.evidence.record_timing(
                f"securityhub_{name}_finding",
                {
                    "first_read_at": arrived[name]["first_read_at"],
                    "time_fields": SecurityHubV2.names_with(document, ("time",)),
                },
            )
            required = [value for value in shape.values if value.required]
            rows, table = SecurityHubV2.field_table(document, required)
            tables[name] = {
                "rows": rows,
                "in_use_candidates": SecurityHubV2.names_with(document, IN_USE_WORDS),
            }
            LOG.info(
                "Inspector's finding %s of the %s as the new Security Hub returns it:\n%s",
                shape.finding_arn,
                name,
                table,
            )
        self.evidence.record(
            "field_tables",
            dict(self.evidence.summary["field_tables"], securityhub=tables),
        )

    def record_in_use(self, wait_minutes: int) -> None:
        """
        Record the image's in-use data, as its finding and ``ListCoverage`` show it, and wait for
        it if asked: until the image's finding shows the image in use, as the check's
        ``--require-in-use`` requires it. The data is recorded whether the wait succeeds or fails.

        :param wait_minutes: How long to wait, at most. With 0 the test reads the data once and
            doesn't wait.
        :raise TimeoutError: If ``wait_minutes`` is above 0 and the image's finding doesn't show
            the image in use within it.
        """
        repository = self.targets["repository_name"]
        criteria = InspectorFindings.criteria(
            ECR_IMAGE, repository=repository, image_digest=self.image_digest
        )
        findings = InspectorFindings(self._inspector2)
        last: Dict[str, Any] = {}

        def in_use() -> Tuple[Optional[bool], str]:
            """
            :return: ``True`` once the image's finding shows the image in use, else ``None``; and
                the data seen, which is also kept in ``last``.
            """
            finding = next(
                (
                    f
                    for f in findings.newest_first(criteria)
                    if f["findingArn"] == self.shapes["image"].finding_arn
                ),
                self.shapes["image"].finding,
            )
            image = FindingShape(finding, ECR_IMAGE)
            coverage = self._coverage.image(repository, self.image_digest) or {}
            metadata = coverage.get("resourceMetadata", {}).get("ecrImage", {})
            count = metadata.get("inUseCount")
            last.update(
                {
                    "finding": {
                        value.label: value.value
                        for value in image.values
                        if not value.required
                    },
                    "coverage": {
                        name: metadata.get(name)
                        for name in ("inUseCount", "lastInUseAt", "imagePulledAt")
                    },
                    "read_at": Evidence.now(),
                    "finding_shows_in_use": image.shows_in_use,
                    "coverage_shows_in_use": isinstance(count, int)
                    and count >= 1
                    and metadata.get("lastInUseAt") is not None,
                }
            )
            for source in ("finding", "coverage"):
                if last[f"{source}_shows_in_use"] and f"{source}_seen" not in seen:
                    seen[f"{source}_seen"] = last["read_at"]
            return (True if image.shows_in_use else None), str(last)

        seen: Dict[str, str] = {}
        try:
            if wait_minutes > 0:
                BoundedWait(
                    f"the image's finding to show image {repository}@{self.image_digest} "
                    "in use",
                    wait_minutes * 60,
                    IN_USE_INTERVAL,
                ).until(in_use)
            else:
                in_use()
        finally:
            record = {**last, "waited_up_to_minutes": wait_minutes}
            self.evidence.record("in_use", record)
            if seen:
                self.evidence.record_timing("in_use_seen", seen)
            LOG.info("The image's in-use data: %s", record)

    def root(self, name: str, values: Dict[str, Any]) -> TerraformRoot:
        """
        A root of the test, with its ``terraform.tfvars`` written.

        :param name: The root's directory in ``test_data``.
        :param values: Its values other than the Region and the role.
        :return: The root.
        """
        root = TerraformRoot(osp.join(TERRAFORM_ROOT_DIR, name))
        tfvars: Dict[str, Any] = {"region": self.region}
        if self._role_arn:
            tfvars["role_arn"] = self._role_arn
        root.write_tfvars({**tfvars, **values})
        return root

    def wait_for_coverage(self) -> None:
        """
        Wait until ``ListCoverage`` reports the instance and the image scanned, logging their scan
        status and scan mode, and record when each was first listed and first seen scanned.
        """
        instance_id = self.targets["instance_id"]
        repository = self.targets["repository_name"]
        reads: Dict[str, Callable[[], Optional[Dict[str, Any]]]] = {
            "instance": lambda: self._coverage.instance(instance_id),
            "image": lambda: self._coverage.image(repository, self.image_digest),
        }
        timings: Dict[str, Dict[str, Any]] = {name: {} for name in reads}
        latest: Dict[str, Optional[Dict[str, Any]]] = {}

        def both_scanned() -> Tuple[Optional[bool], str]:
            """
            :return: ``True`` once both are scanned, else ``None``; and their states.
            """
            for name, read in reads.items():
                resource = read()
                latest[name] = resource
                if resource is not None and "first_listed_at" not in timings[name]:
                    timings[name]["first_listed_at"] = Evidence.now()
                if InspectorCoverage.is_scanned(resource) and (
                    "seen_scanned_at" not in timings[name]
                ):
                    timings[name]["seen_scanned_at"] = Evidence.now()
                    timings[name]["last_scanned_at"] = resource["lastScannedAt"]
                    timings[name]["scan_mode"] = resource.get("scanMode")
            state = "; ".join(
                f"{name}: {InspectorCoverage.state(latest[name])}" for name in reads
            )
            done = all("seen_scanned_at" in timings[name] for name in reads)
            return (True if done else None), state

        BoundedWait(
            f"ListCoverage to report instance {instance_id} and image "
            f"{repository}@{self.image_digest} scanned",
            COVERAGE_TIMEOUT,
            COVERAGE_INTERVAL,
        ).until(both_scanned)
        for name in reads:
            self.evidence.record_timing(f"{name}_coverage", timings[name])
            self.evidence.write(f"inspector-{name}-coverage.json", latest[name])

    @staticmethod
    def fix_survey(findings: List[Dict[str, Any]]) -> Dict[str, int]:
        """
        How the findings' ``fixAvailable`` and their packages' ``fixedInVersion`` agree.

        :param findings: Findings, as ListFindings returns them.
        :return: How many packages have each pair of the finding's ``fixAvailable`` and what the
            package's ``fixedInVersion`` holds: a version, :data:`NO_FIX`, an empty string, another
            value, or nothing.
        """
        survey: Dict[str, int] = {}
        for finding in findings:
            packages = finding.get("packageVulnerabilityDetails", {}).get(
                "vulnerablePackages", []
            )
            for package in packages:
                fixed = package.get("fixedInVersion")
                if fixed is None:
                    held = "absent"
                elif fixed in (NO_FIX, ""):
                    held = repr(fixed)
                elif FieldValue.names_a_version(fixed):
                    held = "a version"
                else:
                    held = f"other: {fixed!r}"
                key = (
                    f"fixAvailable {finding.get('fixAvailable')}, fixedInVersion {held}"
                )
                survey[key] = survey.get(key, 0) + 1
        return survey

    @staticmethod
    def rows(values: List[Any]) -> List[Dict[str, Any]]:
        """
        :param values: A finding's fields, as the check read them.
        :return: Each field, where the finding holds it, and its value.
        """
        return [
            {"field": value.label, "where": value.path, "value": value.value}
            for value in values
        ]


def test_finding_shape(
    service_network: Dict[str, Any],
    boto3_session: Any,
    aws_region: str,
    test_role_arn: Optional[str],
    keep_after: bool,
    evidence_dir: str,
    in_use_wait: int,
    inspector: Inspector,
    inspector_is_off: None,
    cleanup_ecs_task_definitions: Callable[[str], None],
) -> None:
    """
    Inspector's package vulnerability findings of an EC2 instance and of an ECR image name the
    resource, the CVE, the package, its installed version and its fixed version.
    """
    run = FindingShapeRun(
        boto3_session, aws_region, test_role_arn, Evidence(evidence_dir)
    )
    subnets = service_network["subnet_private_ids"]["value"]
    destroy = not keep_after
    assert not run.security_hub.is_enabled, (
        f"{aws_region} already has the new Security Hub. Another test may be running in this "
        "account and Region, or an interrupted one left it on."
    )

    # 1. The module, with its defaults, from the repository's source.
    module = RootModule(osp.join(TERRAFORM_ROOT_DIR, "inspector-configuration"))
    module.prepare(aws_region, test_role_arn, AWS_PROVIDER_VERSION, MODULE_INPUTS)
    with terraform_apply(
        module.path, destroy_after=destroy, json_output=True, max_retries=MAX_RETRIES
    ):
        run.after_module(inspector, module)

        # 2. The new Security Hub, in the test's own Terraform.
        security_hub = run.root("security-hub", {})
        with terraform_apply(
            security_hub.path, destroy_after=destroy, json_output=True
        ):
            assert (
                run.security_hub.is_enabled
            ), "DescribeSecurityHubV2 finds no Security Hub"

            # 3. The instance, the repository and its image, and the ECS service.
            targets = run.root("scan-targets", {"subnet_id": subnets[0]})
            with terraform_apply(
                targets.path, destroy_after=destroy, json_output=True
            ) as targets_outputs:
                run.after_targets(
                    {name: output["value"] for name, output in targets_outputs.items()}
                )
                cleanup_ecs_task_definitions(ECS_NAME)
                service = run.root(
                    "ecs-service", {"subnet_ids": subnets, "image": run.image_uri}
                )
                with terraform_apply(
                    service.path, destroy_after=destroy, json_output=True
                ) as service_outputs:
                    run.after_service(
                        {
                            name: output["value"]
                            for name, output in service_outputs.items()
                        }
                    )

                    # 4. Inspector scans both.
                    run.wait_for_coverage()

                    # 5. The check, on a package finding of each.
                    run.check_findings()
                    values = {
                        name: {value.label: value.value for value in shape.values}
                        for name, shape in run.shapes.items()
                    }
                    assert (
                        values["instance"]["instance ID"] == run.targets["instance_id"]
                    )
                    assert (
                        values["image"]["repository"] == run.targets["repository_name"]
                    )
                    assert values["image"]["image digest"] == run.image_digest

                    # 6. The image's in-use data, waited for only if asked.
                    run.record_in_use(in_use_wait)

                    # 7. The same findings, as the new Security Hub returns them.
                    run.read_security_hub()

    # 8. Nothing of the test is left in the Region but the network, which the fixture destroys.
    if destroy:
        leftovers = RegionContents(boto3_session, aws_region).leftovers(network=False)
        assert leftovers == {}, f"The destroy left in {aws_region}: {leftovers}"
