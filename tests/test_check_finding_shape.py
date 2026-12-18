"""
Unit tests of the finding-shape check, ``scripts/check_finding_shape.py``. They need no AWS: a fake
Inspector client holds the findings.
"""

import copy
import io
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, Iterator, List, Optional, Sequence

import pytest
from botocore.exceptions import ClientError, NoCredentialsError

from scripts import check_finding_shape
from scripts.check_finding_shape import (
    ACTIVE,
    AWS_ERROR_EXIT_CODE,
    EC2_INSTANCE,
    ECR_IMAGE,
    NO_FIX,
    PACKAGE_VULNERABILITY,
    FindingShape,
    FindingShapeCheck,
    MissingFieldsError,
    NoFindingError,
    NoFixError,
    NotInUseError,
)

REGION = "us-east-1"
ACCOUNT = "123456789012"
INSTANCE_ID = "i-0123456789abcdef0"
REPOSITORY = "inspector-finding-shape"
DIGEST = "sha256:" + "ab" * 32
OBSERVED = datetime(2026, 12, 18, 10, 0, tzinfo=timezone.utc)

# Where each required field sits in the findings below, as ListFindings returns them.
PACKAGE = "packageVulnerabilityDetails.vulnerablePackages[0]"
INSTANCE_PATHS = {
    "instance ID": "resources[0].id",
    "CVE": "packageVulnerabilityDetails.vulnerabilityId",
    "package": f"{PACKAGE}.name",
    "installed version": f"{PACKAGE}.version",
    "fixed version": f"{PACKAGE}.fixedInVersion",
}
IMAGE = "resources[0].details.awsEcrContainerImage"
IMAGE_PATHS = {
    "repository": f"{IMAGE}.repositoryName",
    "image digest": f"{IMAGE}.imageHash",
    "CVE": "packageVulnerabilityDetails.vulnerabilityId",
    "package": f"{PACKAGE}.name",
    "installed version": f"{PACKAGE}.version",
    "fixed version": f"{PACKAGE}.fixedInVersion",
}


class Findings:
    """
    Findings as ListFindings returns them, with made-up values, and copies of them without some
    members.
    """

    @staticmethod
    def instance(
        number: int = 1,
        first_observed_at: datetime = OBSERVED,
        instance_id: str = INSTANCE_ID,
        cve: str = "CVE-2025-0001",
        fix_available: str = "YES",
        fixed_in_version: str = "1:3.2.2-1.amzn2023.0.3",
        status: str = ACTIVE,
    ) -> Dict[str, Any]:
        """
        A package vulnerability finding of an EC2 instance that names every field.

        :param number: Makes the finding's ARN unique.
        :param first_observed_at: When Inspector first observed it.
        :param instance_id: The instance it names.
        :param cve: Its vulnerability ID.
        :param fix_available: Its ``fixAvailable``: ``YES``, ``NO`` or ``PARTIAL``.
        :param fixed_in_version: The package's ``fixedInVersion``.
        :param status: Its status.
        :return: The finding.
        """
        return {
            "findingArn": f"arn:aws:inspector2:{REGION}:{ACCOUNT}:finding/instance-{number}",
            "awsAccountId": ACCOUNT,
            "type": PACKAGE_VULNERABILITY,
            "status": status,
            "title": f"{cve} - openssl-libs",
            "description": "A made-up vulnerability.",
            "severity": "HIGH",
            "firstObservedAt": first_observed_at,
            "lastObservedAt": first_observed_at + timedelta(hours=1),
            "updatedAt": first_observed_at + timedelta(hours=1),
            "fixAvailable": fix_available,
            "resources": [
                {
                    "type": EC2_INSTANCE,
                    "id": instance_id,
                    "partition": "aws",
                    "region": REGION,
                    "details": {
                        "awsEc2Instance": {
                            "type": "t3.small",
                            "imageId": "ami-0123456789abcdef0",
                            "platform": "AMAZON_LINUX_2023",
                        }
                    },
                }
            ],
            "packageVulnerabilityDetails": {
                "vulnerabilityId": cve,
                "source": "AMAZON_CVE",
                "vulnerablePackages": [
                    {
                        "name": "openssl-libs",
                        "version": "3.2.2",
                        "release": "1.amzn2023.0.2",
                        "epoch": 1,
                        "arch": "X86_64",
                        "packageManager": "OS",
                        "fixedInVersion": fixed_in_version,
                        "remediation": "dnf update --releasever 2023.10.20260105 openssl-libs",
                    }
                ],
            },
        }

    @staticmethod
    def image(
        number: int = 1,
        first_observed_at: datetime = OBSERVED,
        repository: str = REPOSITORY,
        digest: str = DIGEST,
        cve: str = "CVE-2025-0002",
        fix_available: str = "YES",
        in_use_count: Optional[int] = 1,
        last_in_use_at: Optional[datetime] = OBSERVED,
    ) -> Dict[str, Any]:
        """
        A package vulnerability finding of an ECR container image that names every field.

        :param number: Makes the finding's ARN unique.
        :param first_observed_at: When Inspector first observed it.
        :param repository: The image's repository.
        :param digest: The image's digest.
        :param cve: Its vulnerability ID.
        :param fix_available: Its ``fixAvailable``.
        :param in_use_count: The image's ``inUseCount``; ``None`` leaves it out.
        :param last_in_use_at: The image's ``lastInUseAt``; ``None`` leaves it out.
        :return: The finding.
        """
        details: Dict[str, Any] = {
            "repositoryName": repository,
            "imageHash": digest,
            "registry": ACCOUNT,
            "imageTags": ["2023.9.20251208.0"],
            "pushedAt": OBSERVED - timedelta(hours=1),
            "architecture": "amd64",
            "platform": "AMAZON_LINUX_2023",
        }
        if in_use_count is not None:
            details["inUseCount"] = in_use_count
        if last_in_use_at is not None:
            details["lastInUseAt"] = last_in_use_at
        return {
            "findingArn": f"arn:aws:inspector2:{REGION}:{ACCOUNT}:finding/image-{number}",
            "awsAccountId": ACCOUNT,
            "type": PACKAGE_VULNERABILITY,
            "status": ACTIVE,
            "title": f"{cve} - curl-minimal",
            "description": "A made-up vulnerability.",
            "severity": "MEDIUM",
            "firstObservedAt": first_observed_at,
            "lastObservedAt": first_observed_at,
            "updatedAt": first_observed_at,
            "fixAvailable": fix_available,
            "resources": [
                {
                    "type": ECR_IMAGE,
                    "id": f"arn:aws:ecr:{REGION}:{ACCOUNT}:repository/{repository}/{digest}",
                    "partition": "aws",
                    "region": REGION,
                    "details": {"awsEcrContainerImage": details},
                }
            ],
            "packageVulnerabilityDetails": {
                "vulnerabilityId": cve,
                "source": "AMAZON_CVE",
                "vulnerablePackages": [
                    {
                        "name": "curl-minimal",
                        "version": "8.11.1",
                        "release": "1.amzn2023.0.1",
                        "epoch": 0,
                        "arch": "X86_64",
                        "packageManager": "OS",
                        "sourceLayerHash": "sha256:" + "cd" * 32,
                        "fixedInVersion": "0:8.11.1-4.amzn2023.0.1",
                    }
                ],
            },
        }

    @staticmethod
    def without(finding: Dict[str, Any], path: str) -> Dict[str, Any]:
        """
        A copy of a finding without the member at a path.

        :param finding: The finding.
        :param path: A dotted path, as :data:`INSTANCE_PATHS` writes them.
        :return: The copy.
        """
        copied = copy.deepcopy(finding)
        parent: Any = copied
        names = path.replace("[", ".").replace("]", "").split(".")
        for name in names[:-1]:
            parent = parent[int(name)] if name.isdigit() else parent[name]
        del parent[names[-1]]
        return copied


class FakeInspector:
    """
    A boto3 Inspector client of one Region, with the findings it is given. Its ListFindings
    applies the filters the check uses, and sorts as the check asks.
    """

    # How the fake reads each filter's member from a finding: the values the filter is matched against.
    FILTERS: Dict[str, Callable[[Dict[str, Any]], List[Any]]] = {
        "findingType": lambda finding: [finding["type"]],
        "findingStatus": lambda finding: [finding["status"]],
        "resourceType": lambda finding: [r["type"] for r in finding["resources"]],
        "resourceId": lambda finding: [r.get("id") for r in finding["resources"]],
        "ecrImageRepositoryName": lambda finding: [
            r.get("details", {}).get("awsEcrContainerImage", {}).get("repositoryName")
            for r in finding["resources"]
        ],
        "ecrImageHash": lambda finding: [
            r.get("details", {}).get("awsEcrContainerImage", {}).get("imageHash")
            for r in finding["resources"]
        ],
        "vulnerabilityId": lambda finding: [
            finding.get("packageVulnerabilityDetails", {}).get("vulnerabilityId")
        ],
    }

    @classmethod
    def check(
        cls, findings: List[Dict[str, Any]], resource: str = "instance", **kwargs: Any
    ) -> FindingShape:
        """
        Run the check on a Region with the given findings, for one resource type. What it prints is
        dropped, so that the tests' output doesn't show made-up field tables.

        :param findings: The Region's findings.
        :param resource: ``instance`` or ``image``.
        :param kwargs: More arguments of :class:`FindingShapeCheck`.
        :return: The shape of the finding it checked.
        """
        check = FindingShapeCheck(cls(findings), REGION, **kwargs)
        method = check.check_instance if resource == "instance" else check.check_image
        return method(out=io.StringIO())

    def __init__(self, findings: List[Dict[str, Any]], page_size: int = 2):
        """
        :param findings: The Region's findings.
        :param page_size: How many findings a page of ListFindings holds, so that tests page.
        """
        self._findings = findings
        self._page_size = page_size
        self.criteria: List[Dict[str, Any]] = []
        self.sort_criteria: List[Dict[str, Any]] = []

    def get_paginator(self, operation: str) -> "FakeInspector":
        """
        :param operation: ``list_findings``, the only operation the check may call.
        :return: The paginator: the fake itself.
        """
        assert operation == "list_findings"
        return self

    def paginate(
        self, filterCriteria: Dict[str, Any], sortCriteria: Dict[str, str]
    ) -> Iterator[Dict[str, Any]]:
        """
        ListFindings, filtered and sorted.

        :param filterCriteria: The filters; each must be one the fake knows, with ``EQUALS``.
        :param sortCriteria: The sort; ``FIRST_OBSERVED_AT``, either way.
        :return: Pages of findings.
        """
        self.criteria.append(filterCriteria)
        self.sort_criteria.append(sortCriteria)
        assert sortCriteria["field"] == "FIRST_OBSERVED_AT"
        found = [
            finding
            for finding in self._findings
            if all(
                self._matches(finding, name, filters)
                for name, filters in filterCriteria.items()
            )
        ]
        found.sort(
            key=lambda finding: finding["firstObservedAt"],
            reverse=sortCriteria["sortOrder"] == "DESC",
        )
        for start in range(0, len(found), self._page_size):
            yield {"findings": found[start : start + self._page_size]}
        if not found:
            yield {"findings": []}

    @classmethod
    def _matches(
        cls, finding: Dict[str, Any], name: str, filters: List[Dict[str, str]]
    ) -> bool:
        """
        :param finding: A finding.
        :param name: A member of ListFindings' ``filterCriteria``.
        :param filters: Its string filters, which must compare with ``EQUALS``.
        :return: Whether the finding passes the filters: one of its values equals one of theirs.
        """
        assert name in cls.FILTERS, f"The fake doesn't know the filter {name}"
        assert all(f["comparison"] == "EQUALS" for f in filters)
        values = cls.FILTERS[name](finding)
        return any(f["value"] in values for f in filters)


def labels_and_values(shape: FindingShape) -> Dict[str, Any]:
    """
    :param shape: A finding's fields.
    :return: Each field's value, by its label, the in-use data included.
    """
    return {value.label: value.value for value in shape.values}


def test_instance_finding_passes() -> None:
    """
    An instance's finding that names every field passes, and the check prints its fields.
    """
    out = io.StringIO()
    client = FakeInspector([Findings.instance()])
    shape = FindingShapeCheck(client, REGION).check_instance(out=out)

    assert shape.missing == []
    assert labels_and_values(shape) == {
        "instance ID": INSTANCE_ID,
        "CVE": "CVE-2025-0001",
        "package": "openssl-libs",
        "installed version": "3.2.2",
        "fixed version": "1:3.2.2-1.amzn2023.0.3",
    }
    output = out.getvalue()
    assert shape.finding_arn in output
    assert "fixAvailable YES" in output
    for value in labels_and_values(shape).values():
        assert str(value) in output


def test_image_finding_passes() -> None:
    """
    An image's finding that names every field passes, and the check prints its fields and the
    in-use data.
    """
    out = io.StringIO()
    client = FakeInspector([Findings.image()])
    shape = FindingShapeCheck(client, REGION).check_image(out=out)

    assert shape.missing == []
    assert labels_and_values(shape) == {
        "repository": REPOSITORY,
        "image digest": DIGEST,
        "CVE": "CVE-2025-0002",
        "package": "curl-minimal",
        "installed version": "8.11.1",
        "fixed version": "0:8.11.1-4.amzn2023.0.1",
        "in use count": 1,
        "last in use at": OBSERVED,
    }
    assert shape.in_use_count == 1
    output = out.getvalue()
    assert shape.finding_arn in output
    assert str(OBSERVED) in output


def test_table_has_field_path_and_value() -> None:
    """
    The table has one row per field: the field, where the finding holds it, and its value.
    """
    table = FindingShape(Findings.image(), ECR_IMAGE).table().splitlines()

    assert [cell.strip() for cell in table[0].strip("|").split("|")] == [
        "Field",
        "Where the finding holds it",
        "Value",
    ]
    rows = [[cell.strip() for cell in line.strip("|").split("|")] for line in table[2:]]
    assert len(rows) == len(IMAGE_PATHS) + 2
    assert ["image digest", IMAGE_PATHS["image digest"], DIGEST] in rows
    assert ["CVE", IMAGE_PATHS["CVE"], "CVE-2025-0002"] in rows
    assert ["in use count", f"{IMAGE}.inUseCount", "1"] in rows


@pytest.mark.parametrize("label", list(INSTANCE_PATHS), ids=list(INSTANCE_PATHS))
def test_instance_finding_without_a_field_fails(label: str) -> None:
    """
    An instance's finding without one of the fields fails, with exit code 1 and a message that
    names the field and where it was looked for.
    """
    finding = Findings.without(Findings.instance(), INSTANCE_PATHS[label])

    with pytest.raises(MissingFieldsError) as error:
        FakeInspector.check([finding])

    message = str(error.value)
    assert label in message
    assert INSTANCE_PATHS[label] in message
    assert error.value.exit_code == 1


@pytest.mark.parametrize("label", list(IMAGE_PATHS), ids=list(IMAGE_PATHS))
def test_image_finding_without_a_field_fails(label: str) -> None:
    """
    An image's finding without one of the fields fails, with exit code 1 and a message that names
    the field and where it was looked for.
    """
    finding = Findings.without(Findings.image(), IMAGE_PATHS[label])

    with pytest.raises(MissingFieldsError) as error:
        FakeInspector.check([finding], resource="image")

    message = str(error.value)
    assert label in message
    assert IMAGE_PATHS[label] in message
    assert error.value.exit_code == 1


def test_instance_resource_of_another_type_names_no_instance() -> None:
    """
    The instance's ID is read from the finding's resource of type ``AWS_EC2_INSTANCE``, not from
    another resource.
    """
    finding = Findings.instance()
    finding["resources"][0]["type"] = "AWS_EC2_SOMETHING_ELSE"
    shape = FindingShape(finding, EC2_INSTANCE)

    assert [value.label for value in shape.missing] == ["instance ID"]


@pytest.mark.parametrize(
    "value",
    ["", NO_FIX, "None available"],
    ids=["empty", "no-fix-marker", "console-wording"],
)
def test_fixed_version_without_a_version_is_missing(value: str) -> None:
    """
    A ``fixedInVersion`` that names no version, empty or a marker for a package without a fix,
    counts as missing, even where the finding's ``fixAvailable`` says there is a fix.
    """
    finding = Findings.instance(fix_available="YES", fixed_in_version=value)

    with pytest.raises(MissingFieldsError) as error:
        FakeInspector.check([finding])

    assert "fixed version" in str(error.value)


def test_empty_value_is_missing() -> None:
    """
    An empty string names nothing: the field counts as missing.
    """
    finding = Findings.instance()
    finding["packageVulnerabilityDetails"]["vulnerablePackages"][0]["version"] = ""

    with pytest.raises(MissingFieldsError) as error:
        FakeInspector.check([finding])

    assert "installed version" in str(error.value)


def test_package_without_a_fix_fails() -> None:
    """
    A Region whose only finding is of a package without a fix fails with exit code 4, and says so.
    """
    finding = Findings.instance(fix_available="NO", fixed_in_version=NO_FIX)

    with pytest.raises(NoFixError) as error:
        FakeInspector.check([finding])

    message = str(error.value)
    assert REGION in message
    assert "1 ACTIVE PACKAGE_VULNERABILITY finding" in message
    assert "fix" in message
    assert error.value.exit_code == 4


def test_finding_with_a_fix_is_taken_over_a_newer_one_without() -> None:
    """
    By default the check takes the newest finding whose package has a fix, even when a newer
    finding without a fix exists.
    """
    with_fix = Findings.instance(1, first_observed_at=OBSERVED)
    without_fix = Findings.instance(
        2,
        first_observed_at=OBSERVED + timedelta(days=1),
        fix_available="NO",
        fixed_in_version=NO_FIX,
    )

    shape = FakeInspector.check([without_fix, with_fix])

    assert shape.finding_arn == with_fix["findingArn"]


def test_partial_fix_reads_the_package_with_the_fix() -> None:
    """
    In a finding whose ``fixAvailable`` is ``PARTIAL``, the package row is the first package that
    names a fixed version.
    """
    finding = Findings.instance(fix_available="PARTIAL")
    packages = finding["packageVulnerabilityDetails"]["vulnerablePackages"]
    packages.insert(
        0, dict(packages[0], name="openssl-snapsafe-libs", fixedInVersion=NO_FIX)
    )

    shape = FakeInspector.check([finding])

    values = {value.label: value for value in shape.values}
    assert values["package"].value == "openssl-libs"
    assert values["package"].path == (
        "packageVulnerabilityDetails.vulnerablePackages[1].name"
    )


def test_finding_without_fix_available_has_a_fix_by_its_package() -> None:
    """
    A finding without ``fixAvailable`` has a fix when one of its packages names a fixed version.
    """
    finding = Findings.instance()
    del finding["fixAvailable"]

    shape = FakeInspector.check([finding])

    assert shape.finding_arn == finding["findingArn"]


def test_no_finding_fails() -> None:
    """
    A Region with no package finding of an EC2 instance fails with exit code 3, and a message that
    names the Region and the resource type. Findings of images don't count.
    """
    with pytest.raises(NoFindingError) as error:
        FakeInspector.check([Findings.image()])

    message = str(error.value)
    assert REGION in message
    assert EC2_INSTANCE in message
    assert PACKAGE_VULNERABILITY in message
    assert error.value.exit_code == 3


def test_no_finding_for_the_image_asked_for() -> None:
    """
    Findings of other images don't count for the repository and digest asked for, and the message
    names them.
    """
    other = Findings.image(digest="sha256:" + "ef" * 32)

    with pytest.raises(NoFindingError) as error:
        FakeInspector.check(
            [other], resource="image", repository=REPOSITORY, image_digest=DIGEST
        )

    message = str(error.value)
    assert REPOSITORY in message
    assert DIGEST in message


def test_findings_that_are_not_active_are_not_checked() -> None:
    """
    A suppressed or closed finding is not checked.
    """
    with pytest.raises(NoFindingError):
        FakeInspector.check([Findings.instance(status="SUPPRESSED")])


def test_newest_finding_is_checked() -> None:
    """
    Of several findings with a fix, the most recently first observed one is checked, even beyond
    the first page of ListFindings.
    """
    older = [
        Findings.instance(n, first_observed_at=OBSERVED - timedelta(days=n))
        for n in range(1, 6)
    ]
    newest = Findings.without(
        Findings.instance(9, first_observed_at=OBSERVED), INSTANCE_PATHS["CVE"]
    )

    with pytest.raises(MissingFieldsError) as error:
        FakeInspector.check([*older, newest])

    assert newest["findingArn"] in str(error.value)


def test_check_asks_for_active_package_findings_newest_first() -> None:
    """
    The check asks ListFindings for active package vulnerability findings of the resource type,
    sorted by when they were first observed, newest first.
    """
    client = FakeInspector([Findings.instance()])
    FindingShapeCheck(client, REGION).check_instance(out=io.StringIO())

    assert client.criteria == [
        {
            "findingType": [{"comparison": "EQUALS", "value": PACKAGE_VULNERABILITY}],
            "findingStatus": [{"comparison": "EQUALS", "value": ACTIVE}],
            "resourceType": [{"comparison": "EQUALS", "value": EC2_INSTANCE}],
        }
    ]
    assert client.sort_criteria == [{"field": "FIRST_OBSERVED_AT", "sortOrder": "DESC"}]


def test_instance_id_narrows_the_findings() -> None:
    """
    Given an instance ID, the check reads that instance's findings only.
    """
    ours = Findings.instance(1, first_observed_at=OBSERVED)
    theirs = Findings.instance(
        2, first_observed_at=OBSERVED + timedelta(days=1), instance_id="i-0fedcba"
    )
    client = FakeInspector([ours, theirs])

    shape = FindingShapeCheck(client, REGION, instance_id=INSTANCE_ID).check_instance(
        out=io.StringIO()
    )

    assert shape.finding_arn == ours["findingArn"]
    assert client.criteria[0]["resourceId"] == [
        {"comparison": "EQUALS", "value": INSTANCE_ID}
    ]


def test_repository_and_digest_narrow_the_findings() -> None:
    """
    Given a repository and a digest, the check reads that image's findings only.
    """
    ours = Findings.image(1, first_observed_at=OBSERVED)
    other_digest = Findings.image(
        2, first_observed_at=OBSERVED + timedelta(days=1), digest="sha256:" + "ef" * 32
    )
    other_repository = Findings.image(
        3, first_observed_at=OBSERVED + timedelta(days=2), repository="another"
    )
    client = FakeInspector([ours, other_digest, other_repository])

    shape = FindingShapeCheck(
        client, REGION, repository=REPOSITORY, image_digest=DIGEST
    ).check_image(out=io.StringIO())

    assert shape.finding_arn == ours["findingArn"]
    assert client.criteria[0]["ecrImageRepositoryName"] == [
        {"comparison": "EQUALS", "value": REPOSITORY}
    ]
    assert client.criteria[0]["ecrImageHash"] == [
        {"comparison": "EQUALS", "value": DIGEST}
    ]


def test_cve_narrows_the_findings() -> None:
    """
    Given a CVE, the check reads the findings of that CVE only.
    """
    ours = Findings.instance(1, first_observed_at=OBSERVED, cve="CVE-2025-1111")
    newer = Findings.instance(2, first_observed_at=OBSERVED + timedelta(days=1))
    client = FakeInspector([ours, newer])

    shape = FindingShapeCheck(client, REGION, cve="CVE-2025-1111").check_instance(
        out=io.StringIO()
    )

    assert shape.finding_arn == ours["findingArn"]
    assert client.criteria[0]["vulnerabilityId"] == [
        {"comparison": "EQUALS", "value": "CVE-2025-1111"}
    ]


def test_image_without_in_use_data_passes_and_says_so() -> None:
    """
    Without ``--require-in-use``, an image's finding without in-use data passes, and the table says
    that the finding doesn't hold it.
    """
    out = io.StringIO()
    client = FakeInspector([Findings.image(in_use_count=None, last_in_use_at=None)])

    shape = FindingShapeCheck(client, REGION).check_image(out=out)

    assert shape.missing == []
    assert shape.in_use_count is None
    assert "not in the finding" in out.getvalue()


def test_image_with_in_use_data_passes_require_in_use() -> None:
    """
    With ``--require-in-use``, an image's finding that shows the image in use passes.
    """
    shape = FakeInspector.check(
        [Findings.image(in_use_count=2)], resource="image", require_in_use=True
    )

    assert shape.in_use_count == 2


@pytest.mark.parametrize(
    "in_use_count, last_in_use_at",
    [(None, None), (0, OBSERVED), (None, OBSERVED), (1, None)],
    ids=["no-in-use-data", "count-zero", "no-count", "no-last-in-use-at"],
)
def test_image_not_shown_in_use_fails_require_in_use(
    in_use_count: Optional[int], last_in_use_at: Optional[datetime]
) -> None:
    """
    With ``--require-in-use``, an image's finding fails with exit code 6 unless its ``inUseCount``
    is at least 1 and it has a ``lastInUseAt``, and the message names the image and says when AWS
    says the data arrives.
    """
    finding = Findings.image(in_use_count=in_use_count, last_in_use_at=last_in_use_at)

    with pytest.raises(NotInUseError) as error:
        FakeInspector.check([finding], resource="image", require_in_use=True)

    message = str(error.value)
    assert REPOSITORY in message
    assert DIGEST in message
    assert "36 hours" in message
    assert error.value.exit_code == 6


class CommandRun:
    """
    The command, run with a fake Inspector client.
    """

    def __init__(self, monkeypatch: pytest.MonkeyPatch, findings: List[Dict[str, Any]]):
        """
        :param monkeypatch: pytest's monkeypatch, to replace ``boto3.client``.
        :param findings: The Region's findings.
        """
        self.client = FakeInspector(findings)
        self.regions: List[Optional[str]] = []
        monkeypatch.setattr(check_finding_shape.boto3, "client", self._client)

    # --- Public methods ---

    def main(self, args: Sequence[str]) -> int:
        """
        :param args: The command's arguments, ``--region`` excluded.
        :return: The command's exit code.
        """
        return check_finding_shape.main(["--region", REGION, *args])

    # --- Private methods ---

    def _client(self, service: str, region_name: Optional[str] = None) -> FakeInspector:
        """
        boto3.client, for the command: the fake Inspector client.

        :param service: The service, which must be ``inspector2``.
        :param region_name: The Region the command asks for; recorded.
        :return: The fake client.
        """
        assert service == "inspector2"
        self.regions.append(region_name)
        return self.client


@pytest.mark.parametrize(
    "findings, args, exit_code, message",
    [
        ([Findings.instance(), Findings.image()], [], 0, "PASS"),
        (
            [
                Findings.without(Findings.instance(), INSTANCE_PATHS["package"]),
                Findings.image(),
            ],
            [],
            1,
            "package",
        ),
        ([Findings.image()], [], 3, EC2_INSTANCE),
        (
            [
                Findings.instance(),
                Findings.image(fix_available="NO"),
            ],
            [],
            4,
            "has a fix",
        ),
        (
            [Findings.instance(), Findings.image(in_use_count=None)],
            ["--require-in-use"],
            6,
            "in use",
        ),
    ],
    ids=["passes", "missing-field", "no-finding", "no-fix", "not-in-use"],
)
def test_command_exit_codes(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture,
    findings: List[Dict[str, Any]],
    args: List[str],
    exit_code: int,
    message: str,
) -> None:
    """
    The command exits with 0 when both findings name every field, and with a code of its own, and
    a message that says which, otherwise.
    """
    command = CommandRun(monkeypatch, findings)

    assert command.main(args) == exit_code

    assert command.regions == [REGION]
    output = capsys.readouterr()
    assert message in output.out + output.err


def test_command_reports_both_failures_with_the_instances_code(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    """
    When both checks fail, the command says why for each, and exits with the instance's code.
    """
    command = CommandRun(
        monkeypatch,
        [Findings.image(fix_available="NO")],
    )

    assert command.main([]) == 3

    err = capsys.readouterr().err
    assert EC2_INSTANCE in err
    assert "has a fix" in err


def test_command_passes_its_options_to_the_check(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    The command's options narrow the findings the check reads.
    """
    command = CommandRun(monkeypatch, [Findings.instance(), Findings.image()])

    exit_code = command.main(
        [
            "--instance-id",
            INSTANCE_ID,
            "--repository",
            REPOSITORY,
            "--image-digest",
            DIGEST,
            "--cve",
            "CVE-2025-0001",
        ]
    )

    instance, image = command.client.criteria
    assert instance["resourceId"][0]["value"] == INSTANCE_ID
    assert image["ecrImageRepositoryName"][0]["value"] == REPOSITORY
    assert image["ecrImageHash"][0]["value"] == DIGEST
    assert instance["vulnerabilityId"][0]["value"] == "CVE-2025-0001"
    assert image["vulnerabilityId"][0]["value"] == "CVE-2025-0001"
    # The image's finding is of another CVE.
    assert exit_code == 3


@pytest.mark.parametrize(
    "error, message",
    [
        (
            ClientError(
                {"Error": {"Code": "AccessDeniedException", "Message": "denied"}},
                "ListFindings",
            ),
            "AccessDeniedException",
        ),
        (NoCredentialsError(), "Unable to locate credentials"),
    ],
    ids=["access-denied", "no-credentials"],
)
def test_command_exits_with_5_on_an_aws_error(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture,
    error: Exception,
    message: str,
) -> None:
    """
    An error from AWS, such as a denied call or missing credentials, exits with a code of its own,
    and AWS's message, not with a traceback.
    """

    class FailingInspector(FakeInspector):
        """
        An Inspector client whose every call fails.
        """

        def get_paginator(self, operation: str) -> "FakeInspector":
            """
            :param operation: The operation.
            :raise Exception: The test's error.
            """
            raise error

    monkeypatch.setattr(
        check_finding_shape.boto3,
        "client",
        lambda service, region_name=None: FailingInspector([]),
    )

    assert check_finding_shape.main(["--region", REGION]) == AWS_ERROR_EXIT_CODE == 5

    assert message in capsys.readouterr().err


def test_command_requires_a_region(capsys: pytest.CaptureFixture) -> None:
    """
    The command needs a Region, and says so.
    """
    with pytest.raises(SystemExit) as error:
        check_finding_shape.main([])

    assert error.value.code == 2
    assert "--region" in capsys.readouterr().err
