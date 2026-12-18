#!/usr/bin/env python3
"""
Check what Amazon Inspector's package vulnerability findings name.

A finding that becomes a work item must say what to fix and where. The check reads the Region's
``ACTIVE`` findings of type ``PACKAGE_VULNERABILITY`` through Inspector's ``ListFindings``, takes one
finding of an EC2 instance and one of an ECR container image, prints a table of each, and fails
unless each names:

- the resource: the instance's ID, or the image's repository and digest;
- the CVE;
- the vulnerable package, its installed version and the version that fixes it.

For an image it also prints Inspector's in-use data, ``inUseCount`` and ``lastInUseAt``: whether
running containers use the image. Without it the check still passes, unless ``--require-in-use``
asks for it: then the image's finding must show the image in use, with an ``inUseCount`` of 1 or more
and a ``lastInUseAt``.

By default the check takes, for each resource type, the newest finding (by ``firstObservedAt``)
whose package has a fix: ``fixAvailable`` is ``YES`` or ``PARTIAL``, or, in a finding without
``fixAvailable``, a package names a fixed version. ``--instance-id``, ``--repository``,
``--image-digest`` and ``--cve`` narrow the findings it reads. A ``fixedInVersion`` names a fixed
version only if it holds a digit: an empty one, or a marker for a package without a fix such as
:data:`NO_FIX`, doesn't.

Run it with the credentials of the account to check::

    python3 check_finding_shape.py --region us-east-1

It needs Python 3 and boto3, and permission for ``inspector2:ListFindings``. It exits with:

- 0 when both findings name every field;
- 1 when a finding lacks a field;
- 2 when the command line is wrong;
- 3 when the Region has no package finding of an EC2 instance, or of an ECR image, or none of the
  instance, the image or the CVE asked for;
- 4 when it has such findings, but none whose package has a fix;
- 5 when AWS answers with an error, such as missing credentials or a denied call;
- 6 when ``--require-in-use`` is given and the image's finding doesn't show the image in use.

The check reads the instance's finding first, then the image's. When both fail, it says why for
each, and exits with the instance's code.
"""

import argparse
import sys
from dataclasses import dataclass
from typing import IO, Any, Dict, Iterator, List, Optional, Sequence, Tuple

import boto3
from botocore.exceptions import BotoCoreError, ClientError

PACKAGE_VULNERABILITY = "PACKAGE_VULNERABILITY"
ACTIVE = "ACTIVE"
EC2_INSTANCE = "AWS_EC2_INSTANCE"
ECR_IMAGE = "AWS_ECR_CONTAINER_IMAGE"
# A marker for a package without a fix. AWS's page on finding details says the console shows "None
# available" there; the test account's findings had no package without a fix (observed on 2026-12-18).
# A marker holds no digit, so the check counts it as missing whatever its spelling.
NO_FIX = "NotAvailable"
# The values of a finding's fixAvailable that say a package has a fix.
FIX_AVAILABLE = ("YES", "PARTIAL")

# The command's exit code when AWS answers with an error.
AWS_ERROR_EXIT_CODE = 5
MISSING = "MISSING"
NOT_IN_FINDING = "not in the finding"

PACKAGES = "packageVulnerabilityDetails.vulnerablePackages"
IMAGE_DETAILS = "details.awsEcrContainerImage"


class FindingShapeError(Exception):
    """
    The check failed. ``exit_code`` is the command's exit code for it.
    """

    exit_code = 1


class MissingFieldsError(FindingShapeError):
    """
    The finding lacks one of the fields the check requires.
    """

    exit_code = 1


class NoFindingError(FindingShapeError):
    """
    The Region has no package finding of the resource type, or none of the resource or the CVE
    asked for.
    """

    exit_code = 3


class NoFixError(FindingShapeError):
    """
    The Region has package findings of the resource type, but none whose package has a fix.
    """

    exit_code = 4


class NotInUseError(FindingShapeError):
    """
    ``--require-in-use`` is given, and the image's finding doesn't show the image in use.
    """

    exit_code = 6


@dataclass(frozen=True)
class FieldValue:
    """
    A field as one finding has it: its label, the member of the finding that holds it, and its
    value. ``path`` writes a list's item as ``[n]``.
    """

    label: str
    path: str
    value: Any
    required: bool = True
    is_version: bool = False

    # --- Public properties ---

    @property
    def is_missing(self) -> bool:
        """
        :return: Whether the finding lacks the field: no value, an empty one, or, for a version, one
            that names no version, such as a marker for a package without a fix.
        """
        if self.value is None or self.value == "":
            return True
        return self.is_version and not self.names_a_version(self.value)

    @property
    def shown(self) -> str:
        """
        :return: The value as the table shows it.
        """
        if not self.is_missing:
            return str(self.value)
        return MISSING if self.required else NOT_IN_FINDING

    # --- Public methods ---

    @staticmethod
    def names_a_version(value: Any) -> bool:
        """
        :param value: A ``fixedInVersion``, or any value.
        :return: Whether it names a version: a text that holds a digit.
        """
        return isinstance(value, str) and any(
            character.isdigit() for character in value
        )


class FindingShape:
    """
    The fields the check reads, as one finding names them.
    """

    def __init__(self, finding: Dict[str, Any], resource_type: str):
        """
        :param finding: The finding, as ListFindings returns it.
        :param resource_type: The type of resource the finding is checked for: :data:`EC2_INSTANCE`
            or :data:`ECR_IMAGE`.
        """
        self._finding = finding
        self._resource_type = resource_type

    # --- Public properties ---

    @property
    def finding(self) -> Dict[str, Any]:
        """
        :return: The finding, as ListFindings returned it.
        """
        return self._finding

    @property
    def finding_arn(self) -> str:
        """
        :return: The finding's ARN.
        """
        return self._finding["findingArn"]

    @property
    def in_use_count(self) -> Optional[int]:
        """
        :return: The image's ``inUseCount``, or ``None`` if the finding doesn't hold it.
        """
        for value in self.values:
            if value.label == "in use count":
                return value.value
        return None

    @property
    def shows_in_use(self) -> bool:
        """
        :return: Whether the finding shows the image in use: an ``inUseCount`` of 1 or more, and a
            ``lastInUseAt``.
        """
        values = {value.label: value for value in self.values}
        count = values["in use count"].value if "in use count" in values else None
        last = values["last in use at"] if "last in use at" in values else None
        return (
            isinstance(count, int)
            and count >= 1
            and last is not None
            and not last.is_missing
        )

    @property
    def missing(self) -> List[FieldValue]:
        """
        :return: The required fields the finding lacks, in the order of :py:attr:`values`.
        """
        return [value for value in self.values if value.required and value.is_missing]

    @property
    def values(self) -> List[FieldValue]:
        """
        :return: Every field the check reads: the required ones, then, for an image, the in-use
            data, which isn't required.
        """
        index = self._resource_index
        resource = f"resources[{index}]" if index is not None else "resources[]"
        if self._resource_type == EC2_INSTANCE:
            values = [self._field("instance ID", f"{resource}.id")]
        else:
            values = [
                self._field("repository", f"{resource}.{IMAGE_DETAILS}.repositoryName"),
                self._field("image digest", f"{resource}.{IMAGE_DETAILS}.imageHash"),
            ]
        package = (
            f"{PACKAGES}[{self._package_index}]"
            if self._package_index is not None
            else f"{PACKAGES}[]"
        )
        values += [
            self._field("CVE", "packageVulnerabilityDetails.vulnerabilityId"),
            self._field("package", f"{package}.name"),
            self._field("installed version", f"{package}.version"),
            self._field("fixed version", f"{package}.fixedInVersion", is_version=True),
        ]
        if self._resource_type == ECR_IMAGE:
            values += [
                self._field(
                    "in use count",
                    f"{resource}.{IMAGE_DETAILS}.inUseCount",
                    required=False,
                ),
                self._field(
                    "last in use at",
                    f"{resource}.{IMAGE_DETAILS}.lastInUseAt",
                    required=False,
                ),
            ]
        return values

    # --- Public methods ---

    @classmethod
    def has_fix(cls, finding: Dict[str, Any]) -> bool:
        """
        Whether a package of the finding has a fix: its ``fixAvailable`` is ``YES`` or ``PARTIAL``,
        or, in a finding without ``fixAvailable``, one of its packages names a fixed version.

        :param finding: A finding, as ListFindings returns it.
        :return: Whether it has a fix.
        """
        fix_available = finding.get("fixAvailable")
        if fix_available is not None:
            return fix_available in FIX_AVAILABLE
        return cls._first_package_with_fix(finding) is not None

    @staticmethod
    def lookup(document: Any, path: str) -> Any:
        """
        Read a member of a document by its dotted path.

        :param document: The document: dictionaries and lists.
        :param path: The path, such as ``resources[0].id``.
        :return: The member's value, or ``None`` if the document doesn't have it.
        """
        current = document
        for name in path.split("."):
            index = None
            if name.endswith("]"):
                name, _, position = name[:-1].partition("[")
                if not position.isdigit():
                    return None
                index = int(position)
            if not isinstance(current, dict) or name not in current:
                return None
            current = current[name]
            if index is not None:
                if not isinstance(current, list) or len(current) <= index:
                    return None
                current = current[index]
        return current

    def table(self) -> str:
        """
        The fields as a Markdown table: the field, where the finding holds it, and its value.

        :return: The table, one line per row.
        """
        rows = [("Field", "Where the finding holds it", "Value")]
        rows += [(value.label, value.path, value.shown) for value in self.values]
        widths = [max(len(row[column]) for row in rows) for column in range(3)]
        lines = [self._row(rows[0], widths)]
        lines.append("|" + "|".join("-" * (width + 2) for width in widths) + "|")
        lines.extend(self._row(row, widths) for row in rows[1:])
        return "\n".join(lines)

    def verify(self, require_in_use: bool = False) -> None:
        """
        Check that the finding names every required field, and, if asked, that it shows the image
        in use.

        :param require_in_use: Whether an image's finding must show the image in use: an
            ``inUseCount`` of 1 or more, and a ``lastInUseAt``.
        :raise MissingFieldsError: If it lacks a field; the message names each it lacks.
        :raise NotInUseError: If ``require_in_use`` and the image isn't shown in use.
        """
        missing = self.missing
        if missing:
            lacks = "; ".join(f"{value.label} ({value.path})" for value in missing)
            raise MissingFieldsError(f"The finding {self.finding_arn} lacks: {lacks}")
        if require_in_use and self._resource_type == ECR_IMAGE:
            if not self.shows_in_use:
                values = {value.label: value.shown for value in self.values}
                raise NotInUseError(
                    f"The finding {self.finding_arn} doesn't show image "
                    f"{values['repository']}@{values['image digest']} in use: in use count "
                    f"{values['in use count']}, last in use at {values['last in use at']}. AWS "
                    "says the in-use data can take up to 36 hours to appear for a new image or "
                    "account, and is updated once every 24 hours after that."
                )

    # --- Private properties ---

    @property
    def _package_index(self) -> Optional[int]:
        """
        :return: The index of the package the check reads: the first that names a fixed version,
            else the first; ``None`` if the finding lists no package.
        """
        index = self._first_package_with_fix(self._finding)
        if index is not None:
            return index
        packages = self.lookup(self._finding, PACKAGES)
        return 0 if isinstance(packages, list) and packages else None

    @property
    def _resource_index(self) -> Optional[int]:
        """
        :return: The index of the finding's first resource of the type checked, or ``None``.
        """
        resources = self._finding.get("resources")
        if not isinstance(resources, list):
            return None
        for index, resource in enumerate(resources):
            if (
                isinstance(resource, dict)
                and resource.get("type") == self._resource_type
            ):
                return index
        return None

    # --- Private methods ---

    def _field(
        self, label: str, path: str, required: bool = True, is_version: bool = False
    ) -> FieldValue:
        """
        :param label: The field's label.
        :param path: The member that holds it.
        :param required: Whether the check fails without it.
        :param is_version: Whether it must name a version.
        :return: The field as the finding has it.
        """
        value = self.lookup(self._finding, path)
        return FieldValue(label, path, value, required, is_version)

    @classmethod
    def _first_package_with_fix(cls, finding: Dict[str, Any]) -> Optional[int]:
        """
        :param finding: A finding, as ListFindings returns it.
        :return: The index of its first package that names a fixed version, or ``None``.
        """
        packages = cls.lookup(finding, PACKAGES)
        if not isinstance(packages, list):
            return None
        for index, package in enumerate(packages):
            fixed = package.get("fixedInVersion") if isinstance(package, dict) else None
            if FieldValue.names_a_version(fixed):
                return index
        return None

    @staticmethod
    def _row(cells: Sequence[str], widths: Sequence[int]) -> str:
        """
        :param cells: A row's cells.
        :param widths: Each column's width.
        :return: The row as a line of a Markdown table, padded to the widths.
        """
        return (
            "| "
            + " | ".join(cell.ljust(width) for cell, width in zip(cells, widths))
            + " |"
        )


class InspectorFindings:
    """
    The package vulnerability findings of one Region, read through Inspector's ``ListFindings``.
    """

    def __init__(self, client: Any):
        """
        :param client: A boto3 Inspector (``inspector2``) client for the Region.
        """
        self._client = client

    # --- Public methods ---

    @staticmethod
    def criteria(
        resource_type: str,
        instance_id: Optional[str] = None,
        repository: Optional[str] = None,
        image_digest: Optional[str] = None,
        cve: Optional[str] = None,
    ) -> Dict[str, List[Dict[str, str]]]:
        """
        The filter of ListFindings for active package vulnerability findings of a resource type.

        :param resource_type: :data:`EC2_INSTANCE` or :data:`ECR_IMAGE`.
        :param instance_id: If given, only the findings of this instance.
        :param repository: If given, only the findings of images in this repository.
        :param image_digest: If given, only the findings of the image with this digest.
        :param cve: If given, only the findings of this vulnerability.
        :return: ListFindings' ``filterCriteria``.
        """
        wanted = {
            "findingType": PACKAGE_VULNERABILITY,
            "findingStatus": ACTIVE,
            "resourceType": resource_type,
            "resourceId": instance_id,
            "ecrImageRepositoryName": repository,
            "ecrImageHash": image_digest,
            "vulnerabilityId": cve,
        }
        return {
            name: [{"comparison": "EQUALS", "value": value}]
            for name, value in wanted.items()
            if value is not None
        }

    def newest_first(self, criteria: Dict[str, Any]) -> Iterator[Dict[str, Any]]:
        """
        The findings that pass a filter, most recently first observed first.

        :param criteria: ListFindings' ``filterCriteria``.
        :return: The findings, as ListFindings returns them, read a page at a time.
        """
        pages = self._client.get_paginator("list_findings").paginate(
            filterCriteria=criteria,
            sortCriteria={"field": "FIRST_OBSERVED_AT", "sortOrder": "DESC"},
        )
        for page in pages:
            for finding in page.get("findings", []):
                if self._passes(finding, criteria):
                    yield finding

    def newest_with_fix(
        self, criteria: Dict[str, Any]
    ) -> Tuple[Optional[Dict[str, Any]], int]:
        """
        The newest finding that passes a filter and whose package has a fix.

        :param criteria: ListFindings' ``filterCriteria``.
        :return: The finding, or ``None`` if there is none; and how many findings were read before
            it, or in all when there is none.
        """
        read = 0
        for finding in self.newest_first(criteria):
            if FindingShape.has_fix(finding):
                return finding, read
            read += 1
        return None, read

    # --- Private methods ---

    @staticmethod
    def _passes(finding: Dict[str, Any], criteria: Dict[str, Any]) -> bool:
        """
        Check the filter on the finding itself, as well as in ListFindings.

        :param finding: A finding, as ListFindings returns it.
        :param criteria: The filter, as :py:meth:`criteria` writes it.
        :return: Whether the finding passes it.
        """
        resources = [r for r in finding.get("resources", []) if isinstance(r, dict)]
        images = [
            r.get("details", {}).get("awsEcrContainerImage", {}) for r in resources
        ]
        members = {
            "findingType": [finding.get("type")],
            "findingStatus": [finding.get("status")],
            "resourceType": [r.get("type") for r in resources],
            "resourceId": [r.get("id") for r in resources],
            "ecrImageRepositoryName": [image.get("repositoryName") for image in images],
            "ecrImageHash": [image.get("imageHash") for image in images],
            "vulnerabilityId": [
                FindingShape.lookup(
                    finding, "packageVulnerabilityDetails.vulnerabilityId"
                )
            ],
        }
        return all(
            any(item["value"] in members[name] for item in filters)
            for name, filters in criteria.items()
        )


class FindingShapeCheck:
    """
    The check: read a Region's newest package vulnerability finding with a fix of an EC2 instance
    and of an ECR image, print their fields, and fail unless each names every required one.
    """

    def __init__(
        self,
        client: Any,
        region: str,
        instance_id: Optional[str] = None,
        repository: Optional[str] = None,
        image_digest: Optional[str] = None,
        cve: Optional[str] = None,
        require_in_use: bool = False,
    ):
        """
        :param client: A boto3 Inspector (``inspector2``) client for the Region.
        :param region: The Region, for the messages.
        :param instance_id: If given, only the findings of this EC2 instance.
        :param repository: If given, only the findings of images in this ECR repository.
        :param image_digest: If given, only the findings of the image with this digest.
        :param cve: If given, only the findings of this vulnerability, for both resource types.
        :param require_in_use: Whether the image's finding must show the image in use.
        """
        self._findings = InspectorFindings(client)
        self._region = region
        self._instance_id = instance_id
        self._repository = repository
        self._image_digest = image_digest
        self._cve = cve
        self._require_in_use = require_in_use

    # --- Public methods ---

    def check_image(self, out: Optional[IO[str]] = None) -> FindingShape:
        """
        Read the newest finding with a fix of an ECR image, print its fields, and check them.

        :param out: Where to print. By default, standard output.
        :return: The finding's fields, when it names every required one.
        :raise NoFindingError: If the Region has no package finding of an image to check.
        :raise NoFixError: If it has some, and none whose package has a fix.
        :raise MissingFieldsError: If the finding lacks a field.
        :raise NotInUseError: If ``require_in_use`` and the finding doesn't show the image in use.
        """
        return self._check(ECR_IMAGE, out)

    def check_instance(self, out: Optional[IO[str]] = None) -> FindingShape:
        """
        Read the newest finding with a fix of an EC2 instance, print its fields, and check them.

        :param out: Where to print. By default, standard output.
        :return: The finding's fields, when it names every required one.
        :raise NoFindingError: If the Region has no package finding of an instance to check.
        :raise NoFixError: If it has some, and none whose package has a fix.
        :raise MissingFieldsError: If the finding lacks a field.
        """
        return self._check(EC2_INSTANCE, out)

    def find(self, resource_type: str) -> FindingShape:
        """
        Read the newest finding with a fix of a resource type.

        :param resource_type: :data:`EC2_INSTANCE` or :data:`ECR_IMAGE`.
        :return: Its fields.
        :raise NoFindingError: If the Region has no package finding of that type to check.
        :raise NoFixError: If it has some, and none whose package has a fix.
        """
        if resource_type == EC2_INSTANCE:
            criteria = InspectorFindings.criteria(
                resource_type, instance_id=self._instance_id, cve=self._cve
            )
        else:
            criteria = InspectorFindings.criteria(
                resource_type,
                repository=self._repository,
                image_digest=self._image_digest,
                cve=self._cve,
            )
        finding, read = self._findings.newest_with_fix(criteria)
        if finding is not None:
            return FindingShape(finding, resource_type)
        scope = self._scope(resource_type)
        if read == 0:
            raise NoFindingError(
                f"{self._region} has no {ACTIVE} {PACKAGE_VULNERABILITY} finding of "
                f"{resource_type}{scope}."
            )
        raise NoFixError(
            f"{self._region} has {read} {ACTIVE} {PACKAGE_VULNERABILITY} finding"
            f"{'' if read == 1 else 's'} of {resource_type}{scope}, and none whose package "
            f"has a fix: fixAvailable is neither {' nor '.join(FIX_AVAILABLE)}."
        )

    # --- Private methods ---

    def _check(self, resource_type: str, out: Optional[IO[str]]) -> FindingShape:
        """
        Read the newest finding with a fix of a resource type, print its fields, and check them.

        :param resource_type: :data:`EC2_INSTANCE` or :data:`ECR_IMAGE`.
        :param out: Where to print. By default, standard output.
        :return: The finding's fields, when it names every required one.
        """
        out = out if out is not None else sys.stdout
        shape = self.find(resource_type)
        finding = shape.finding
        print(
            f"The newest {ACTIVE} {PACKAGE_VULNERABILITY} finding with a fix of "
            f"{resource_type}{self._scope(resource_type)} in {self._region}: "
            f"{shape.finding_arn}, first observed {finding.get('firstObservedAt')}, last "
            f"observed {finding.get('lastObservedAt')}, fixAvailable "
            f"{finding.get('fixAvailable')}",
            file=out,
        )
        print(shape.table(), file=out)
        shape.verify(require_in_use=self._require_in_use)
        return shape

    def _scope(self, resource_type: str) -> str:
        """
        :param resource_type: :data:`EC2_INSTANCE` or :data:`ECR_IMAGE`.
        :return: What the options narrow the findings of that type to, for a message.
        """
        if resource_type == EC2_INSTANCE:
            parts = [f"instance {self._instance_id}" if self._instance_id else ""]
        else:
            parts = [
                f"repository {self._repository}" if self._repository else "",
                f"image {self._image_digest}" if self._image_digest else "",
            ]
        parts.append(f"{self._cve}" if self._cve else "")
        named = [part for part in parts if part]
        return f" for {', '.join(named)}" if named else ""


def main(argv: Optional[Sequence[str]] = None) -> int:
    """
    The command: check a Region's package vulnerability findings of an EC2 instance and of an ECR
    image.

    :param argv: The command's arguments, without the program's name. By default, the process's.
    :return: The exit code.
    """
    parser = argparse.ArgumentParser(
        description=(
            "Check that Amazon Inspector's newest package vulnerability finding with a fix of an "
            "EC2 instance, and of an ECR image, names the resource, the CVE, the package, its "
            "installed version and its fixed version."
        )
    )
    parser.add_argument("--region", required=True, help="The AWS Region to check.")
    parser.add_argument(
        "--instance-id", help="Check only the findings of this EC2 instance."
    )
    parser.add_argument(
        "--repository", help="Check only the findings of images in this ECR repository."
    )
    parser.add_argument(
        "--image-digest",
        help="Check only the findings of the image with this digest, such as sha256:0a1b...",
    )
    parser.add_argument(
        "--cve",
        help="Check only the findings of this CVE, for the instance and the image.",
    )
    parser.add_argument(
        "--require-in-use",
        action="store_true",
        help=(
            "Fail unless the image's finding shows the image in use: an inUseCount of 1 or more, "
            "and a lastInUseAt."
        ),
    )
    args = parser.parse_args(argv)
    exit_codes = []
    try:
        client = boto3.client("inspector2", region_name=args.region)
        check = FindingShapeCheck(
            client,
            args.region,
            instance_id=args.instance_id,
            repository=args.repository,
            image_digest=args.image_digest,
            cve=args.cve,
            require_in_use=args.require_in_use,
        )
        for run in (check.check_instance, check.check_image):
            try:
                run()
            except FindingShapeError as error:
                print(f"FAIL: {error}", file=sys.stderr)
                exit_codes.append(error.exit_code)
    except (BotoCoreError, ClientError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return AWS_ERROR_EXIT_CODE
    if exit_codes:
        return exit_codes[0]
    print("PASS: both findings name every field.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
