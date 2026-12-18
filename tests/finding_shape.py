"""
Helpers of the finding-shape test: the evidence it writes, its bounded waits, its Terraform roots, the
copy of a public image into ECR, Inspector's coverage, the new Security Hub, what a Region holds, and
the destroy of a kept run.
"""

import hashlib
import json
import logging
import os
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from importlib.resources import as_file, files
from os import path as osp
from subprocess import run
from typing import (
    Any,
    Callable,
    Dict,
    Iterator,
    List,
    Optional,
    Sequence,
    Tuple,
    TypeVar,
)

import boto3

from scripts.check_finding_shape import ECR_IMAGE, FieldValue
from tests.helpers import Inspector

# tests/conftest.py sets up the logging of every logger under "tests", this one among them.
LOG = logging.getLogger(__name__)

T = TypeVar("T")

# The image the test copies into ECR: Amazon's Amazon Linux 2023 image of release 2023.9.20251208.0 in ECR
# Public, for linux/amd64, pinned by the digest of that platform's manifest. Its packages are those of the
# instance's AMI, of the same release.
SOURCE_REGISTRY = "public.ecr.aws"
SOURCE_REPOSITORY = "amazonlinux/amazonlinux"
SOURCE_TAG = "2023.9.20251208.0"
SOURCE_DIGEST = (
    "sha256:13708627c793bfb5a4a79b262fbb6c9fc21856e52e7f69ae8372e9e6a0c5617c"
)
SOURCE_PLATFORM = "linux/amd64"
# ECR Public gives an anonymous pull token for a repository.
SOURCE_TOKEN_URL = "https://public.ecr.aws/token/"
MANIFEST_MEDIA_TYPES = (
    "application/vnd.docker.distribution.manifest.v2+json",
    "application/vnd.oci.image.manifest.v1+json",
)
HTTP_TIMEOUT = 120

# The names test_data/ecs-service gives the ECS resources.
ECS_NAME = "inspector-finding-shape"
ECS_CONTAINER = "finding-shape"

# The test's Terraform roots, in the order it applies them, after test_data/inspector-configuration. A
# destroy goes the other way.
ROOT_NAMES = ("inspector-configuration", "security-hub", "scan-targets", "ecs-service")


class Evidence:
    """
    The evidence of a run: the findings as the APIs returned them, and a summary, written to a
    directory as each step completes, so that a later failure keeps what the earlier steps wrote.
    """

    def __init__(self, directory: str):
        """
        :param directory: The directory. It is created if it doesn't exist.
        """
        os.makedirs(directory, exist_ok=True)
        self._directory = directory
        self._summary: Dict[str, Any] = {"started_at": self.now(), "timings": {}}

    # --- Public properties ---

    @property
    def directory(self) -> str:
        """
        :return: The directory the evidence is written to.
        """
        return self._directory

    @property
    def summary(self) -> Dict[str, Any]:
        """
        :return: The summary, as written to ``summary.json`` so far.
        """
        return self._summary

    # --- Public methods ---

    @staticmethod
    def now() -> str:
        """
        :return: The current time, in UTC, as ISO 8601 with seconds.
        """
        return datetime.now(timezone.utc).isoformat(timespec="seconds")

    def record(self, key: str, value: Any) -> None:
        """
        Add an entry to the summary, and write ``summary.json`` again.

        :param key: The entry's name.
        :param value: Its value. Dates are written as text.
        """
        self._summary[key] = value
        self.write("summary.json", self._summary)

    def record_timing(self, name: str, value: Any) -> None:
        """
        Add a timing to the summary's ``timings``, and write ``summary.json`` again.

        :param name: The timing's name.
        :param value: When it happened, or a structure of times.
        """
        self._summary["timings"][name] = value
        self.write("summary.json", self._summary)

    def write(self, name: str, document: Any) -> str:
        """
        Write a document as JSON.

        :param name: The file's name in the directory.
        :param document: The document. Dates are written as text.
        :return: The file's path.
        """
        path = osp.join(self._directory, name)
        with open(path, "w", encoding="utf-8") as file:
            json.dump(document, file, indent=2, default=self._text)
            file.write("\n")
        LOG.info("Evidence: wrote %s", path)
        return path

    # --- Private methods ---

    @staticmethod
    def _text(value: Any) -> str:
        """
        A value JSON has no type for, as text. boto3 returns times in the local time zone: they are
        written in UTC, as ISO 8601.

        :param value: The value.
        :return: Its text.
        """
        if isinstance(value, datetime) and value.tzinfo is not None:
            return value.astimezone(timezone.utc).isoformat()
        return str(value)


class BoundedWait:
    """
    A wait that gives up after a time limit. It logs its progress at every check.
    """

    def __init__(self, what: str, timeout: float, interval: float):
        """
        :param what: What it waits for, for the log and the error.
        :param timeout: How long it waits at most, in seconds.
        :param interval: How long it sleeps between checks, in seconds.
        """
        self._what = what
        self._timeout = timeout
        self._interval = interval

    # --- Public methods ---

    def until(
        self, probe: Callable[[], Tuple[Optional[T], str]], fail: bool = True
    ) -> Optional[T]:
        """
        Check until the probe returns a result, or the time is up.

        :param probe: Returns a result, or ``None`` while there is none, and the state it saw.
        :param fail: Whether running out of time is an error. If not, the wait returns ``None``.
        :return: The probe's result; ``None`` if the time ran out and ``fail`` is false.
        :raise TimeoutError: If the time ran out and ``fail`` is true. The message says what the
            wait waited for, for how long, and the last state it saw.
        """
        start = time.monotonic()
        while True:
            result, state = probe()
            elapsed = time.monotonic() - start
            if result is not None:
                LOG.info("Waited %ds for %s: %s", elapsed, self._what, state)
                return result
            if elapsed >= self._timeout:
                message = (
                    f"Waited {self._timeout / 60:.0f} minutes for {self._what}, in vain. "
                    f"Last state: {state}"
                )
                if fail:
                    raise TimeoutError(message)
                LOG.info("%s", message)
                return None
            LOG.info(
                "Waiting for %s: %ds of %ds. %s",
                self._what,
                elapsed,
                self._timeout,
                state,
            )
            time.sleep(min(self._interval, max(self._timeout - elapsed, 1)))


class TerraformRoot:
    """
    A Terraform root that the finding-shape test applies, or that a kept run left.
    """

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

    @property
    def tfvars_region(self) -> Optional[str]:
        """
        :return: The ``region`` its ``terraform.tfvars`` sets, or ``None`` without one.
        """
        tfvars = osp.join(self._path, "terraform.tfvars")
        if not osp.isfile(tfvars):
            return None
        with open(tfvars, encoding="utf-8") as file:
            for line in file:
                name, _, value = line.partition("=")
                if name.strip() == "region":
                    return json.loads(value.strip())
        return None

    # --- Public methods ---

    def destroy(self) -> None:
        """
        Destroy what the root's state holds, with the values of its ``terraform.tfvars``. A root
        with no ``terraform.tfvars`` or an empty state is skipped.

        :raise CalledProcessError: If Terraform fails.
        """
        if self.tfvars_region is None:
            LOG.info("%s has no terraform.tfvars: nothing to destroy", self._path)
            return
        self._terraform("init", "-input=false", "-no-color")
        state = self._terraform("state", "list", capture=True)
        if not state.strip():
            LOG.info("%s: the state is empty", self._path)
            return
        LOG.info("%s: destroying\n%s", self._path, state)
        self._terraform(
            "destroy",
            "-var-file=terraform.tfvars",
            "-input=false",
            "-auto-approve",
            "-no-color",
        )

    def provider_version(self, provider: str = "hashicorp/aws") -> str:
        """
        The version of a provider that ``terraform init`` installed in the root.

        :param provider: The provider's source address.
        :return: Its version, such as ``6.75.0``.
        :raise KeyError: If the root has no such provider.
        """
        result = self._terraform("version", "-json", capture=True)
        selections = json.loads(result)["provider_selections"]
        return selections[f"registry.terraform.io/{provider}"]

    def write_tfvars(self, values: Dict[str, Any]) -> None:
        """
        Write the root's ``terraform.tfvars``, aligned as ``terraform fmt`` aligns it, so that the
        pre-commit hook's ``terraform fmt -check -recursive`` passes after a run.

        :param values: The values, by name. Strings, numbers, booleans and lists.
        """
        width = max(len(name) for name in values)
        with open(
            osp.join(self._path, "terraform.tfvars"), "w", encoding="utf-8"
        ) as file:
            for name, value in values.items():
                file.write(f"{name.ljust(width)} = {json.dumps(value)}\n")

    # --- Private methods ---

    def _terraform(self, *args: str, capture: bool = False) -> str:
        """
        Run a Terraform command in the root.

        :param args: The command's arguments, after ``terraform``.
        :param capture: Return its output instead of showing it.
        :return: Its output, when captured; else an empty string.
        :raise CalledProcessError: If it fails.
        """
        result = run(
            ["terraform", *args],
            cwd=self._path,
            capture_output=capture,
            text=True,
            check=True,
        )
        return result.stdout if capture else ""


class PublicImage:
    """
    An image of ECR Public, read through the registry's HTTP API with an anonymous token. It needs
    neither docker nor any other container tool.
    """

    def __init__(self, repository: str, digest: str):
        """
        :param repository: The image's repository in ECR Public, such as ``amazonlinux/amazonlinux``.
        :param digest: The digest of the image's manifest for one platform.
        """
        self._repository = repository
        self._digest = digest
        self._token: Optional[str] = None

    # --- Public methods ---

    def blob(self, digest: str) -> bytes:
        """
        Read a blob of the image: its configuration or a layer.

        :param digest: The blob's digest.
        :return: Its bytes, checked against the digest.
        :raise ValueError: If the bytes don't match the digest.
        """
        data = self._get(f"/blobs/{digest}", accept=None)[0]
        self._verify(data, digest)
        return data

    def manifest(self) -> Tuple[bytes, str]:
        """
        Read the image's manifest.

        :return: Its bytes, checked against the digest, and its media type.
        :raise ValueError: If the bytes don't match the digest.
        """
        data, media_type = self._get(
            f"/manifests/{self._digest}", accept=", ".join(MANIFEST_MEDIA_TYPES)
        )
        self._verify(data, self._digest)
        return data, media_type

    # --- Private methods ---

    def _get(self, path: str, accept: Optional[str]) -> Tuple[bytes, str]:
        """
        GET a path of the repository. A redirect, to where ECR Public stores blobs, is followed
        without the token.

        :param path: The path after ``/v2/<repository>``.
        :param accept: The ``Accept`` header, if any.
        :return: The body, and its content type.
        """
        headers = {"Authorization": f"Bearer {self._pull_token()}"}
        if accept:
            headers["Accept"] = accept
        url = f"https://{SOURCE_REGISTRY}/v2/{self._repository}{path}"
        opener = urllib.request.build_opener(_NoRedirect())
        try:
            with opener.open(
                urllib.request.Request(url, headers=headers), timeout=HTTP_TIMEOUT
            ) as response:
                return response.read(), response.headers.get("Content-Type", "")
        except urllib.error.HTTPError as error:
            if error.code not in (301, 302, 303, 307, 308):
                raise
            location = error.headers["Location"]
        with urllib.request.urlopen(location, timeout=HTTP_TIMEOUT) as response:
            return response.read(), response.headers.get("Content-Type", "")

    def _pull_token(self) -> str:
        """
        :return: An anonymous pull token for the repository, read once.
        """
        if self._token is None:
            url = f"{SOURCE_TOKEN_URL}?scope=repository:{self._repository}:pull"
            with urllib.request.urlopen(url, timeout=HTTP_TIMEOUT) as response:
                self._token = json.loads(response.read())["token"]
        return self._token

    @staticmethod
    def _verify(data: bytes, digest: str) -> None:
        """
        :param data: Bytes read from the registry.
        :param digest: Their expected digest, ``sha256:<hex>``.
        :raise ValueError: If they don't match.
        """
        actual = "sha256:" + hashlib.sha256(data).hexdigest()
        if actual != digest:
            raise ValueError(
                f"Read {len(data)} bytes whose digest is {actual}, not {digest}"
            )


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """
    Leaves a redirect to the caller, which follows it without the registry's token: the blob store
    refuses a request that carries both its own signature and a token.
    """

    def redirect_request(self, *_: Any) -> None:
        """
        :return: No new request, so that urllib raises the redirect as an HTTPError.
        """
        return None


class EcrImagePush:
    """
    Push an image into an ECR repository with ECR's layer upload API.
    """

    def __init__(self, ecr: Any, repository: str):
        """
        :param ecr: A boto3 ECR client of the repository's Region.
        :param repository: The repository's name.
        """
        self._ecr = ecr
        self._repository = repository

    # --- Public methods ---

    def push(
        self, manifest: bytes, media_type: str, blobs: Dict[str, bytes], tag: str
    ) -> Dict[str, Any]:
        """
        Upload the blobs the repository doesn't have, then put the manifest, byte for byte, so that
        the image keeps its digest.

        :param manifest: The manifest's bytes.
        :param media_type: Its media type.
        :param blobs: The configuration and the layers, by digest.
        :param tag: The image's tag.
        :return: The image, as ``PutImage`` returns it.
        """
        digests = list(blobs)
        layers = self._ecr.batch_check_layer_availability(
            repositoryName=self._repository, layerDigests=digests
        ).get("layers", [])
        available = {
            layer["layerDigest"]
            for layer in layers
            if layer.get("layerAvailability") == "AVAILABLE"
        }
        for digest in digests:
            if digest not in available:
                self._upload(digest, blobs[digest])
        return self._ecr.put_image(
            repositoryName=self._repository,
            imageManifest=manifest.decode("utf-8"),
            imageManifestMediaType=media_type,
            imageTag=tag,
            imageDigest="sha256:" + hashlib.sha256(manifest).hexdigest(),
        )["image"]

    # --- Private methods ---

    def _upload(self, digest: str, data: bytes) -> None:
        """
        Upload a blob in the parts ECR asks for.

        :param digest: The blob's digest.
        :param data: Its bytes.
        """
        upload = self._ecr.initiate_layer_upload(repositoryName=self._repository)
        part_size = upload["partSize"]
        for first in range(0, len(data), part_size):
            part = data[first : first + part_size]
            self._ecr.upload_layer_part(
                repositoryName=self._repository,
                uploadId=upload["uploadId"],
                partFirstByte=first,
                partLastByte=first + len(part) - 1,
                layerPartBlob=part,
            )
        self._ecr.complete_layer_upload(
            repositoryName=self._repository,
            uploadId=upload["uploadId"],
            layerDigests=[digest],
        )
        LOG.info("Uploaded %s, %d bytes, to %s", digest, len(data), self._repository)


class ImageCopy:
    """
    The copy of the pinned public image into the test's ECR repository.
    """

    def __init__(self, ecr: Any, repository: str):
        """
        :param ecr: A boto3 ECR client of the repository's Region.
        :param repository: The repository's name.
        """
        self._ecr = ecr
        self._repository = repository

    # --- Public methods ---

    def copy(self) -> Dict[str, Any]:
        """
        Copy :data:`SOURCE_DIGEST` from ECR Public into the repository, with the tag
        :data:`SOURCE_TAG`.

        :return: The image, as ``PutImage`` returns it. Its digest is :data:`SOURCE_DIGEST`.
        :raise ValueError: If the manifest isn't a single platform's, or ECR gives the image another
            digest.
        """
        source = PublicImage(SOURCE_REPOSITORY, SOURCE_DIGEST)
        manifest, media_type = source.manifest()
        media_type = media_type.split(";")[0].strip()
        document = json.loads(manifest)
        if media_type not in MANIFEST_MEDIA_TYPES:
            raise ValueError(
                f"{SOURCE_DIGEST} is a {media_type}, not one platform's manifest"
            )
        digests = [document["config"]["digest"]] + [
            layer["digest"] for layer in document["layers"]
        ]
        blobs = {digest: source.blob(digest) for digest in digests}
        image = EcrImagePush(self._ecr, self._repository).push(
            manifest, media_type, blobs, SOURCE_TAG
        )
        if image["imageId"]["imageDigest"] != SOURCE_DIGEST:
            raise ValueError(
                f"ECR gave the copy the digest {image['imageId']['imageDigest']}, "
                f"not {SOURCE_DIGEST}"
            )
        return image


class InspectorCoverage:
    """
    What Inspector's ``ListCoverage`` reports for the test's resources.
    """

    def __init__(self, client: Any):
        """
        :param client: A boto3 Inspector (``inspector2``) client of the Region.
        """
        self._client = client

    # --- Public methods ---

    def image(self, repository: str, digest: str) -> Optional[Dict[str, Any]]:
        """
        :param repository: The image's repository.
        :param digest: The image's digest.
        :return: The image's coverage entry, or ``None`` if ``ListCoverage`` doesn't list it.
        """
        for resource in self._resources(
            {
                "resourceType": [{"comparison": "EQUALS", "value": ECR_IMAGE}],
                "ecrRepositoryName": [{"comparison": "EQUALS", "value": repository}],
            }
        ):
            if digest in resource["resourceId"]:
                return resource
        return None

    def instance(self, instance_id: str) -> Optional[Dict[str, Any]]:
        """
        :param instance_id: The instance's ID.
        :return: The instance's coverage entry, or ``None`` if ``ListCoverage`` doesn't list it.
        """
        for resource in self._resources(
            {"resourceId": [{"comparison": "EQUALS", "value": instance_id}]}
        ):
            return resource
        return None

    @staticmethod
    def is_scanned(resource: Optional[Dict[str, Any]]) -> bool:
        """
        :param resource: A coverage entry, or ``None``.
        :return: Whether Inspector scanned it: its scan status is ``ACTIVE``, for the reason
            ``SUCCESSFUL``, and it has a time of its last scan.
        """
        if resource is None:
            return False
        status = resource.get("scanStatus", {})
        return (
            status.get("statusCode") == "ACTIVE"
            and status.get("reason") == "SUCCESSFUL"
            and resource.get("lastScannedAt") is not None
        )

    @staticmethod
    def state(resource: Optional[Dict[str, Any]]) -> str:
        """
        :param resource: A coverage entry, or ``None``.
        :return: Its scan status, scan mode and last scan, for the log.
        """
        if resource is None:
            return "not listed by ListCoverage yet"
        status = resource.get("scanStatus", {})
        return (
            f"scanStatus {status.get('statusCode')} ({status.get('reason')}), scanMode "
            f"{resource.get('scanMode')}, lastScannedAt {resource.get('lastScannedAt')}"
        )

    # --- Private methods ---

    def _resources(self, criteria: Dict[str, Any]) -> Iterator[Dict[str, Any]]:
        """
        :param criteria: ListCoverage's ``filterCriteria``.
        :return: The coverage entries that pass it.
        """
        pages = self._client.get_paginator("list_coverage").paginate(
            filterCriteria=criteria
        )
        for page in pages:
            yield from page.get("coveredResources", [])


class SecurityHubV2:
    """
    The new Security Hub of one Region, which ``GetFindingsV2`` reads in OCSF. Not Security Hub
    CSPM.
    """

    def __init__(self, client: Any):
        """
        :param client: A boto3 Security Hub client.
        """
        self._client = client

    # --- Public properties ---

    @property
    def is_enabled(self) -> bool:
        """
        :return: Whether the account has the new Security Hub in the Region
            (``DescribeSecurityHubV2``).
        """
        try:
            self._client.describe_security_hub_v2()
        except self._client.exceptions.ResourceNotFoundException:
            return False
        return True

    # --- Public methods ---

    @classmethod
    def field_table(
        cls, document: Dict[str, Any], values: Sequence[FieldValue]
    ) -> Tuple[List[Dict[str, Any]], str]:
        """
        Where a Security Hub finding holds each value the finding-shape check read from Inspector's
        finding, found by value, without assuming OCSF's paths.

        :param document: The Security Hub finding, as ``GetFindingsV2`` returns it.
        :param values: The values the check read from Inspector's finding.
        :return: One row per field: the field, Inspector's value, and the paths whose value equals
            it or contains it. Also the rows as a Markdown table.
        """
        rows: List[Dict[str, Any]] = []
        lines = [
            (
                "Field",
                "Value in Inspector's finding",
                "Where Security Hub's finding holds it",
            )
        ]
        for value in values:
            paths = cls.paths_of(document, value.value) if not value.is_missing else {}
            rows.append({"field": value.label, "value": value.value, **paths})
            where = ", ".join(paths.get("equal", [])) or (
                "contains it: " + ", ".join(paths["contains"])
                if paths.get("contains")
                else "NOT CARRIED"
            )
            lines.append((value.label, str(value.value), where))
        widths = [max(len(line[column]) for line in lines) for column in range(3)]
        rendered = [
            "| "
            + " | ".join(cell.ljust(width) for cell, width in zip(line, widths))
            + " |"
            for line in lines
        ]
        rendered.insert(1, "|" + "|".join("-" * (width + 2) for width in widths) + "|")
        return rows, "\n".join(rendered)

    def findings_with(self, texts: Sequence[str]) -> Dict[str, Dict[str, Any]]:
        """
        Find findings by a value each holds anywhere, without assuming where.

        :param texts: Texts that some string in a finding contains, such as Inspector's finding
            IDs.
        :return: For each text, the first finding ``GetFindingsV2`` returns that holds it. A text
            no finding holds is left out.
        """
        found: Dict[str, Dict[str, Any]] = {}
        kwargs: Dict[str, Any] = {"MaxResults": 100}
        while True:
            response = self._client.get_findings_v2(**kwargs)
            for finding in response.get("Findings", []):
                leaves = [str(value) for _, value in self.leaves(finding)]
                for text in texts:
                    if text not in found and any(text in leaf for leaf in leaves):
                        found[text] = finding
            if len(found) == len(texts) or not response.get("NextToken"):
                return found
            kwargs["NextToken"] = response["NextToken"]

    @classmethod
    def leaves(cls, document: Any, path: str = "") -> Iterator[Tuple[str, Any]]:
        """
        Every value of a document that is neither a dictionary nor a list.

        :param document: The document.
        :param path: The path of the document itself.
        :return: Each value, with its dotted path; ``[n]`` is a list's item.
        """
        if isinstance(document, dict):
            for name, value in document.items():
                yield from cls.leaves(value, f"{path}.{name}" if path else name)
        elif isinstance(document, list):
            for index, value in enumerate(document):
                yield from cls.leaves(value, f"{path}[{index}]")
        else:
            yield path, document

    @classmethod
    def names_with(cls, document: Any, words: Sequence[str]) -> Dict[str, Any]:
        """
        The document's values whose name contains one of some words, without assuming OCSF's paths.

        :param document: The document.
        :param words: The words, in lower case.
        :return: Each value whose last name contains one of them, case aside, by its path.
        """
        return {
            path: value
            for path, value in cls.leaves(document)
            if any(word in path.rsplit(".", 1)[-1].lower() for word in words)
        }

    @classmethod
    def paths_of(cls, document: Any, value: Any) -> Dict[str, List[str]]:
        """
        Where a document holds a value, found by the value.

        :param document: The document.
        :param value: The value.
        :return: ``equal``: the paths whose value equals it, as text; ``contains``: the paths whose
            text contains it but isn't equal.
        """
        wanted = str(value)
        equal: List[str] = []
        contains: List[str] = []
        for path, leaf in cls.leaves(document):
            text = str(leaf)
            if text == wanted:
                equal.append(path)
            elif wanted and wanted in text:
                contains.append(path)
        return {"equal": equal, "contains": contains}


class RegionContents:
    """
    What a Region holds of what the finding-shape test makes: Inspector, the new Security Hub, ECR
    repositories, ECS clusters, instances and NAT gateways.
    """

    def __init__(self, session: Any, region: str):
        """
        :param session: A boto3 session with credentials for the account.
        :param region: The Region.
        """
        self._session = session
        self._region = region

    # --- Public properties ---

    @property
    def ecr_repositories(self) -> List[str]:
        """
        :return: The names of the Region's ECR repositories.
        """
        ecr = self._session.client("ecr", region_name=self._region)
        return [
            repository["repositoryName"]
            for page in ecr.get_paginator("describe_repositories").paginate()
            for repository in page["repositories"]
        ]

    @property
    def ecs_clusters(self) -> List[str]:
        """
        :return: The ARNs of the Region's ECS clusters that aren't ``INACTIVE``, as a deleted one
            is for a while.
        """
        ecs = self._session.client("ecs", region_name=self._region)
        arns = [
            arn
            for page in ecs.get_paginator("list_clusters").paginate()
            for arn in page["clusterArns"]
        ]
        if not arns:
            return []
        clusters = ecs.describe_clusters(clusters=arns)["clusters"]
        return [c["clusterArn"] for c in clusters if c["status"] != "INACTIVE"]

    @property
    def instances(self) -> List[str]:
        """
        :return: The Region's EC2 instances that aren't terminated, each with its state.
        """
        ec2 = self._session.client("ec2", region_name=self._region)
        states = ["pending", "running", "shutting-down", "stopping", "stopped"]
        return [
            f"{instance['InstanceId']} ({instance['State']['Name']})"
            for page in ec2.get_paginator("describe_instances").paginate(
                Filters=[{"Name": "instance-state-name", "Values": states}]
            )
            for reservation in page["Reservations"]
            for instance in reservation["Instances"]
        ]

    @property
    def inspector(self) -> Dict[str, str]:
        """
        :return: Inspector's statuses in the Region that aren't ``DISABLED``: empty when it is off,
            with every scan type.
        """
        return Inspector(self._session, self._region).read().not_disabled

    @property
    def nat_gateways(self) -> List[str]:
        """
        :return: The Region's NAT gateways that aren't deleted, each with its state.
        """
        ec2 = self._session.client("ec2", region_name=self._region)
        states = ["pending", "available", "deleting"]
        return [
            f"{gateway['NatGatewayId']} ({gateway['State']})"
            for page in ec2.get_paginator("describe_nat_gateways").paginate(
                Filters=[{"Name": "state", "Values": states}]
            )
            for gateway in page["NatGateways"]
        ]

    @property
    def security_hub(self) -> bool:
        """
        :return: Whether the new Security Hub is on in the Region.
        """
        client = self._session.client("securityhub", region_name=self._region)
        return SecurityHubV2(client).is_enabled

    # --- Public methods ---

    def leftovers(self, network: bool) -> Dict[str, Any]:
        """
        :param network: Whether to look for NAT gateways too, once the network is destroyed.
        :return: What the Region still holds, by kind; empty when it holds none of it.
        """
        found = {
            "inspector": self.inspector,
            "security_hub": self.security_hub,
            "ecr_repositories": self.ecr_repositories,
            "ecs_clusters": self.ecs_clusters,
            "instances": self.instances,
        }
        if network:
            found["nat_gateways"] = self.nat_gateways
        return {kind: value for kind, value in found.items() if value}


class KeptRun:
    """
    What a kept run of the finding-shape test (``make test-evidence``) left in a Region, and its
    destroy: the test's roots in the reverse order of their apply, the task definitions of the ECS
    service's family, then pytest-infrahouse's ``service_network``.
    """

    def __init__(self, session: Any, region: str, root_dir: str = "test_data"):
        """
        :param session: A boto3 session with credentials for the account.
        :param region: The Region of the kept run.
        :param root_dir: The directory of the test's roots.
        """
        self._session = session
        self._region = region
        self._root_dir = root_dir

    # --- Public methods ---

    @staticmethod
    def assume_role(role_arn: Optional[str], region: str) -> Any:
        """
        :param role_arn: The role to assume, or ``None`` for the caller's credentials.
        :param region: The session's Region.
        :return: A boto3 session.
        """
        if not role_arn:
            return boto3.Session(region_name=region)
        credentials = boto3.client("sts", region_name=region).assume_role(
            RoleArn=role_arn, RoleSessionName="finding-shape-destroy"
        )["Credentials"]
        return boto3.Session(
            aws_access_key_id=credentials["AccessKeyId"],
            aws_secret_access_key=credentials["SecretAccessKey"],
            aws_session_token=credentials["SessionToken"],
            region_name=region,
        )

    def destroy(self) -> None:
        """
        Destroy what the kept run left.

        :raise ValueError: If a root's ``terraform.tfvars`` is for another Region.
        :raise CalledProcessError: If Terraform fails.
        """
        for name in reversed(ROOT_NAMES):
            self._destroy(TerraformRoot(osp.join(self._root_dir, name)))
        self._delete_task_definitions(ECS_NAME)
        with as_file(
            files("pytest_infrahouse").joinpath("data/service-network")
        ) as path:
            self._destroy(TerraformRoot(str(path)))

    # --- Private methods ---

    def _delete_task_definitions(self, family: str) -> None:
        """
        Deregister and delete every revision of a task definition family, as pytest-infrahouse's
        ``cleanup_ecs_task_definitions`` does after a run that isn't kept.

        :param family: The family.
        """
        ecs = self._session.client("ecs", region_name=self._region)
        arns: Dict[str, List[str]] = {}
        for status in ("ACTIVE", "INACTIVE"):
            arns[status] = [
                arn
                for page in ecs.get_paginator("list_task_definitions").paginate(
                    familyPrefix=family, status=status
                )
                for arn in page["taskDefinitionArns"]
                if arn.partition("task-definition/")[2].rpartition(":")[0] == family
            ]
        for arn in arns["ACTIVE"]:
            ecs.deregister_task_definition(taskDefinition=arn)
        remaining = arns["ACTIVE"] + arns["INACTIVE"]
        for first in range(0, len(remaining), 10):
            ecs.delete_task_definitions(taskDefinitions=remaining[first : first + 10])
        LOG.info("Deleted the task definitions of %s: %s", family, remaining)

    def _destroy(self, root: TerraformRoot) -> None:
        """
        :param root: A root the kept run applied.
        :raise ValueError: If its ``terraform.tfvars`` is for another Region.
        """
        region = root.tfvars_region
        if region is not None and region != self._region:
            raise ValueError(
                f"{root.path}/terraform.tfvars is for {region}, not {self._region}: it isn't the "
                "kept run's. Run the destroy in the clone that ran make test-evidence."
            )
        root.destroy()
