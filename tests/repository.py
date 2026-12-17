"""
The repository as a reader sees it, for the unit tests that need no AWS: the calls of the module that
README.md, docs/ and examples/ show, the files a release rewrites (``.bumpversion.cfg``), the
module's inputs and scan types, the architecture diagram, and the examples as Terraform roots.
"""

import configparser
import os
import re
from dataclasses import dataclass
from os import path as osp
from pathlib import Path
from shutil import copytree, ignore_patterns
from subprocess import CompletedProcess, run
from typing import Dict, List, Optional, Sequence
from xml.etree import ElementTree

REPO_ROOT = Path(__file__).resolve().parent.parent

# The source the coding standard requires: InfraHouse modules come from registry.infrahouse.com.
REGISTRY_SOURCE = "registry.infrahouse.com/infrahouse/inspector-configuration/aws"

# Each may end in an HCL line comment, ``#`` or ``//``.
SOURCE_RE = re.compile(r'^\s*source\s*=\s*"(?P<source>[^"]*)"\s*(?:(?:#|//).*)?$')
VERSION_RE = re.compile(r'^\s*version\s*=\s*"(?P<version>[^"]*)"\s*(?:(?:#|//).*)?$')
# An example calls the published module as a reader would copy it: the registry source, and an
# exact version on the next line.
REGISTRY_CALL_RE = re.compile(
    r"^(?P<indent>[ \t]*)source[ \t]*=[ \t]*"
    + re.escape(f'"{REGISTRY_SOURCE}"')
    + r"[ \t]*\n"
    r'[ \t]*version[ \t]*=[ \t]*"(?P<version>[^"]*)"[ \t]*\n',
    re.MULTILINE,
)


@dataclass(frozen=True)
class ModuleCall:
    """
    A call of this module that a file shows.
    """

    path: str
    line: int
    source: str
    version: Optional[str]

    # --- Public properties ---

    @property
    def location(self) -> str:
        """
        :return: Where the call's source is, as ``path:line``.
        """
        return f"{self.path}:{self.line}"


class Repository:
    """
    The files of the repository that show the module to a reader, and ``.bumpversion.cfg``, which
    lists the files a release rewrites.

    A file shows the version when it holds ``version = "<current_version>"`` with any spacing
    around ``=``, as a module call does. The files read for that are README.md, every Markdown page of
    docs/, every file of examples/ and the module's own ``*.tf`` files.
    """

    def __init__(self, root: Path) -> None:
        """
        :param root: The repository's top directory.
        """
        self._root = root

    # --- Public properties ---

    @property
    def bumpversion_files(self) -> Dict[str, str]:
        """
        :return: The files ``.bumpversion.cfg`` lists, each with its search string for the current
            version, by path relative to the repository.
        """
        config = self._bumpversion_config()
        current = config["bumpversion"]["current_version"]
        files = {}
        for section in config.sections():
            if section.startswith("bumpversion:file:"):
                search = config[section].get("search", "{current_version}")
                files[section[len("bumpversion:file:") :]] = search.replace(
                    "{current_version}", current
                )
        return files

    @property
    def current_version(self) -> str:
        """
        :return: The module's version, ``current_version`` in ``.bumpversion.cfg``.
        """
        return self._bumpversion_config()["bumpversion"]["current_version"]

    @property
    def documentation_files(self) -> List[str]:
        """
        :return: README.md, the Markdown pages of docs/ and the files of examples/, by path
            relative to the repository, sorted.
        """
        paths = ["README.md"] if (self._root / "README.md").is_file() else []
        paths.extend(self._files("docs", "*.md"))
        paths.extend(self._files("examples", "*"))
        return sorted(paths)

    # --- Public methods ---

    def files_showing_version(self) -> List[str]:
        """
        :return: The files that show the current version, by path relative to the repository.
        """
        candidates = self.documentation_files + sorted(
            path.name for path in self._root.glob("*.tf")
        )
        return [path for path in candidates if self._version_mentions(path)]

    def missing_search_strings(self) -> List[str]:
        """
        Check that a release can rewrite every file ``.bumpversion.cfg`` lists: the file exists,
        holds its search string, and shows the version nowhere the search string doesn't match.

        :return: A description of each file a release would fail on or leave the old version in.
        """
        problems = []
        for path, search in self.bumpversion_files.items():
            if not (self._root / path).is_file():
                problems.append(f"{path}: listed in .bumpversion.cfg, but missing")
                continue
            found = self._read(path).count(search)
            mentions = self._version_mentions(path)
            if found == 0:
                problems.append(f"{path}: lacks its search string {search!r}")
            elif found != mentions:
                problems.append(
                    f"{path}: shows the version {mentions} times, but its search string "
                    f"{search!r} matches {found}"
                )
        return problems

    def module_calls(self) -> List[ModuleCall]:
        """
        Find the calls of this module that README.md, docs/ and examples/ show.

        A ``source`` names this module when it holds ``inspector-configuration``, in any form, or
        is a local path, which in an example would be the checkout. Other sources, such as a
        provider's ``hashicorp/aws``, are left out.

        :return: Each call, with the version on the line after its source, if there is one.
        """
        calls = []
        for path in self.documentation_files:
            lines = self._read(path).splitlines()
            for index, line in enumerate(lines):
                match = SOURCE_RE.match(line)
                if not match or not self._names_this_module(match["source"]):
                    continue
                version = None
                if index + 1 < len(lines):
                    version_match = VERSION_RE.match(lines[index + 1])
                    version = version_match["version"] if version_match else None
                calls.append(ModuleCall(path, index + 1, match["source"], version))
        return calls

    def unlisted_version_files(self) -> List[str]:
        """
        :return: The files that show the current version but aren't in ``.bumpversion.cfg``, so a
            release would leave the old version in them.
        """
        listed = self.bumpversion_files
        return [path for path in self.files_showing_version() if path not in listed]

    def wrong_module_calls(self) -> List[str]:
        """
        :return: A description of each call of this module whose source isn't the registry's, or
            whose next line doesn't pin the current version.
        """
        problems = []
        for call in self.module_calls():
            if call.source != REGISTRY_SOURCE:
                problems.append(
                    f"{call.location}: source is {call.source!r}, not {REGISTRY_SOURCE!r}"
                )
            if call.version != self.current_version:
                problems.append(
                    f"{call.location}: the next line pins version {call.version!r}, not "
                    f"{self.current_version!r}"
                )
        return problems

    # --- Private methods ---

    def _bumpversion_config(self) -> configparser.ConfigParser:
        """
        :return: ``.bumpversion.cfg``, read without interpolation, as bumpversion reads it.
        """
        config = configparser.ConfigParser(interpolation=None)
        config.read(self._root / ".bumpversion.cfg", encoding="utf-8")
        return config

    def _files(self, directory: str, pattern: str) -> List[str]:
        """
        :param directory: A directory of the repository.
        :param pattern: A glob pattern of file names.
        :return: The files under the directory whose names match, by path relative to the
            repository, without what ``terraform init`` leaves.
        """
        top = self._root / directory
        if not top.is_dir():
            return []
        return [
            path.relative_to(self._root).as_posix()
            for path in top.rglob(pattern)
            if path.is_file()
            and ".terraform" not in path.parts
            and path.name != ".terraform.lock.hcl"
            and not path.name.startswith("terraform.tfstate")
        ]

    @staticmethod
    def _names_this_module(source: str) -> bool:
        """
        :param source: A ``source`` value.
        :return: Whether it names this module.
        """
        return "inspector-configuration" in source or source.startswith((".", "/"))

    def _read(self, path: str) -> str:
        """
        :param path: A file, relative to the repository.
        :return: Its text.
        """
        return (self._root / path).read_text(encoding="utf-8")

    def _version_mentions(self, path: str) -> int:
        """
        :param path: A file, relative to the repository.
        :return: How many times it holds ``version = "<current_version>"``, with any spacing.
        """
        pattern = r'version\s*=\s*"' + re.escape(self.current_version) + '"'
        return len(re.findall(pattern, self._read(path)))


class TerraformModule:
    """
    The module's Terraform, as far as the diagram names it: its inputs, with their defaults, and the
    scan types it can enable.
    """

    def __init__(self, root: Path) -> None:
        """
        :param root: The module's directory.
        """
        self._root = root

    # --- Public properties ---

    @property
    def defaults(self) -> Dict[str, bool]:
        """
        :return: The default of each input in ``variables.tf``, in their order there.
        :raise ValueError: If an input has no default, or one that isn't ``true`` or ``false``.
        """
        text = (self._root / "variables.tf").read_text(encoding="utf-8")
        blocks = re.findall(
            r'^variable\s+"(\w+)"\s*\{\n(.*?)^\}', text, re.MULTILINE | re.DOTALL
        )
        defaults = {}
        for name, body in blocks:
            match = re.search(r"^\s*default\s*=\s*(true|false)$", body, re.MULTILINE)
            if match is None:
                raise ValueError(f"variables.tf: {name} has no true or false default")
            defaults[name] = match.group(1) == "true"
        return defaults

    @property
    def scan_types(self) -> Dict[str, str]:
        """
        The scan types the module can enable: ``local.scan_types`` in ``locals.tf``.

        :return: Each scan type's input, by Inspector's name of the type, such as ``EC2``.
        :raise ValueError: If ``locals.tf`` has no ``scan_types``.
        """
        text = (self._root / "locals.tf").read_text(encoding="utf-8")
        block = re.search(r"^\s*scan_types\s*=\s*\{\n(.*?)\}", text, re.M | re.S)
        if block is None:
            raise ValueError("locals.tf has no scan_types")
        return dict(
            re.findall(r"^\s*([A-Z0-9_]+)\s*=\s*var\.(\w+)\s*$", block.group(1), re.M)
        )


class ArchitectureDiagram:
    """
    The architecture diagram, ``docs/assets/architecture.svg``, as the text it shows.
    """

    def __init__(self, path: Path) -> None:
        """
        :param path: The SVG file.
        """
        self._path = path

    # --- Public properties ---

    @property
    def text(self) -> List[str]:
        """
        :return: The content of every ``text`` element, in the document's order.
        """
        root = ElementTree.parse(self._path).getroot()
        return [
            element.text or ""
            for element in root.iter()
            if element.tag.rsplit("}", 1)[-1] == "text"
        ]

    # --- Public methods ---

    def missing(self, names: Sequence[str]) -> List[str]:
        """
        :param names: Names the diagram must show, such as inputs or scan types.
        :return: The names no text element of the diagram holds.
        """
        words = set()
        for line in self.text:
            words.update(re.findall(r"[A-Za-z0-9_]+", line))
        return [name for name in names if name not in words]


class ExampleRoot:
    """
    A copy of an example of examples/, made to call this checkout instead of the registry module.
    """

    def __init__(self, example: Path, destination: Path) -> None:
        """
        Copy the example, without what ``terraform init`` or a run left in it.

        :param example: The example's directory.
        :param destination: Where to copy it. It must not exist.
        """
        copytree(
            example,
            destination,
            ignore=ignore_patterns(
                ".terraform", ".terraform.lock.hcl", "terraform.tfstate*"
            ),
        )
        self._path = destination

    # --- Public methods ---

    def point_at_checkout(self, checkout: Path) -> str:
        """
        Make the copy call the checkout: ``main.tf``'s registry source and its version become a
        local source.

        :param checkout: The module's directory.
        :return: The version the example pins.
        :raise ValueError: If ``main.tf`` doesn't call the registry module exactly once, with its
            version on the line after the source. The test would validate another module otherwise.
        """
        main_tf = self._path / "main.tf"
        content = main_tf.read_text(encoding="utf-8")
        matches = list(REGISTRY_CALL_RE.finditer(content))
        if len(matches) != 1:
            raise ValueError(
                f"{main_tf} must call {REGISTRY_SOURCE} once, with its version on the next line. "
                f"Found {len(matches)} such calls."
            )
        match = matches[0]
        relative = Path(osp.relpath(checkout, self._path)).as_posix()
        local_source = f'{match["indent"]}source = "{relative}"\n'
        main_tf.write_text(
            content[: match.start()] + local_source + content[match.end() :],
            encoding="utf-8",
        )
        return match["version"]

    def terraform(
        self, *args: str, plugin_cache: Optional[Path] = None
    ) -> CompletedProcess:
        """
        Run Terraform in the copy with no AWS credentials or configuration available.

        :param args: Terraform's arguments, such as ``validate``.
        :param plugin_cache: A directory where Terraform keeps the providers it downloads, shared
            between examples, or ``None`` for none.
        :return: The finished command, with ``stdout`` and ``stderr`` as text.
        """
        env = {
            name: value
            for name, value in os.environ.items()
            if not name.startswith(("AWS_", "TF_"))
        }
        env.update(
            {
                "AWS_CONFIG_FILE": os.devnull,
                "AWS_SHARED_CREDENTIALS_FILE": os.devnull,
                "AWS_EC2_METADATA_DISABLED": "true",
                "TF_IN_AUTOMATION": "1",
            }
        )
        if plugin_cache is not None:
            env["TF_PLUGIN_CACHE_DIR"] = str(plugin_cache)
        return run(
            ["terraform", *args],
            cwd=self._path,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
