"""
Unit tests of how README.md, docs/ and examples/ call the module, and of what a release rewrites.
They need no AWS.

Every call of the module a reader can copy uses the registry source the coding standard requires,
with the current version on the next line, and ``.bumpversion.cfg`` lists every file that shows the
version, so that a release rewrites them all.
"""

from pathlib import Path
from shutil import copy2, copytree, ignore_patterns
from typing import Callable, Dict

import pytest

from tests.repository import REGISTRY_SOURCE, REPO_ROOT, Repository


class RepositoryCopy:
    """
    A copy of the files ``Repository`` reads, to break one of them.
    """

    @staticmethod
    def make(destination: Path) -> Repository:
        """
        Copy README.md, docs/, examples/, the module's ``*.tf`` files and ``.bumpversion.cfg``.

        :param destination: An empty directory.
        :return: The copy.
        """
        for name in ["README.md", ".bumpversion.cfg"] + [
            path.name for path in REPO_ROOT.glob("*.tf")
        ]:
            copy2(REPO_ROOT / name, destination / name)
        for directory in ("docs", "examples"):
            copytree(
                REPO_ROOT / directory,
                destination / directory,
                ignore=ignore_patterns(
                    ".terraform", ".terraform.lock.hcl", "terraform.tfstate*"
                ),
            )
        return Repository(destination)

    @staticmethod
    def replace(path: Path, old: str, new: str, count: int = 1) -> None:
        """
        Replace text in a file of the copy.

        :param path: The file.
        :param old: Text the file must hold.
        :param new: What to put in its place.
        :param count: How many occurrences to replace.
        """
        text = path.read_text(encoding="utf-8")
        assert old in text, f"{path} doesn't hold {old!r}"
        path.write_text(text.replace(old, new, count), encoding="utf-8")


REPOSITORY = Repository(REPO_ROOT)
CURRENT = REPOSITORY.current_version
REGISTRY_LINE = f'source  = "{REGISTRY_SOURCE}"'
VERSION_LINE = f'version = "{CURRENT}"'


def test_readme_docs_and_examples_call_the_module() -> None:
    """The files a reader copies from show calls of the module: README, docs and both examples."""
    paths = {call.path for call in REPOSITORY.module_calls()}
    for path in (
        "README.md",
        "docs/index.md",
        "examples/basic/main.tf",
        "examples/lambda-code/main.tf",
    ):
        assert path in paths, f"{path} shows no call of the module"


def test_module_calls_use_the_registry_source_and_current_version() -> None:
    """Every call in README.md, docs/ and examples/ is the registry's, at the current version."""
    assert REPOSITORY.wrong_module_calls() == []


def test_files_showing_the_version_are_in_bumpversion() -> None:
    """A release rewrites every file that shows the version."""
    assert REPOSITORY.unlisted_version_files() == []


def test_bumpversion_files_hold_their_search_strings() -> None:
    """A release finds its search string in every file it lists, and every mention of the version."""
    assert REPOSITORY.missing_search_strings() == []


# Each breaks one file of a copy of the repository: (what it breaks, the problem it must report).
BREAKAGES: Dict[str, Callable[[Path], None]] = {
    "README: the public registry's source": lambda root: RepositoryCopy.replace(
        root / "README.md",
        REGISTRY_LINE,
        'source  = "infrahouse/inspector-configuration/aws"',
    ),
    "README: the public registry's source, then a # comment": lambda root: RepositoryCopy.replace(
        root / "README.md",
        REGISTRY_LINE,
        'source  = "infrahouse/inspector-configuration/aws" # public',
    ),
    "docs: a git source, then a // comment": lambda root: RepositoryCopy.replace(
        root / "docs" / "index.md",
        REGISTRY_LINE,
        'source  = "git::https://github.com/infrahouse/terraform-aws-inspector-configuration" // git',
    ),
    "docs: a git source": lambda root: RepositoryCopy.replace(
        root / "docs" / "index.md",
        REGISTRY_LINE,
        'source  = "git::https://github.com/infrahouse/terraform-aws-inspector-configuration"',
    ),
    "example: the checkout as the source": lambda root: RepositoryCopy.replace(
        root / "examples" / "basic" / "main.tf",
        REGISTRY_LINE,
        'source  = "../.."',
    ),
    "example: another version": lambda root: RepositoryCopy.replace(
        root / "examples" / "lambda-code" / "main.tf",
        VERSION_LINE,
        'version = "0.2.1"',
    ),
    "README: no version": lambda root: RepositoryCopy.replace(
        root / "README.md", VERSION_LINE + "\n", ""
    ),
}


@pytest.mark.parametrize("breakage", BREAKAGES.keys())
def test_wrong_module_call_is_reported(breakage: str, tmp_path: Path) -> None:
    """A call with another source, another version or none is reported."""
    copy = RepositoryCopy.make(tmp_path)
    assert copy.wrong_module_calls() == []
    BREAKAGES[breakage](tmp_path)
    assert copy.wrong_module_calls() != []


def test_call_of_another_module_is_not_reported(tmp_path: Path) -> None:
    """A source that names another module, or a provider, isn't a call of this module."""
    copy = RepositoryCopy.make(tmp_path)
    (tmp_path / "docs" / "other.md").write_text(
        "```hcl\n"
        'module "network" {\n'
        '  source  = "registry.infrahouse.com/infrahouse/service-network/aws"\n'
        '  version = "3.2.1"\n'
        "}\n"
        "```\n",
        encoding="utf-8",
    )
    assert copy.wrong_module_calls() == []


def test_file_dropped_from_bumpversion_is_reported(tmp_path: Path) -> None:
    """A file that shows the version but isn't in .bumpversion.cfg is reported."""
    copy = RepositoryCopy.make(tmp_path)
    RepositoryCopy.replace(
        tmp_path / ".bumpversion.cfg",
        "[bumpversion:file:examples/basic/main.tf]",
        "[unlisted:examples/basic/main.tf]",
    )
    assert copy.unlisted_version_files() == ["examples/basic/main.tf"]


def test_file_without_its_search_string_is_reported(tmp_path: Path) -> None:
    """A file in .bumpversion.cfg that lacks its search string, or is missing, is reported."""
    copy = RepositoryCopy.make(tmp_path)
    RepositoryCopy.replace(
        tmp_path / ".bumpversion.cfg",
        "[bumpversion:file:docs/index.md]\n" 'search = version = "{current_version}"',
        "[bumpversion:file:docs/index.md]\n"
        'search = version_pin = "{current_version}"',
    )
    (tmp_path / "examples" / "lambda-code" / "main.tf").unlink()
    problems = copy.missing_search_strings()
    assert len(problems) == 2, problems
    assert problems[0].startswith("docs/index.md: lacks its search string"), problems
    assert problems[1].startswith("examples/lambda-code/main.tf: listed"), problems


def test_mention_the_search_string_misses_is_reported(tmp_path: Path) -> None:
    """A mention of the version that the search string doesn't match would survive a release."""
    copy = RepositoryCopy.make(tmp_path)
    readme = tmp_path / "README.md"
    readme.write_text(
        readme.read_text(encoding="utf-8")
        + f'\n```hcl\nmodule_version  =  "{CURRENT}"\n```\n',
        encoding="utf-8",
    )
    problems = copy.missing_search_strings()
    assert len(problems) == 1, problems
    assert problems[0].startswith("README.md: shows the version"), problems
