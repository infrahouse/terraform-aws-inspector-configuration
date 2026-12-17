"""
Unit tests of the examples in examples/. They need no AWS credentials: each example is copied, made
to call this checkout instead of the registry module, and checked with ``terraform init
-backend=false`` and ``terraform validate``. ``terraform init`` downloads hashicorp/aws.
"""

from pathlib import Path

import pytest

from tests.repository import REPO_ROOT, ExampleRoot, Repository

EXAMPLES_DIR = REPO_ROOT / "examples"
# Empty without examples/, so that the test below fails instead of the collection.
EXAMPLES = (
    sorted(path.name for path in EXAMPLES_DIR.iterdir() if path.is_dir())
    if EXAMPLES_DIR.is_dir()
    else []
)


@pytest.fixture(scope="session")
def plugin_cache(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """
    :param tmp_path_factory: pytest's factory of temporary directories.
    :return: A directory the examples share for the providers ``terraform init`` downloads.
    """
    return tmp_path_factory.mktemp("terraform-plugin-cache")


def test_examples_are_basic_and_lambda_code() -> None:
    """The examples the documentation names are there."""
    assert EXAMPLES == ["basic", "lambda-code"]


@pytest.mark.parametrize("example", EXAMPLES)
def test_example_is_a_complete_root_module(example: str) -> None:
    """An example has the files a reader needs to apply it."""
    for name in ("main.tf", "variables.tf", "outputs.tf", "README.md"):
        assert (EXAMPLES_DIR / example / name).is_file(), f"examples/{example}/{name}"


@pytest.mark.parametrize("example", EXAMPLES)
def test_example_validates(example: str, tmp_path: Path, plugin_cache: Path) -> None:
    """An example pins the current version, and passes init and validate against this checkout."""
    root = ExampleRoot(EXAMPLES_DIR / example, tmp_path / example)
    pinned_version = root.point_at_checkout(REPO_ROOT)
    current_version = Repository(REPO_ROOT).current_version
    assert pinned_version == current_version, (
        f"examples/{example} pins version {pinned_version}, but the module is at "
        f"{current_version}. Add examples/{example}/main.tf to .bumpversion.cfg."
    )
    for args in (
        ("init", "-backend=false", "-input=false", "-no-color"),
        ("validate", "-no-color"),
    ):
        result = root.terraform(*args, plugin_cache=plugin_cache)
        assert result.returncode == 0, result.stdout + result.stderr


def test_example_without_registry_source_is_rejected(tmp_path: Path) -> None:
    """An example that doesn't call the registry module fails instead of being validated."""
    example = tmp_path / "example"
    example.mkdir()
    (example / "main.tf").write_text(
        'module "inspector" {\n  source = "../.."\n}\n', encoding="utf-8"
    )
    root = ExampleRoot(example, tmp_path / "copy")
    with pytest.raises(ValueError, match="Found 0 such calls"):
        root.point_at_checkout(REPO_ROOT)
