"""
Unit tests of the architecture diagram, ``docs/assets/architecture.svg``, which
``docs/assets/architecture.py`` draws. They need no AWS.

The committed SVG is what the script draws. It names every input of the module, with its default, and
every scan type the module can enable.
"""

import sys
from pathlib import Path
from shutil import copy2
from subprocess import CompletedProcess, run
from typing import Dict, List

from tests.repository import REPO_ROOT, ArchitectureDiagram, TerraformModule

ASSETS = REPO_ROOT / "docs" / "assets"
DIAGRAM = ArchitectureDiagram(ASSETS / "architecture.svg")
MODULE = TerraformModule(REPO_ROOT)


class DiagramCheck:
    """
    ``architecture.py --check``, run as a reader runs it, and the defaults the diagram shows.
    """

    @staticmethod
    def run(directory: Path) -> CompletedProcess:
        """
        Run ``architecture.py --check`` in a directory.

        :param directory: Where the script and the SVG it checks are.
        :return: The finished command, with ``stdout`` and ``stderr`` as text.
        """
        return run(
            [sys.executable, str(directory / "architecture.py"), "--check"],
            capture_output=True,
            text=True,
            check=False,
        )

    @staticmethod
    def wrong_defaults(defaults: Dict[str, bool]) -> List[str]:
        """
        Compare the default the diagram shows next to each input with the module's.

        :param defaults: The module's default of each input.
        :return: The inputs whose name isn't followed by ``on by default`` or ``off by default``, as
            the module's default is.
        """
        text = DIAGRAM.text
        shown = dict(zip(text, text[1:]))
        return [
            name
            for name, enabled in defaults.items()
            if shown.get(name) != ("on by default" if enabled else "off by default")
        ]


def test_committed_diagram_is_what_the_script_draws() -> None:
    """``architecture.py --check`` passes on the committed SVG."""
    result = DiagramCheck.run(ASSETS)
    assert result.returncode == 0, result.stdout + result.stderr


def test_check_fails_on_a_changed_diagram(tmp_path: Path) -> None:
    """``--check`` exits with 1 when the SVG isn't what the script draws."""
    copy2(ASSETS / "architecture.py", tmp_path / "architecture.py")
    svg = (ASSETS / "architecture.svg").read_text(encoding="utf-8")
    changed = svg.replace("Amazon Inspector", "Inspector")
    assert changed != svg
    (tmp_path / "architecture.svg").write_text(changed, encoding="utf-8", newline="\n")
    result = DiagramCheck.run(tmp_path)
    assert result.returncode == 1, result.stdout + result.stderr
    assert "out of date" in result.stdout


def test_check_fails_without_a_diagram(tmp_path: Path) -> None:
    """``--check`` exits with 1 when there is no SVG."""
    copy2(ASSETS / "architecture.py", tmp_path / "architecture.py")
    assert DiagramCheck.run(tmp_path).returncode == 1


def test_module_has_the_inputs_and_scan_types_the_diagram_draws() -> None:
    """The names below are what the module has today: a change to them must reach the diagram."""
    assert MODULE.defaults == {
        "enable_ec2_scanning": True,
        "enable_ecr_scanning": True,
        "enable_lambda_code_scanning": False,
        "enable_lambda_scanning": True,
    }
    assert MODULE.scan_types == {
        "EC2": "enable_ec2_scanning",
        "ECR": "enable_ecr_scanning",
        "LAMBDA": "enable_lambda_scanning",
        "LAMBDA_CODE": "enable_lambda_code_scanning",
    }


def test_diagram_names_every_input_and_its_default() -> None:
    """Each input of ``variables.tf`` is in the diagram, followed by its default."""
    assert DIAGRAM.missing(list(MODULE.defaults)) == []
    assert DiagramCheck.wrong_defaults(MODULE.defaults) == []


def test_diagram_names_every_scan_type() -> None:
    """Each scan type the module can enable is in the diagram."""
    assert DIAGRAM.missing(list(MODULE.scan_types)) == []


def test_changed_default_is_reported(tmp_path: Path) -> None:
    """A default changed in ``variables.tf`` and not in the diagram is reported."""
    variables = (REPO_ROOT / "variables.tf").read_text(encoding="utf-8")
    start = variables.index('variable "enable_lambda_code_scanning"')
    (tmp_path / "variables.tf").write_text(
        variables[:start]
        + variables[start:].replace("default     = false", "default     = true", 1),
        encoding="utf-8",
    )
    assert DiagramCheck.wrong_defaults(TerraformModule(tmp_path).defaults) == [
        "enable_lambda_code_scanning"
    ]


def test_new_input_missing_from_the_diagram_is_reported(tmp_path: Path) -> None:
    """An input added to ``variables.tf`` and not drawn is reported."""
    (tmp_path / "variables.tf").write_text(
        (REPO_ROOT / "variables.tf").read_text(encoding="utf-8")
        + '\nvariable "enable_code_security" {\n  type    = bool\n  default = false\n}\n',
        encoding="utf-8",
    )
    inputs = list(TerraformModule(tmp_path).defaults)
    assert DIAGRAM.missing(inputs) == ["enable_code_security"]


def test_new_scan_type_missing_from_the_diagram_is_reported(tmp_path: Path) -> None:
    """A scan type added to ``locals.tf`` and not drawn is reported."""
    locals_tf = (REPO_ROOT / "locals.tf").read_text(encoding="utf-8")
    last = "LAMBDA_CODE = var.enable_lambda_code_scanning\n"
    assert last in locals_tf
    (tmp_path / "locals.tf").write_text(
        locals_tf.replace(
            last, last + "    CODE_REPOSITORY = var.enable_code_security\n"
        ),
        encoding="utf-8",
    )
    scan_types = list(TerraformModule(tmp_path).scan_types)
    assert "CODE_REPOSITORY" in scan_types
    assert DIAGRAM.missing(scan_types) == ["CODE_REPOSITORY"]
