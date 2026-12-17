"""
Unit tests of ``make install-hooks``. They need no AWS.

The target installs a pre-commit and a commit-msg hook that run the tracked hooks/ scripts, and
leaves those scripts unchanged, also in a clone where
``.git/hooks/pre-commit`` is a symlink to ``hooks/pre-commit``.
"""

import os
from pathlib import Path
from shutil import copy2
from subprocess import run

import pytest

from tests.repository import REPO_ROOT

HOOKS = {
    "pre-commit": "#!/bin/sh\nexec bash hooks/pre-commit\n",
    "commit-msg": '#!/bin/sh\nexec bash hooks/commit-msg "$@"\n',
}


class Clone:
    """
    A Git repository with the Makefile and the tracked hooks of this one.
    """

    def __init__(self, root: Path):
        """
        :param root: An empty directory.
        """
        self.root = root
        run(["git", "init", "--quiet", str(root)], check=True)
        copy2(REPO_ROOT / "Makefile", root / "Makefile")
        (root / "hooks").mkdir()
        for name in HOOKS:
            copy2(REPO_ROOT / "hooks" / name, root / "hooks" / name)

    def tracked_hook(self, name: str) -> bytes:
        """
        :param name: ``pre-commit`` or ``commit-msg``.
        :return: The script in hooks/.
        """
        return (self.root / "hooks" / name).read_bytes()

    def installed_hook(self, name: str) -> Path:
        """
        :param name: ``pre-commit`` or ``commit-msg``.
        :return: The hook Git runs.
        """
        return self.root / ".git" / "hooks" / name

    def install_hooks(self) -> None:
        """
        Run ``make install-hooks``.
        """
        result = run(
            ["make", "install-hooks"],
            cwd=self.root,
            capture_output=True,
            text=True,
            check=False,
        )
        assert result.returncode == 0, result.stdout + result.stderr


def test_install_hooks_installs_both_hooks(tmp_path: Path) -> None:
    """A new clone gets both hooks, each running its script in hooks/."""
    clone = Clone(tmp_path)
    clone.install_hooks()
    for name, script in HOOKS.items():
        assert clone.installed_hook(name).read_text(encoding="utf-8") == script


def test_install_hooks_replaces_a_symlinked_hook(tmp_path: Path) -> None:
    """Hooks that are symlinks to hooks/ are replaced, and hooks/ stays as it was."""
    clone = Clone(tmp_path)
    tracked = {name: clone.tracked_hook(name) for name in HOOKS}
    for name in HOOKS:
        clone.installed_hook(name).unlink(missing_ok=True)
        try:
            os.symlink(f"../../hooks/{name}", clone.installed_hook(name))
        except OSError as error:
            pytest.skip(f"this system can't create a symlink: {error}")
    clone.install_hooks()
    for name, script in HOOKS.items():
        assert clone.tracked_hook(name) == tracked[name], f"hooks/{name} changed"
        assert not clone.installed_hook(name).is_symlink()
        assert clone.installed_hook(name).read_text(encoding="utf-8") == script
