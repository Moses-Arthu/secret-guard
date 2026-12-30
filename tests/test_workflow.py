"""Guards the GitHub workflow, which is the backup when someone skips the hook."""

from pathlib import Path

import pytest

from secret_guard import __version__

WORKFLOW = Path(__file__).parent.parent / ".github" / "workflows" / "secret-scan.yml"


@pytest.mark.parametrize(
    "line",
    [
        "fetch-depth: 0",
        '- run: pip install ".[dev]"',
        "- run: secret-guard scan --all",
        "- run: secret-guard scan --history",
        "- run: pytest",
    ],
)
def test_workflow_checks_everything(line):
    lines = [text.strip() for text in WORKFLOW.read_text(encoding="utf-8").splitlines()]
    assert line in lines


def test_versions_match():
    """pip only updates people when pyproject.toml changes, and --version prints the other one."""
    project = (WORKFLOW.parents[2] / "pyproject.toml").read_text(encoding="utf-8")
    assert f'version = "{__version__}"' in project
