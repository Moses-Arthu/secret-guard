"""Guards the GitHub workflow, which is the backup when someone skips the hook."""

from pathlib import Path

import pytest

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
