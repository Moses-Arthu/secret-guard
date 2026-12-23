"""Adds or removes the Git hooks in the current repo."""

import shlex
import sys
from pathlib import Path
from typing import Dict

from .git_utils import GitError, git, repo_root

MARKER = "# Installed by secret-guard"

# Hook name -> arguments. pre-commit checks files; commit-msg checks the message.
HOOKS = {
    "pre-commit": "scan --staged",
    "commit-msg": 'scan --message "$1"',
}

# sys.path is cleaned so that files in the repo being scanned are never imported.
SCRIPT = """#!/bin/sh
{marker}
PYTHON={python}
if [ ! -x "$PYTHON" ]; then
    echo "COMMIT BLOCKED: secret-guard could not run, so this commit was not checked." >&2
    echo "Python is missing at: $PYTHON" >&2
    echo "Reinstall secret-guard, then run: secret-guard install" >&2
    exit 1
fi
exec "$PYTHON" -c 'import sys; sys.path = [p for p in sys.path if p]; from secret_guard.cli import main; sys.exit(main())' {arguments}
"""


class InstallError(Exception):
    pass


def _line(name: str) -> str:
    return f"  {name}:  secret-guard {HOOKS[name]} || exit 1"


def _hook_paths() -> Dict[str, Path]:
    root = repo_root()
    try:
        custom = git("config", "core.hooksPath", cwd=root).strip()
    except GitError:
        custom = b""  # not set
    if custom:
        # That folder may be shared between repos or managed by another tool.
        raise InstallError(
            f"This repo uses a custom hooks folder ({custom.decode('utf-8', 'replace')}).\n"
            "Add these lines to the hook files there:\n" + "\n".join(map(_line, HOOKS))
        )
    paths = {}
    for name in HOOKS:
        raw = git("rev-parse", "--git-path", f"hooks/{name}", cwd=root)
        paths[name] = root / raw.decode("utf-8", "surrogateescape").rstrip("\r\n")
    return paths


def _is_ours(hook: Path) -> bool:
    return MARKER in hook.read_text(encoding="utf-8", errors="replace")


def install() -> str:
    paths = _hook_paths()
    taken = [name for name, hook in paths.items() if hook.exists() and not _is_ours(hook)]
    if taken:
        raise InstallError(
            "This repo already has its own hooks, so nothing was changed.\n"
            "Add these lines to them, in .git/hooks:\n" + "\n".join(map(_line, HOOKS))
        )
    python = shlex.quote(Path(sys.executable).as_posix())
    for name, hook in paths.items():
        hook.parent.mkdir(parents=True, exist_ok=True)
        with open(hook, "w", encoding="utf-8", newline="\n") as file:
            file.write(SCRIPT.format(marker=MARKER, python=python, arguments=HOOKS[name]))
        hook.chmod(0o755)
    return "secret-guard is on. Every commit in this repo will now be checked."


def uninstall() -> str:
    ours = [hook for hook in _hook_paths().values() if hook.exists() and _is_ours(hook)]
    if not ours:
        return "secret-guard is not installed in this repo. Nothing was changed."
    for hook in ours:
        hook.unlink()
    return "secret-guard is off. Commits in this repo are no longer checked."
