"""Finds the real secrets in ignored files such as .env, so they can be spotted elsewhere.

The values are only held in memory during a scan. They are never saved, shown or sent.
"""

import re
from fnmatch import fnmatch
from pathlib import Path
from typing import List

from . import git_utils
from .patterns import CONFIG_FILES, SAFE_FILES, Rule
from .scanner import sure_variables, vague_variables

ENV_FILES = (".env", ".env.*", "*.env")
MAX_SIZE = 1_000_000


def _is(path: str, globs) -> bool:
    name = path.rsplit("/", 1)[-1].lower()
    return any(fnmatch(name, glob) for glob in globs) and not any(
        fnmatch(name, glob) for glob in SAFE_FILES
    )


def _is_distinctive(value: str) -> bool:
    # A value like "postgres" appears in ordinary code, so it would block everything.
    return len(value) >= 8 and (any(c.isdigit() for c in value) or " " in value)


def unprotected(root: Path) -> List[str]:
    """Env files that `git add .` would pick up."""
    return [path for path in git_utils.untracked_files(root) if _is(path, ENV_FILES)]


def load(root: Path) -> List[Rule]:
    """Return one rule for each real value found."""
    paths = [path for path in git_utils.ignored_files(root) if _is(path, CONFIG_FILES)]
    rules = {}
    for path in paths + unprotected(root):
        file = root / path
        if not file.is_file() or file.stat().st_size > MAX_SIZE:
            continue
        for line in file.read_text(encoding="utf-8", errors="replace").splitlines():
            for match in [*sure_variables(path, line), *vague_variables(path, line)]:
                value, name = match["secret"], match["name"]
                if _is_distinctive(value) and value not in rules:
                    rules[value] = Rule(
                        "local-secret", f"Real value of {name} from your {path}",
                        re.compile(re.escape(value)), name=name,
                    )
    return list(rules.values())
