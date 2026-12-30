"""Command line entry point. Exit codes: 0 fine, 1 secrets found, 2 could not check."""

import argparse
import os
import re
import subprocess
import sys
from dataclasses import replace
from itertools import chain
from pathlib import Path
from typing import Iterator, List

from . import __version__, allowlist, custom_rules, git_utils, installer, local_secrets
from .patterns import RULES
from .report import build_report
from .scanner import MESSAGE, Finding, scan_file, scan_filename, scan_lines

SETTINGS_FILES = (allowlist.FILENAME, custom_rules.FILENAME)


def _message_lines(file: str):
    text = Path(file).read_text(encoding="utf-8", errors="replace")
    # `git commit -v` adds the whole diff below this line; it is not part of the message.
    text = re.split(r"(?m)^. -+ >8 -+$", text)[0]
    return list(enumerate(text.split("\n"), 1))


def _search_history(root: Path, rules) -> Iterator[Finding]:
    for commit, path in git_utils.history_file_names(root):
        finding = scan_filename(path)
        if finding:
            yield replace(finding, commit=commit)
    for commit, path, number, text in git_utils.history_lines(root):
        if scan_filename(path):
            continue  # already reported as a whole file
        for finding in scan_lines(path, [(number, text)], rules):
            yield replace(finding, commit=commit)
    for commit, lines in git_utils.history_messages(root):
        for finding in scan_lines(MESSAGE, lines, rules):
            yield replace(finding, commit=commit)


def _find(root: Path, mode: str, message_file: str, rules, unstaged: bool) -> List[Finding]:
    if mode == "message":
        return scan_lines(MESSAGE, _message_lines(message_file), rules)
    if mode == "history":
        first = {}  # report each secret once, where it first appeared
        for finding in _search_history(root, rules):
            first.setdefault((finding.path, finding.rule, finding.fingerprint), finding)
        return list(first.values())

    findings = []
    files = git_utils.changed_files(root) if mode == "staged" else git_utils.tracked_files(root)
    if unstaged:
        files = chain(files, git_utils.changed_files(root, staged=False))
    for path, lines in files:
        if mode == "staged" and path in SETTINGS_FILES:
            print(f"secret-guard: NOTICE: this commit changes {path}, which controls what gets "
                  "checked. Make sure that is intended.", file=sys.stderr)
        findings += scan_file(path, lines, rules)
    return list(dict.fromkeys(findings))  # a file can be both staged and changed again


def scan(mode: str, message_file: str = "", unstaged: bool = False) -> int:
    root = git_utils.repo_root()
    allowed = allowlist.Allowlist.load(root)
    # Local secrets come first, because they give the most useful explanation.
    rules = local_secrets.load(root) + RULES + custom_rules.load(root)
    if mode == "staged":
        for path in local_secrets.unprotected(root):
            print(f"secret-guard: NOTICE: {path} is not in .gitignore. Add it, so it cannot be "
                  "committed by accident.", file=sys.stderr)
    found = _find(root, mode, message_file, rules, unstaged)
    findings = [finding for finding in found if not allowed.allows(finding)]
    hidden = len(found) - len(findings)
    if hidden:
        print(f"secret-guard: NOTICE: {hidden} finding{' was' if hidden == 1 else 's were'} allowed "
              f"by {allowlist.FILENAME}.", file=sys.stderr)
    # In a commit, staged changes to this file already get their own notice.
    if mode != "message" and git_utils.uncommitted(
        root, allowlist.FILENAME, staged_counts=mode != "staged"
    ):
        print(f"secret-guard: NOTICE: {allowlist.FILENAME} has uncommitted changes, so other people "
              "cannot see everything it allows here.", file=sys.stderr)
    if findings:
        print(build_report(findings, mode), file=sys.stderr)
    elif mode != "message":  # the file check has already said so
        print(f"secret-guard: no {'other ' if hidden else ''}secrets found.", file=sys.stderr)
    return 1 if any(not finding.warn for finding in findings) else 0


# With only these options, `git commit` takes exactly what is staged.
_STAGED_ONLY = re.compile(r"-m.+|--message=.*|--amend|--no-edit|-[qvs]+|--quiet|--verbose|--signoff")


def takes_unstaged(arguments: List[str]) -> bool:
    """True if this `git commit` might include changes that are not staged, as -a does.

    Anything unknown counts as yes, so a new Git option cannot open a gap.
    """
    remaining = iter(arguments)
    for argument in remaining:
        if argument in ("-m", "--message"):
            next(remaining, None)  # the message itself
        elif not _STAGED_ONLY.fullmatch(argument):
            return True
    return False


def commit(arguments: List[str]) -> int:
    """Check first, then run a normal `git commit`, so any other hooks still run."""
    result = scan("staged", unstaged=takes_unstaged(arguments))
    if result:
        return result
    # Git runs aliases from the top folder and puts the starting folder in GIT_PREFIX.
    return subprocess.run(["git", "commit", *arguments], cwd=os.environ.get("GIT_PREFIX") or None).returncode


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="secret-guard", description="Stops secrets from being committed to Git."
    )
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("install", help="check every commit in this repo from now on")
    commands.add_parser("uninstall", help="stop checking commits in this repo")
    commands.add_parser(
        "commit", add_help=False, help="check, then run git commit (for computers with shared hooks)"
    )
    scan_parser = commands.add_parser("scan", help="check for secrets now")
    target = scan_parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--staged", action="store_true", help="what you are about to commit")
    target.add_argument("--all", action="store_true", help="every tracked file")
    target.add_argument("--history", action="store_true", help="every old commit")
    target.add_argument("--message", metavar="FILE", help="a commit message (used by the hook)")
    argv = sys.argv[1:] if argv is None else argv
    committing = argv[:1] == ["commit"]  # everything after it belongs to Git
    args = parser.parse_args(argv[:1] if committing else argv)

    mode = "staged" if committing else ""
    if args.command == "scan":
        mode = next(m for m in ("staged", "all", "history", "message") if getattr(args, m))
    try:
        if committing:
            return commit(argv[1:])
        if mode:
            return scan(mode, args.message)
        print(installer.install() if args.command == "install" else installer.uninstall())
        return 0
    except (
        git_utils.GitError, allowlist.AllowlistError, custom_rules.RulesError,
        installer.InstallError, OSError,
    ) as error:
        if mode in ("staged", "message"):
            print("COMMIT BLOCKED: secret-guard could not check this commit.", file=sys.stderr)
        print(f"secret-guard: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
