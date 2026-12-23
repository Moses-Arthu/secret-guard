"""Builds the messages people see."""

import re
from typing import Dict, List, Tuple

from .allowlist import FILENAME
from .scanner import MESSAGE, Finding

BAR = "=" * 70

# How each language reads an environment variable.
ENV_LOOKUP = {
    "py": 'os.environ["{}"]',
    "js": "process.env.{}", "jsx": "process.env.{}", "mjs": "process.env.{}", "cjs": "process.env.{}",
    "ts": "process.env.{}", "tsx": "process.env.{}",
    "java": 'System.getenv("{}")', "kt": 'System.getenv("{}")', "kts": 'System.getenv("{}")',
    "scala": 'sys.env("{}")', "groovy": 'System.getenv("{}")', "gradle": 'System.getenv("{}")',
    "properties": "${{{}}}",
    "go": 'os.Getenv("{}")',
    "rb": 'ENV["{}"]',
    "php": "getenv('{}')",
    "cs": 'Environment.GetEnvironmentVariable("{}")',
    "rs": 'std::env::var("{}")',
}


# These do not read .env files unless a library is added.
NO_DOTENV = {"java", "kt", "kts", "scala", "groovy", "gradle", "properties"}


def _env_name(finding: Finding) -> str:
    """emailPass or smtp.email-pass -> EMAIL_PASS. Falls back to the rule's name."""
    name = finding.name or finding.rule
    if path_is_code(finding.path):
        name = name.rsplit(".", 1)[-1]  # self.password -> password
    name = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name)
    return re.sub(r"\W", "_", name).upper()


def path_is_code(path: str) -> bool:
    return not path.lower().endswith((".properties", ".yml", ".yaml"))


def _fix(finding: Finding, mode: str) -> str:
    path = finding.path
    if mode == "history":
        return "replace this secret with a new one. Deleting it now does not remove it from history"
    if path == MESSAGE:
        return "take the value out of the commit message"
    if finding.line is None:
        command = "git reset --" if mode == "staged" else "git rm --cached"
        return f'{command} "{path}"   then add it to .gitignore'
    if finding.rule == "private-key":
        return "move the key out of the repo and load it from there"
    if finding.rule == "card-number":
        return "remove the card number"
    name = _env_name(finding)
    extension = path.rsplit(".", 1)[-1].lower()
    lookup = ENV_LOOKUP.get(extension)
    if re.search(r"(?:^|/)application[\w.-]*\.ya?ml$", path):  # Spring
        extension, lookup = "properties", ENV_LOOKUP["properties"]
    if lookup and extension in NO_DOTENV:
        return f"use {lookup.format(name)} and set {name} as an environment variable"
    if lookup:
        return f"use {lookup.format(name)} and put the value in .env"
    return f"take the value out of this file and put it in .env as {name}"


def _describe(finding: Finding, mode: str) -> List[str]:
    if finding.line is None:
        problem = f"Problem: this file should not be committed, because {finding.reason}"
        allow = f"path: {finding.path}"
    else:
        shown = " = ".join(part for part in (finding.name, finding.preview) if part)
        problem = f"Line {finding.line}: {finding.reason}" + (f"  ->  {shown}" if shown else "")
        allow = f"hash: {finding.fingerprint}"
    lines = [problem]
    if finding.commit:
        lines.append(f"Commit:  {finding.commit}")
    return lines + [f"Fix:     {_fix(finding, mode)}", f"Allow:   {allow} | reason: <why this is safe>"]


def _by_file(findings: List[Finding], mode: str) -> List[str]:
    files: Dict[str, List[Finding]] = {}
    for finding in findings:
        files.setdefault(finding.path, []).append(finding)
    out = []
    for index, (path, items) in enumerate(files.items(), 1):
        out += ["", f"{index}. " + ("YOUR COMMIT MESSAGE" if path == MESSAGE else f"FILE: {path}")]
        for item in items:
            out += ["   " + line for line in _describe(item, mode)]
    return out


def _headline(blocking: List[Finding], mode: str) -> Tuple[str, str]:
    count = len({finding.path for finding in blocking})
    files = f"{count} file" + ("" if count == 1 else "s")
    if mode == "staged":
        return (
            "COMMIT BLOCKED: sensitive information found",
            f"You are trying to commit {files} that should not be committed as is:",
        )
    if mode == "message":
        return "COMMIT BLOCKED: sensitive information found", "Your commit message contains a secret:"
    if mode == "history":
        return "SENSITIVE INFORMATION FOUND IN OLD COMMITS", "Each one is listed where it first appeared:"
    return "SENSITIVE INFORMATION FOUND", f"{files} in this repo should not be there as is:"


ENDING = {
    "staged": [
        "Nothing was committed. Your changes are still there and still staged.",
        "Fix the files above, run 'git add' on them, then commit again.",
    ],
    "message": [
        "Nothing was committed. Your changes are still there and still staged.",
        "To edit the message and try again: git commit -e -F .git/COMMIT_EDITMSG",
    ],
    "all": ["Replace any real secret that was already pushed: treat it as leaked."],
    "history": ["Anyone who can read this repo can read these, even in files deleted since."],
}


def build_report(findings: List[Finding], mode: str) -> str:
    blocking = [finding for finding in findings if not finding.warn]
    warnings = [finding for finding in findings if finding.warn]
    out = [""]
    if blocking:
        title, intro = _headline(blocking, mode)
        out += [BAR, f"  {title}", BAR, "", intro, *_by_file(blocking, mode), ""]
    if warnings:
        note = "These did not block the commit" if mode in ("staged", "message") else "These may be harmless"
        out += ["-" * 70, f"WARNING: possible secrets. {note}, but please check:"]
        out += [*_by_file(warnings, mode), ""]
    out.append("-" * 70)
    if blocking:
        out += ENDING[mode]
    out.append(f"False alarm? Copy the text after 'Allow:' into {FILENAME} and fill in the reason.")
    return "\n".join(out + [BAR, ""])
