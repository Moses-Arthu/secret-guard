"""Reads .secretguardignore, the list of findings you have decided are fine."""

from fnmatch import fnmatch
from pathlib import Path

from .scanner import Finding

FILENAME = ".secretguardignore"


class AllowlistError(Exception):
    pass


class Allowlist:
    def __init__(self, text: str = ""):
        self.entries = {"path": [], "rule": [], "hash": []}
        for number, raw in enumerate(text.splitlines(), 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            entry, _, reason = line.partition("| reason:")
            kind, _, value = entry.partition(":")
            kind, value = kind.strip(), value.strip()
            if kind not in self.entries or not value:
                raise AllowlistError(
                    f"{FILENAME} line {number} is not valid. "
                    "Each line must start with 'path:', 'rule:' or 'hash:'."
                )
            # "<" catches the template text being pasted without filling it in.
            if not reason.strip() or reason.strip().startswith("<"):
                raise AllowlistError(
                    f"{FILENAME} line {number} does not say why it is safe. "
                    f"Write it like this: {kind}: {value} | reason: fake password used in tests"
                )
            self.entries[kind].append(value)

    @classmethod
    def load(cls, root: Path) -> "Allowlist":
        file = root / FILENAME
        return cls(file.read_text(encoding="utf-8") if file.is_file() else "")

    def allows(self, finding: Finding) -> bool:
        return (
            finding.rule in self.entries["rule"]
            or (finding.fingerprint and finding.fingerprint in self.entries["hash"])
            or any(fnmatch(finding.path, glob) for glob in self.entries["path"])
        )
