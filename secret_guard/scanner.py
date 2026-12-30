"""Checks file names and lines of text. Knows nothing about Git."""

import hashlib
from dataclasses import dataclass
from fnmatch import fnmatch
from typing import Iterable, List, Optional, Sequence, Tuple

from . import entropy, patterns

MESSAGE = "COMMIT_MESSAGE"  # stands in for a file name when checking commit messages


@dataclass(frozen=True)
class Finding:
    path: str
    rule: str
    reason: str
    line: Optional[int] = None  # None means the file itself is the problem
    name: str = ""  # variable name, when there is one
    preview: str = ""  # masked; the full secret is never kept
    fingerprint: str = ""
    warn: bool = False  # True reports it without blocking
    commit: str = ""  # only set when searching old commits


def mask(secret: str) -> str:
    # Showing 4 characters of a short password would give away too much of it.
    return secret[:4] + "****" if len(secret) >= 16 else "****"


def _preview(rule: str, name: str, secret: str) -> str:
    if rule == "private-key":
        return ""
    # The name already identifies it, so show none of the value.
    return "****" if name else mask(secret)


def _matches(path: str, globs: Iterable[str]) -> bool:
    filename = path.rsplit("/", 1)[-1].lower()
    return any(fnmatch(filename, glob) for glob in globs)


def scan_filename(path: str) -> Optional[Finding]:
    if _matches(path, patterns.SAFE_FILES):
        return None
    for glob, reason in patterns.RISKY_FILES.items():
        if _matches(path, [glob]):
            return Finding(path, "risky-file", reason)
    return None


def _variables(path: str, line: str, quoted, unquoted):
    matches = [match for pattern in quoted for match in pattern.finditer(line)]
    if path == MESSAGE:
        # In prose, "password: improved" is normal, so ask for a digit.
        matches += [m for m in unquoted.finditer(line) if _has_digit(m["secret"])]
    elif _matches(path, patterns.CONFIG_FILES):
        matches += unquoted.finditer(line)
    for match in matches:
        if not patterns.HARMLESS_NAME.search(match["name"]) and patterns.is_real_value(match["secret"]):
            yield match


def sure_variables(path: str, line: str):
    quoted = [patterns.SURE_QUOTED, *patterns.SURE_ANYWHERE]
    return _variables(path, line, quoted, patterns.SURE_UNQUOTED)


def vague_variables(path: str, line: str):
    matches = _variables(path, line, [patterns.VAGUE_QUOTED], patterns.VAGUE_UNQUOTED)
    return (match for match in matches if _has_digit(match["secret"]))


def short_passwords(path: str, line: str):
    """Yield (warn, match) for passwords too short for the other checks."""
    matches = [match for pattern in patterns.SHORT_ANYWHERE for match in pattern.finditer(line)]
    if _matches(path, patterns.CONFIG_FILES):
        matches += patterns.SHORT_UNQUOTED.finditer(line)
    for match in matches:
        if not patterns.NOT_A_PASSWORD.fullmatch(match["secret"]):
            yield bool(patterns.SAMPLE_WORD.fullmatch(match["secret"])), match


def possible_passwords(path: str, line: str):
    """Yield (description, match) for values that might be passwords."""
    for match in patterns.SPACED_PASSWORD.finditer(line):
        if patterns.is_spaced_password(match["secret"]):
            yield "Possible password with spaces", match
    if _matches(path, patterns.TEXT_FILES):
        match = patterns.TEXT_PASSWORD.search(line)
        if (
            match
            and not patterns.HARMLESS_NAME.search(match["name"])
            and patterns.is_text_password(match["name"], match["sign"], match["secret"])
        ):
            yield "Possible password in a text file", match


def _has_digit(text: str) -> bool:
    return any(c.isdigit() for c in text)


def _candidates(path: str, line: str, rules: Sequence[patterns.Rule]):
    """Yield (rule id, description, variable name, warn, match), most specific first."""
    generated = _matches(path, entropy.SKIP_FILES)
    for rule in rules:
        if rule.id == "card-number" and generated:
            continue
        for match in rule.regex.finditer(line):
            if rule.check is None or rule.check(match[_group(match)]):
                yield rule.id, rule.description, rule.name, rule.warn, match

    for match in sure_variables(path, line):
        yield "secret-variable", "Sensitive variable with a hardcoded value", match["name"], False, match
    for match in vague_variables(path, line):
        yield "possible-secret", "Variable that may hold a secret", match["name"], True, match

    for warn, match in short_passwords(path, line):
        if warn:
            yield "possible-password", "Password that looks like an example", match["name"], True, match
        else:
            yield "secret-variable", "Sensitive variable with a hardcoded value", match["name"], False, match
    for reason, match in possible_passwords(path, line):
        yield "possible-password", reason, match["name"], True, match

    if not generated:
        for match in entropy.find_random_strings(line):
            yield "random-string", "Random-looking string, possibly a key", "", True, match


def _group(match):
    return "secret" if "secret" in match.re.groupindex else 0


def scan_lines(
    path: str, lines: Iterable[Tuple[int, str]], rules: Sequence[patterns.Rule] = patterns.RULES
) -> List[Finding]:
    findings = []
    for number, line in lines:
        seen = []  # so one secret is reported once, by its most specific rule
        for rule, reason, name, warn, match in _candidates(path, line, rules):
            group = _group(match)
            start, end = match.span(group)
            if any(start < e and s < end for s, e in seen):
                continue
            seen.append((start, end))
            secret = match[group]
            digest = hashlib.sha256(f"{rule}\0{path}\0{secret}".encode("utf-8", "replace"))
            findings.append(
                Finding(
                    path, rule, reason, number, name,
                    _preview(rule, name, secret),
                    digest.hexdigest()[:16], warn,
                )
            )
    return findings


def scan_file(
    path: str, lines: Iterable[Tuple[int, str]], rules: Sequence[patterns.Rule] = patterns.RULES
) -> List[Finding]:
    # If the whole file must stay out, listing its lines too would only add noise.
    risky = scan_filename(path)
    return [risky] if risky else scan_lines(path, lines, rules)
