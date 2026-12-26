"""Reads .secretguard-rules, where a repo can add its own regular expressions."""

import configparser
import re
from pathlib import Path
from typing import List

from .patterns import RULES, Rule

FILENAME = ".secretguard-rules"
BUILT_IN = {rule.id for rule in RULES} | {
    "secret-variable", "possible-secret", "possible-password", "random-string", "risky-file", "local-secret",
}


class RulesError(Exception):
    pass


def parse(text: str) -> List[Rule]:
    parser = configparser.ConfigParser(interpolation=None, delimiters=("=",), default_section="")
    try:
        parser.read_string(text, source=FILENAME)
    except configparser.Error as error:
        raise RulesError(f"{FILENAME} could not be read: {error}") from None

    rules = []
    for name in parser.sections():
        options = dict(parser[name])
        where = f"{FILENAME}, rule [{name}]"
        if name in BUILT_IN:
            raise RulesError(f"{where}: that name is already used by a built-in rule.")
        unknown = set(options) - {"description", "regex", "action"}
        if unknown:
            raise RulesError(f"{where}: unknown setting '{sorted(unknown)[0]}'.")
        if not options.get("description") or not options.get("regex"):
            raise RulesError(f"{where}: needs both a description and a regex.")
        action = options.get("action", "block")
        if action not in ("block", "warn"):
            raise RulesError(f"{where}: action must be 'block' or 'warn'.")
        try:
            regex = re.compile(options["regex"])
        except re.error as error:
            raise RulesError(f"{where}: the regex is not valid ({error}).") from None
        if regex.search(""):
            raise RulesError(f"{where}: the regex matches empty text, so it would match every line.")
        rules.append(Rule(name, options["description"], regex, warn=action == "warn"))
    return rules


def load(root: Path) -> List[Rule]:
    file = root / FILENAME
    return parse(file.read_text(encoding="utf-8")) if file.is_file() else []
