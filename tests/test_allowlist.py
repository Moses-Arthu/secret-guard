import pytest

from secret_guard.allowlist import Allowlist, AllowlistError
from secret_guard.scanner import scan_lines

LINE = "password = " + '"hunter22"'


def find(path="tests/data/a.py"):
    return scan_lines(path, [(1, LINE)])[0]


def test_nothing_is_allowed_by_default():
    assert not Allowlist("# just a comment\n\n").allows(find())


def test_allow_by_path_rule_or_hash():
    finding = find()
    assert Allowlist("path: tests/data/* | reason: fake").allows(finding)
    assert Allowlist("rule: secret-variable | reason: fake").allows(finding)
    assert Allowlist(f"hash: {finding.fingerprint} | reason: fake").allows(finding)


def test_hash_only_covers_the_file_it_came_from():
    assert not Allowlist(f"hash: {find().fingerprint} | reason: fake").allows(find("src/main.py"))


def test_bad_line_is_reported():
    with pytest.raises(AllowlistError, match="line 2"):
        Allowlist("path: a | reason: fake\nnonsense")


@pytest.mark.parametrize("end", ["", " | reason:", " | reason: <why this is safe>"])
def test_a_reason_is_required(end):
    with pytest.raises(AllowlistError, match="why it is safe"):
        Allowlist("path: a" + end)
