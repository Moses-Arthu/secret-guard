"""Everything that talks to Git."""

import re
import subprocess
from pathlib import Path
from typing import Dict, Iterable, Iterator, List, Tuple

Lines = List[Tuple[int, str]]

BINARY_CHECK_SIZE = 8192


class GitError(Exception):
    pass


def git(*args: str, cwd=None) -> bytes:
    try:
        result = subprocess.run(["git", *args], cwd=cwd, capture_output=True)
    except FileNotFoundError:
        raise GitError("Git is not installed or not on your PATH.") from None
    if result.returncode:
        raise GitError(result.stderr.decode("utf-8", "replace").strip() or f"git {args[0]} failed")
    return result.stdout


def repo_root() -> Path:
    return Path(git("rev-parse", "--show-toplevel").decode("utf-8", "surrogateescape").rstrip("\r\n"))


def _names(output: bytes) -> List[str]:
    return [n.decode("utf-8", "replace") for n in output.split(b"\0") if n]


_ESCAPES = {b"n": b"\n", b"t": b"\t", b"r": b"\r", b"a": b"\a", b"b": b"\b", b"f": b"\f", b"v": b"\v"}


def _header_path(raw: bytes) -> str:
    """Decode the path in a '+++ b/...' line, which Git quotes if it has odd characters."""
    raw = raw.rstrip(b"\t\r")
    if raw.startswith(b'"'):
        raw = re.sub(
            rb"\\([0-7]{3}|.)",
            lambda m: bytes([int(m[1], 8)]) if len(m[1]) == 3 else _ESCAPES.get(m[1], m[1]),
            raw[1:-1],
        )
    return raw[2:].decode("utf-8", "replace")  # drop "b/"


def is_binary(start: bytes) -> bool:
    """Decide from the content, as Git does by default. Never trust .gitattributes for this."""
    # UTF-16 text is full of zero bytes, but announces itself with one of these marks.
    return b"\0" in start[:BINARY_CHECK_SIZE] and not start.startswith((b"\xff\xfe", b"\xfe\xff"))


def decode(data: bytes) -> str:
    """Read text as UTF-8, or as UTF-16, which older Windows PowerShell writes.

    Dropping the zero bytes turns UTF-16 into plain letters. It also works on a single
    line taken from the middle of a file, where a real UTF-16 decoder would fail.
    """
    for mark in (b"\xff\xfe", b"\xfe\xff", b"\xef\xbb\xbf"):
        if data.startswith(mark):
            data = data[len(mark):]
    return data.replace(b"\0", b"").decode("utf-8", "replace")


def _blob_is_binary(root: Path, blob: str, path: str) -> bool:
    with subprocess.Popen(
        ["git", "cat-file", "blob", blob], cwd=root, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL
    ) as process:
        start = process.stdout.read(BINARY_CHECK_SIZE)
        process.kill()  # the start is enough, and the file may be huge
    if not start and (root / path).is_file():  # not staged yet, so Git has no copy
        with open(root / path, "rb") as file:
            start = file.read(BINARY_CHECK_SIZE)
    return is_binary(start)


def iter_diff(diff: Iterable[bytes], root: Path) -> Iterator[Tuple[str, str, int, str]]:
    """Yield (commit, path, line number, text) for each added line, skipping binary files.

    The commit is only set for `git log` output that marks commits with a NUL byte.
    """
    commit, path, number, old_left, new_left = "", "", 0, 0, 0
    blob, binary = "", None  # None means not checked yet
    for raw in diff:
        raw = raw.rstrip(b"\n")
        if old_left > 0 or new_left > 0:  # inside a hunk
            if raw.startswith(b"+"):
                if binary is None and b"\0" in raw:
                    binary = _blob_is_binary(root, blob, path)
                if not binary:
                    yield commit, path, number, decode(raw[1:])
                number, new_left = number + 1, new_left - 1
            elif raw.startswith(b"-"):
                old_left -= 1
            elif not raw.startswith(b"\\"):
                number, old_left, new_left = number + 1, old_left - 1, new_left - 1
        elif raw.startswith(b"\0"):
            commit = raw[1:].decode("ascii")
        elif raw.startswith(b"index "):
            blob, binary = raw.split()[1].partition(b"..")[2].decode("ascii"), None
        elif raw.startswith(b"+++ "):
            path = _header_path(raw[4:])
        else:
            hunk = re.match(rb"@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", raw)
            if hunk:
                old_left = int(hunk[1] or 1)
                number = int(hunk[2])
                new_left = int(hunk[3] or 1)


DIFF_OPTIONS = (
    "-U0", "--no-renames", "--diff-filter=ACMT", "--no-color", "--no-ext-diff", "--no-textconv",
    # Without --text, a .gitattributes line such as "*.py -diff" would hide changes from the scan.
    "--text", "--full-index", "--submodule=short", "--src-prefix=a/", "--dst-prefix=b/",
)


def changed_files(root: Path, staged: bool = True) -> Iterator[Tuple[str, Lines]]:
    """Yield each changed file with its added lines.

    With staged=True, these are the staged changes, as staged rather than as on disk.
    With staged=False, these are the changes to tracked files that are not staged yet.
    """
    diff = ("diff", "--cached") if staged else ("diff",)
    names = _names(git(*diff, "--name-only", "-z", "--no-renames", "--diff-filter=ACMT", cwd=root))
    added: Dict[str, Lines] = {}
    for _, path, number, text in iter_diff(git(*diff, *DIFF_OPTIONS, cwd=root).split(b"\n"), root):
        added.setdefault(path, []).append((number, text))
    for name in names:
        yield name, added.get(name, [])


def ignored_files(root: Path) -> List[str]:
    """Files kept out of Git by .gitignore. Skips folders that are ignored as a whole."""
    names = _names(git("ls-files", "-o", "-i", "--exclude-standard", "--directory", "-z", cwd=root))
    return [name for name in names if not name.endswith("/")]


def untracked_files(root: Path) -> List[str]:
    """New files that Git would pick up with `git add .`"""
    return _names(git("ls-files", "-o", "--exclude-standard", "-z", cwd=root))


def uncommitted(root: Path, path: str, staged_counts: bool) -> bool:
    """True if the file on disk differs from the last commit, is new, or is ignored by Git.

    With staged_counts=False, changes that are already staged are not reported.
    """
    status = git("status", "--porcelain", "--ignored", "--", path, cwd=root)
    return bool(status) and (staged_counts or status[1:2] != b" ")


def tracked_files(root: Path) -> Iterator[Tuple[str, Lines]]:
    """Yield every tracked file with all its lines. Binary files get no lines."""
    for name in _names(git("ls-files", "-z", cwd=root)):
        file = root / name
        if file.is_symlink() or not file.is_file():
            continue
        data = file.read_bytes()
        text = "" if is_binary(data) else decode(data)
        yield name, list(enumerate(text.split("\n"), 1))


_LOG = ("-c", "log.showRoot=true", "log", "--all", "--reverse", "--date=short")


def history_messages(root: Path) -> Iterator[Tuple[str, Lines]]:
    """Yield (commit, message lines) for every commit."""
    output = git(*_LOG, "--no-color", "--format=%x01%h, %ad%x02%B", cwd=root)
    for entry in output.decode("utf-8", "replace").split("\x01")[1:]:
        commit, _, message = entry.partition("\x02")
        yield commit, list(enumerate(message.split("\n"), 1))


def history_file_names(root: Path) -> Iterator[Tuple[str, str]]:
    """Yield (commit, path) for every file ever added."""
    commit = ""
    output = git(
        *_LOG, "--format=%x01%h, %ad", "--name-only", "-z", "--no-renames", "--diff-filter=A", cwd=root
    )
    for token in output.split(b"\0"):
        text = token.lstrip(b"\n").decode("utf-8", "replace")
        if text.startswith("\x01"):
            commit, _, text = text[1:].partition("\n")
        if text:
            yield commit, text


def history_lines(root: Path) -> Iterator[Tuple[str, str, int, str]]:
    """Yield (commit, path, line number, text) for every line ever added."""
    command = ["git", *_LOG, "--format=%x00%h, %ad", "-p", *DIFF_OPTIONS]
    # Read as a stream, because a full history can be larger than memory.
    with subprocess.Popen(command, cwd=root, stdout=subprocess.PIPE) as process:
        yield from iter_diff(process.stdout, root)
    if process.returncode:
        raise GitError("git log failed")
