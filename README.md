# secret-guard

Checks every `git commit` for passwords, API keys and other secrets. If it finds one, it tells you which file and line is the problem, then stops the commit.

Needs Python 3.9+ and Git.

## Setup

Install it from this folder:

```
pip install .
```

Then, in each repo you want to protect (once per clone):

```
secret-guard install
```

Every commit in that repo is now checked. `secret-guard uninstall` turns it off. After updating secret-guard, run `secret-guard install` again.

## Where secrets belong

- `.env` holds the real values on your computer. It is always blocked from commits, so add it to `.gitignore`.
- `.env.example` lists the names without values, such as `API_KEY=`. This one is safe to commit.
- Your code reads values by name, such as `os.environ["API_KEY"]`.

## What it does

| Result | When |
|---|---|
| Blocks | Known key formats, sensitive variables with a real value (`API_KEY`, `EMAIL_PASS`, `ENCRYPTION_KEY`...), files such as `.env`, card numbers |
| Warns | Random-looking strings, and vague names (`MY_KEY`, `REDIS_AUTH`, `USER_PIN`) whose value contains a digit |

The commit message is checked too.

## Commands

| Command | What it does |
|---|---|
| `secret-guard install` | Check every commit in this repo |
| `secret-guard uninstall` | Stop checking |
| `secret-guard scan --staged` | Check what you are about to commit |
| `secret-guard scan --all` | Check every tracked file |
| `secret-guard scan --history` | Search every old commit |

## False alarms

Each finding has an `Allow:` line. Copy the text after it into `.secretguardignore` and say why it is safe. Entries without a reason are rejected:

```
hash: 0123456789abcdef | reason: fake password used in tests
path: tests/fixtures/* | reason: made-up data
rule: random-string | reason: too noisy in this repo
```

Only allow things that are not real secrets.

## Adding rules

For one repo, add a rule to its `.secretguard-rules` file:

```
[company-token]
description = Internal company token
regex = \bacme_[a-z0-9]{32}\b
action = block
```

Use `action = warn` to report without blocking. Keep expressions simple: nested repeats such as `(a+)+` can make a scan hang.

For every repo, edit `RULES` or `RISKY_FILES` in `secret_guard/patterns.py`.

## Limits

- `git commit --no-verify` skips the check. The workflow in `.github/workflows/` runs it again on GitHub, but only after the push.
- Git does not run this hook for merges that complete automatically.
- `scan --history` does not look at changes made only while resolving a merge.
- It does not read binary files, which includes UTF-16 text.
- No scanner finds everything. If a real secret was pushed, replace it; deleting it is not enough.

## Tests

```
pip install -e ".[dev]"
pytest
```
