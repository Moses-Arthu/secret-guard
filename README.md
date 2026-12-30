# secret-guard

secret-guard stops passwords, API keys and other sensitive information from being committed to Git by mistake.

It runs automatically on every `git commit`. If it finds a secret, it blocks the commit and tells you which file and line caused it, and how to fix it. The check runs on your own computer, so the secret is caught before it reaches GitHub.

It works with projects in any language, including Java, Python and JavaScript. It needs Python 3.9+ and Git on your computer.

**What it catches**

- API keys and tokens, including AWS, GitHub, Google, Stripe, Flutterwave, SendGrid, Telegram, Slack, Azure, npm and Docker
- Hardcoded values in variables such as `API_KEY`, `EMAIL_PASS`, `DB_PASSWORD` and `ENCRYPTION_KEY`
- Secrets in Java and Spring files, such as `application.properties`, `application.yml` and `setPassword("...")`
- Real values from your ignored files, such as `.env`, copied into any other file
- Files that should stay private, such as `.env`, key stores and private keys
- Database URLs containing passwords, and payment card numbers
- Secrets pasted into commit messages

No scanner catches everything, so treat it as a safety net alongside good habits.

## Setup

You need Python 3.9+ and Git. Run these in a terminal, including the one built into VS Code, IntelliJ or PyCharm.

**1. Install it, once per computer:**

```
pip install git+https://github.com/Moses-Arthu/secret-guard.git
```

**2. Turn it on, once in each project:**

```
secret-guard install
```

If you see `command not found`, use `python -m secret_guard.cli install` instead.

**3. Check what is already in the project:**

```
secret-guard scan --all
secret-guard scan --history
```

Every commit in that project is now checked, including commits made with your editor's Commit button. `secret-guard uninstall` turns it off.

Java projects need nothing in `pom.xml` or `build.gradle`.

## Keep private files out of Git

Add these lines to the project's `.gitignore`, so Git refuses to stage the files at all:

```
.env
.env.*
!.env.example
*.pem
*.key
*.p12
*.pfx
*.jks
*.keystore
```

To test it, run `git add .env`. Git should say the path is ignored. If someone forces the file in with `git add -f`, secret-guard blocks the commit.

### If `.env` was already committed

`.gitignore` has no effect on files Git already tracks. Check with:

```
git ls-files .env
```

If that prints `.env` and you **have not pushed**, this undoes your unpushed commits, keeps your changes staged, and takes `.env` out:

```
git reset --soft origin/main
git restore --staged .env
```

Replace `main` if your branch has another name. Then commit again.

If you **have pushed**, replace every password and key in that file with a new one. Then stop tracking it:

```
git rm --cached .env
git commit -m "Stop tracking .env"
```

## Where secrets belong

- `.env` holds the real values on your computer. It is always blocked from commits.
- `.env.example` lists the names without values, such as `API_KEY=`. This one is safe to commit.
- Your code reads values by name, such as `os.environ["API_KEY"]` in Python, `System.getenv("API_KEY")` in Java or `${API_KEY}` in Spring files.

Java and Spring Boot do not read `.env` by default. Set the values in your editor's run configuration, or add a library that loads `.env`.

secret-guard reads your ignored settings files (`.env`, `application-local.yml` and similar) so it can spot those values elsewhere. It only holds them in memory during the check, and never saves, shows or sends them.

## What it does

| Result | When |
|---|---|
| Blocks | Known key formats, sensitive variables with a real value (`API_KEY`, `EMAIL_PASS`, `ENCRYPTION_KEY`...), files such as `.env`, card numbers |
| Blocks | Short passwords of 3 to 5 characters, when the name clearly says it is a password |
| Warns | Sample words used as a password, such as `test` |
| Warns | Random-looking strings, and vague names (`MY_KEY`, `REDIS_AUTH`, `USER_PIN`) whose value contains a digit |
| Warns | Quoted passwords that contain spaces and a digit, and `password=value` lines in `.txt` and `.md` files |

The commit message is checked too.

## If your computer uses a shared hooks folder

Some company laptops point Git at a shared hooks folder. `secret-guard install` then changes nothing and tells you so. Do not edit that folder yourself: ask whoever manages it to add secret-guard.

Until then, this adds a command that checks first and then commits. The company hooks still run:

```
git config --global alias.safe-commit '!secret-guard commit'
```

Use it in place of `git commit`:

```
git add .
git safe-commit -m "your message"
```

This also works with `git safe-commit -am "your message"`. If you set up `safe-commit` before version 0.4.1, run the setup line again: the old one did not check files added by `-a`.

A plain `git commit` and your editor's Commit button are **not** checked by secret-guard on these computers. `safe-commit` checks files, but not the commit message.

## Common questions

**What if my project has no `.env` file?**

You don't need one. secret-guard still checks every commit. If your project does use real passwords or keys, add `.env` to `.gitignore` first, then create it in the project's main folder:

```
echo ".env" >> .gitignore
echo "API_KEY=your-real-key" > .env
```

**Do I need to download the secret-guard folder?**

No. The `pip install` command above gets everything. You only need the folder if you want to change secret-guard itself.

**What if my project doesn't use Git yet?**

secret-guard needs a Git project. Run this in your project folder:

```
git init
secret-guard install
```

**What if I don't have a shared hooks folder?**

That is the normal case. `secret-guard install` is all you need, and you can use `git commit` or your editor's Commit button as usual.

## Commands

| Command | What it does |
|---|---|
| `secret-guard install` | Check every commit in this repo |
| `secret-guard uninstall` | Stop checking |
| `secret-guard commit -m "message"` | Check, then run `git commit` (what `git safe-commit` uses) |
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

Allowed findings are never hidden silently. Each scan says how many were allowed, and warns you if `.secretguardignore` has changes that are not committed yet.

## Updating

```
pip install --upgrade git+https://github.com/Moses-Arthu/secret-guard.git
```

Then run `secret-guard install` again in each project.

If you change secret-guard itself, raise the version in `pyproject.toml` and `secret_guard/__init__.py`. Otherwise pip will not update people who already have it.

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

- `git commit --no-verify` skips the check. The workflow in `.github/workflows/` runs it again on GitHub and searches every commit, but only after the push.
- Git does not run this hook for merges that complete automatically.
- `scan --history` does not look at changes made only while resolving a merge.
- It does not read binary files, such as photos and archives. It recognises them by their content, so a `.gitattributes` line such as `*.py -diff` cannot hide a file from the scan.
- A password made only of ordinary words, such as four words with no digit, is not noticed when it contains spaces, because it reads like a sentence.
- No scanner finds everything. If a real secret was pushed, replace it; deleting it is not enough.

## Tests

```
pip install -e ".[dev]"
pytest
```
