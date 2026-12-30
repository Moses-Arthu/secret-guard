# secret-guard

Stops passwords, API keys and private files from being committed to Git by mistake.

Each time you run `git commit`, secret-guard checks your changes first. If it finds a secret, it stops the commit and shows you the file, the line and how to fix it:

```
COMMIT BLOCKED: sensitive information found

You are trying to commit 2 files that should not be committed as is:

1. FILE: .env
   Problem: this file should not be committed, because environment files usually hold real passwords and keys
   Fix:     git reset -- ".env"   then add it to .gitignore
   Allow:   path: .env | reason: <why this is safe>

2. FILE: App.java
   Line 1: Sensitive variable with a hardcoded value  ->  dbPassword = ****
   Fix:     use System.getenv("DB_PASSWORD") and set DB_PASSWORD as an environment variable
   Allow:   hash: 0123456789abcdef | reason: <why this is safe>

Nothing was committed. Your changes are still there and still staged.
```

- **Private:** everything is checked on your own computer. Nothing is saved or sent anywhere.
- **Any language:** it works with Java, Python, JavaScript and other projects.
- **Works alongside company security:** it never turns off, replaces or changes your company's Git hooks.

## Quick start

You need [Python](https://www.python.org/downloads/) 3.9 or newer, because secret-guard is written in Python, and [Git](https://git-scm.com/). Your own project can be in any language.

**1. Install it, once per computer:**

```
pip install git+https://github.com/Moses-Arthu/secret-guard.git
```

**2. Turn it on, once in each project:**

```
secret-guard install
```

**3. Check what is already in the project:**

```
secret-guard scan --all
secret-guard scan --history
```

That's it. Use `git commit` or your editor's Commit button as usual, and every commit is checked.

If you see `command not found`, use `python -m secret_guard.cli` in place of `secret-guard`. If step 2 says your computer uses a custom hooks folder, see [Work laptops](#work-laptops).

## What it catches

**These block the commit:**

- API keys and tokens: AWS, Google, Azure, GitHub, GitLab, Stripe, Flutterwave, SendGrid, Telegram, Slack, DigitalOcean, npm, PyPI, Docker and AI keys that start with `sk-`
- Passwords and keys written into your code or settings, such as `API_KEY`, `EMAIL_PASS`, `DB_PASSWORD` or `setPassword("...")`
- Passwords inside database links and `curl -u` commands
- Private files, such as `.env`, key stores and private keys, even when they are forced in with `git add -f`
- Real values from your ignored files, such as `.env`, copied into any other file
- Payment card numbers
- Secrets pasted into the commit message

**These only warn, because they might be harmless:**

- Sample words used as a password, such as `test`
- Random-looking text
- Vague names with a digit in the value, such as `MY_KEY` or `REDIS_AUTH`
- Quoted passwords that contain spaces and a digit
- `password=value` lines in `.txt` and `.md` files

Stand-ins such as `changeme`, `your-api-key` and `${API_KEY}` are ignored.

## Where to keep your secrets

| Place | What goes there | Commit it? |
|---|---|---|
| `.env` | The real values | Never |
| `.env.example` | The names only, such as `API_KEY=` | Yes |
| Your code | `os.environ["API_KEY"]` in Python, `System.getenv("API_KEY")` in Java, `${API_KEY}` in Spring files | Yes |

Java and Spring Boot do not read `.env` by default. Set the values in your editor's run configuration, or add a library that loads `.env`.

Add private files to your `.gitignore`, so a normal `git add` refuses them:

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

To test it, run `git add .env`. Git should say the path is ignored. `git add -f` gets past `.gitignore`, and that is when secret-guard stops the commit.

### If `.env` was already committed

`.gitignore` has no effect on files Git already tracks. If `git ls-files .env` prints `.env`, Git is tracking it.

**If you have not pushed,** this undoes your unpushed commits, keeps your changes staged and takes `.env` out. Replace `main` if your branch has another name:

```
git reset --soft origin/main
git restore --staged .env
```

**If you have pushed,** replace every password and key in that file with a new one, because the old ones stay in the history. Then stop tracking the file:

```
git rm --cached .env
git commit -m "Stop tracking .env"
```

## Work laptops

Some companies point Git at a shared folder of their own hooks (scripts that Git runs for you). Git then ignores the hooks inside your project. `secret-guard install` notices this, changes nothing and tells you so.

**Ask your IT team before you install secret-guard on a work laptop.** If they agree, set up one extra command:

```
git config --global alias.safe-commit '!secret-guard commit'
```

Then use it in place of `git commit`:

```
git add .
git safe-commit -m "your message"
```

It checks your files, then runs a normal `git commit`, so your company's hooks still run. On these computers, a plain `git commit` and your editor's Commit button are **not** checked by secret-guard, and `safe-commit` does not check the commit message.

If you set up `safe-commit` before version 0.4.1, run the setup line again. The old one did not check files added by `git safe-commit -a`.

**For IT teams:** to check every commit automatically, install secret-guard on each computer, then add these lines to your shared hooks:

```
pre-commit:   secret-guard scan --staged || exit 1
commit-msg:   secret-guard scan --message "$1" || exit 1
```

Where secret-guard is missing, these lines block every commit, so install it first.

## Check again on GitHub

A hook can be skipped, so it helps to run the same check on GitHub. Save this in your project as `.github/workflows/secret-scan.yml`:

```yaml
name: Secret scan

on: [push, pull_request]

permissions:
  contents: read

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: pip install git+https://github.com/Moses-Arthu/secret-guard.git
      - run: secret-guard scan --all
      - run: secret-guard scan --history
```

It runs after each push, so it tells you about a leak but cannot prevent it.

## False alarms

Each finding has an `Allow:` line. Copy the text after it into a file called `.secretguardignore`, and say why it is safe. Entries without a reason are rejected:

```
hash: 0123456789abcdef | reason: fake password used in tests
path: tests/fixtures/* | reason: made-up data
rule: random-string | reason: too noisy in this repo
```

Only allow things that are not real secrets. Each scan says how many findings were allowed, and tells you if `.secretguardignore` has changes that are not committed yet.

## Your own rules

To catch something only your team uses, add it to a file called `.secretguard-rules`:

```
[company-token]
description = Internal company token
regex = \bacme_[a-z0-9]{32}\b
action = block
```

Use `action = warn` to report it without blocking. Keep expressions simple: nested repeats such as `(a+)+` can make a scan hang.

## Commands

| Command | What it does |
|---|---|
| `secret-guard install` | Check every commit in this project |
| `secret-guard uninstall` | Stop checking |
| `secret-guard commit -m "message"` | Check, then run `git commit` |
| `secret-guard scan --staged` | Check what you are about to commit |
| `secret-guard scan --all` | Check every tracked file |
| `secret-guard scan --history` | Search every old commit |
| `secret-guard --version` | Show the version |

## Updating

```
pip install --upgrade git+https://github.com/Moses-Arthu/secret-guard.git
```

Then run `secret-guard install` again in each project.

## Common questions

**Do I need a `.env` file?** No. secret-guard checks every commit with or without one.

**Do I need to download this project?** No. The `pip install` command gets everything.

**Does a Java project need any changes?** No. There is nothing to add to `pom.xml` or `build.gradle`, but the computer needs Python.

**What if my project does not use Git yet?** Run `git init` in the project folder, then `secret-guard install`.

**Does it read my `.env`?** Yes, so it can spot those values in other files. They are only held in memory during the check, and are never saved, shown or sent.

## What it does not catch

secret-guard is a safety net for honest mistakes, not a guarantee.

- `git commit --no-verify` skips it, as it skips any Git hook.
- It misses a password on the line below its name, or under an ordinary name such as `x`.
- It misses a quoted password made of several ordinary words with no digit, because it reads like a sentence.
- It does not read binary files, such as photos and archives.
- Git does not run the hook for merges that complete automatically, and `scan --history` does not see changes made only while resolving a merge.

If a real secret was pushed, replace it. Deleting it is not enough, because it stays in the history.

## Working on secret-guard

```
pip install -e ".[dev]"
pytest
```

The rules are in `secret_guard/patterns.py`. When you release a change, raise the version in `pyproject.toml` and `secret_guard/__init__.py`. Otherwise pip will not update people who already have it.
