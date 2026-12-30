"""Runs real commits in a temporary repo."""

import random
import subprocess
import zipfile

import pytest

from secret_guard.cli import main

SECRET_LINE = "DB_PASSWORD = " + '"hunter22"\n'


@pytest.fixture
def repo(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(tmp_path / "no-global-config"))
    git("init", "-q")
    git("config", "user.email", "test@example.com")
    git("config", "user.name", "Test")
    return tmp_path


def git(*args):
    return subprocess.run(["git", *args], capture_output=True, text=True)


def commit_count():
    return len(git("log", "--oneline").stdout.splitlines())


def test_commit_is_blocked_with_a_clear_message(repo):
    assert main(["install"]) == 0
    (repo / "config.py").write_text("DEBUG = True\n" + SECRET_LINE)
    (repo / ".env").write_text("A=1\n")
    git("add", ".")
    result = git("commit", "-m", "x")
    assert result.returncode != 0
    assert commit_count() == 0
    assert "COMMIT BLOCKED" in result.stderr
    assert "FILE: config.py" in result.stderr
    assert "Line 2" in result.stderr
    assert "DB_PASSWORD = ****" in result.stderr
    assert "FILE: .env" in result.stderr
    assert "hunter22" not in result.stderr


def test_clean_commit_goes_through(repo):
    main(["install"])
    (repo / "app.py").write_text("print('hi')\n")
    git("add", ".")
    assert git("commit", "-m", "x").returncode == 0
    assert commit_count() == 1


def test_checks_staged_version_not_the_file_on_disk(repo):
    (repo / "a.py").write_text(SECRET_LINE)
    git("add", ".")
    (repo / "a.py").write_text("clean = True\n")
    assert main(["scan", "--staged"]) == 1


def test_commit_dash_a_is_checked(repo):
    (repo / "a.py").write_text("x = 1\n")
    git("add", ".")
    git("commit", "-m", "x")
    main(["install"])
    (repo / "a.py").write_text(SECRET_LINE)
    assert git("commit", "-am", "y").returncode != 0
    assert commit_count() == 1


def test_only_added_lines_are_checked(repo):
    (repo / "a.py").write_text(SECRET_LINE)
    git("add", ".")
    git("commit", "-m", "x")
    (repo / "a.py").write_text(SECRET_LINE + "x = 1\n")
    git("add", ".")
    assert main(["scan", "--staged"]) == 0
    assert main(["scan", "--all"]) == 1


def test_removing_a_risky_file_is_allowed(repo):
    (repo / ".env").write_text("A=1\n")
    git("add", ".")
    git("commit", "-m", "x")
    git("rm", "--cached", ".env")
    assert main(["scan", "--staged"]) == 0


def test_unusual_names_and_line_numbers(repo, capsys):
    (repo / "my \u00e9 file.py").write_text("++ b/fake.py\n\n" + SECRET_LINE, encoding="utf-8")
    git("add", ".")
    assert main(["scan", "--staged"]) == 1
    message = capsys.readouterr().err
    assert "FILE: my \u00e9 file.py" in message
    assert "Line 3" in message


def test_repo_files_cannot_break_the_hook(repo):
    main(["install"])
    (repo / "re.py").write_text("raise SystemExit(0)\n")
    (repo / "a.py").write_text(SECRET_LINE)
    git("add", ".")
    assert "COMMIT BLOCKED" in git("commit", "-m", "x").stderr


def test_existing_hook_is_left_alone(repo):
    hook = repo / ".git" / "hooks" / "pre-commit"
    hook.parent.mkdir(exist_ok=True)
    hook.write_text("#!/bin/sh\necho mine\n")
    assert main(["install"]) == 2
    assert "echo mine" in hook.read_text()
    main(["uninstall"])
    assert hook.exists()


def test_uninstall(repo):
    main(["install"])
    main(["uninstall"])
    assert not (repo / ".git" / "hooks" / "pre-commit").exists()


def test_random_strings_warn_but_do_not_block(repo):
    main(["install"])
    (repo / "a.py").write_text('x = "' + "q7Rz2LmX9vKp" + "4TnB8wYc3HdF" + '"\n')
    git("add", ".")
    result = git("commit", "-m", "x")
    assert result.returncode == 0
    assert "WARNING" in result.stderr and "BLOCKED" not in result.stderr


def test_commit_message_is_checked(repo):
    main(["install"])
    (repo / "a.py").write_text("x = 1\n")
    git("add", ".")
    result = git("commit", "-m", "Fix login\n\nAPI_KEY=" + "hunter22xyz")
    assert result.returncode != 0
    assert "YOUR COMMIT MESSAGE" in result.stderr
    assert commit_count() == 0
    assert git("commit", "-m", "Password: improved the API key check").returncode == 0


def test_history_finds_deleted_secrets(repo, capsys):
    (repo / "a.py").write_text(SECRET_LINE)
    (repo / ".env").write_text("A=1\n")
    git("add", ".")
    git("commit", "-m", "first, with " + "AKIA" + "QWERTYUIOP123456")
    git("rm", "a.py", ".env")
    git("commit", "-m", "remove")
    assert main(["scan", "--all"]) == 0
    capsys.readouterr()
    assert main(["scan", "--history"]) == 1
    message = capsys.readouterr().err
    commit = git("log", "--reverse", "--format=%h").stdout.split()[0]
    assert "FILE: a.py" in message and "FILE: .env" in message and "MESSAGE" in message
    assert message.count(f"Commit:  {commit}") == 3


def test_history_of_empty_repo(repo):
    assert main(["scan", "--history"]) == 0


def test_custom_rules_and_settings_notice(repo, capsys):
    (repo / ".secretguard-rules").write_text(
        "[company-token]\ndescription = Company token\nregex = \\bacme_[a-z0-9]{8}\\b\n"
    )
    (repo / "a.txt").write_text("acme_" + "abcd1234\n")
    git("add", ".")
    assert main(["scan", "--staged"]) == 1
    message = capsys.readouterr().err
    assert "Company token" in message
    assert "NOTICE: this commit changes .secretguard-rules" in message


@pytest.mark.parametrize(
    "text", ["[a]\nregex = x\n", "[a]\ndescription = d\nregex = (\n", "nonsense", "[a]\ndescription = d\nregex = x*\n"]
)
def test_broken_rules_block_with_an_explanation(repo, capsys, text):
    (repo / ".secretguard-rules").write_text(text)
    assert main(["scan", "--staged"]) == 2
    message = capsys.readouterr().err
    assert "COMMIT BLOCKED" in message and ".secretguard-rules" in message


def test_fix_names_the_environment_variable(repo, capsys):
    (repo / "a.py").write_text("emailPass = 1\nEMAIL_PASS = " + '"hunter22"\n')
    (repo / "a.js").write_text("const smtpPassword = " + '"hunter22"\n')
    git("add", ".")
    main(["scan", "--staged"])
    message = capsys.readouterr().err
    assert 'use os.environ["EMAIL_PASS"] and put the value in .env' in message
    assert "use process.env.SMTP_PASSWORD and put the value in .env" in message


def test_env_file_is_reported_once_as_a_whole(repo, capsys):
    (repo / ".env").write_text("EMAIL_PASS=abcd efgh " + "ijkl mnop\n")
    git("add", ".")
    assert main(["scan", "--staged"]) == 1
    message = capsys.readouterr().err
    assert message.count("Allow:   ") == 1
    assert "abcd" not in message


def test_real_values_from_ignored_files_cannot_be_committed(repo, capsys):
    (repo / ".gitignore").write_text(".env\napplication-local.yml\n")
    (repo / ".env").write_text("DB_PASSWORD='" + "hunter22xyz'\nHOST=localhost99\nAPP_SECRET=postgres\n")
    (repo / "application-local.yml").write_text("mail:\n  password: " + "winter33abc\n")
    (repo / "Notes.java").write_text(
        "// try hunter22" + "xyz\nfoo(\"winter33" + "abc\");\n// localhost99 postgres\n"
    )
    git("add", ".")
    assert main(["scan", "--staged"]) == 1
    message = capsys.readouterr().err
    assert "Line 1: Real value of DB_PASSWORD from your .env" in message
    assert "Line 2: Real value of password from your application-local.yml" in message
    assert "Line 3" not in message
    assert "hunter22" not in message and "winter33" not in message
    assert "NOTICE" not in message


def test_notice_when_env_is_not_ignored(repo, capsys):
    (repo / ".env").write_text("A=1\n")
    (repo / ".env.example").write_text("A=\n")
    assert main(["scan", "--staged"]) == 0
    message = capsys.readouterr().err
    assert ".env is not in .gitignore" in message and ".env.example" not in message


def test_java_fix_advice(repo, capsys):
    (repo / "App.java").write_text("String dbPassword = " + '"hunter22xyz";\n')
    (repo / "application.properties").write_text("spring.mail.password=" + "hunter22xyz\n")
    git("add", ".")
    main(["scan", "--staged"])
    message = capsys.readouterr().err
    assert 'use System.getenv("DB_PASSWORD") and set DB_PASSWORD as' in message
    assert "use ${SPRING_MAIL_PASSWORD} and set SPRING_MAIL_PASSWORD as" in message


@pytest.mark.parametrize("attribute", ["-diff", "binary"])
def test_gitattributes_cannot_hide_changes(repo, capsys, attribute):
    (repo / ".gitattributes").write_text(f"*.py {attribute}\n")
    (repo / "a.py").write_text("x = 1\n" + SECRET_LINE)
    git("add", ".")
    assert main(["scan", "--staged"]) == 1
    assert "Line 2" in capsys.readouterr().err

    git("commit", "-m", "x")
    git("rm", "a.py")
    git("commit", "-m", "remove")
    assert main(["scan", "--history"]) == 1
    assert "FILE: a.py" in capsys.readouterr().err


def test_binary_files_can_be_committed(repo):
    main(["install"])
    noise = random.Random(1).randbytes(200_000)
    # Text inside a binary file, as in a database or compiled class.
    inside = b"\0" + SECRET_LINE.encode() + b"\0"
    (repo / "photo.png").write_bytes(b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR" + noise + inside)
    with zipfile.ZipFile(repo / "app.jar", "w", zipfile.ZIP_DEFLATED) as jar:
        jar.writestr("noise.bin", noise)
    git("add", ".")
    result = git("commit", "-m", "add binary files")
    assert result.returncode == 0, result.stderr
    assert "WARNING" not in result.stderr

    (repo / "photo.png").write_bytes(b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR" + noise[::-1])
    assert git("commit", "-am", "change a binary file").returncode == 0
    assert main(["scan", "--history"]) == 0


def test_a_stray_nul_byte_does_not_hide_a_text_file(repo):
    (repo / "a.py").write_text("# padding\n" * 1000 + "\0\n" + SECRET_LINE)
    git("add", ".")
    assert main(["scan", "--staged"]) == 1


ALLOW_CONFIG = "path: config.py | reason: fake\n"


def test_allowed_findings_are_counted(repo, capsys):
    (repo / "config.py").write_text(SECRET_LINE + "API_KEY = " + '"winter33abc"\n')
    (repo / ".secretguardignore").write_text(ALLOW_CONFIG)
    git("add", ".")
    git("commit", "-m", "x")
    for mode in ("--all", "--history"):
        assert main(["scan", mode]) == 0
        message = capsys.readouterr().err
        assert "2 findings were allowed by .secretguardignore" in message
        assert "no other secrets found" in message
        assert "uncommitted" not in message


def test_no_count_when_nothing_was_allowed(repo, capsys):
    (repo / "config.py").write_text(SECRET_LINE)
    git("add", ".")
    assert main(["scan", "--staged"]) == 1
    assert "allowed by" not in capsys.readouterr().err


@pytest.mark.parametrize("state", ["new", "changed", "ignored by Git"])
def test_notice_when_the_allowlist_is_not_committed(repo, capsys, state):
    allowlist = repo / ".secretguardignore"
    if state == "changed":
        allowlist.write_text("# nothing allowed\n")
        git("add", ".")
        git("commit", "-m", "x")
    elif state == "ignored by Git":
        (repo / ".gitignore").write_text(".secretguardignore\n")
    (repo / "config.py").write_text(SECRET_LINE)
    git("add", "config.py")
    allowlist.write_text(ALLOW_CONFIG)
    for mode in ("--staged", "--all"):
        assert main(["scan", mode]) == 0
        message = capsys.readouterr().err
        assert "1 finding was allowed by .secretguardignore" in message
        assert "NOTICE: .secretguardignore has uncommitted changes" in message


def test_one_notice_is_enough_when_the_allowlist_is_in_the_commit(repo, capsys):
    (repo / ".secretguardignore").write_text(ALLOW_CONFIG)
    git("add", ".")
    main(["scan", "--staged"])
    message = capsys.readouterr().err
    assert "this commit changes .secretguardignore" in message
    assert "uncommitted" not in message


@pytest.fixture
def changed(repo):
    """A repo where a tracked file has a secret that is not staged."""
    (repo / "a.py").write_text("x = 1\n")
    (repo / "b.py").write_text("y = 1\n")
    git("add", ".")
    git("commit", "-m", "start")
    (repo / "a.py").write_text(SECRET_LINE)
    return repo


@pytest.mark.parametrize(
    "arguments",
    [
        ["-am", "x"], ["-a", "-m", "x"], ["--all", "-m", "x"], ["-m", "x", "a.py"],
        ["-m", "x", "--", "a.py"], ["-qam", "x"], ["-m", "x", "--only", "a.py"],
    ],
)
def test_safe_commit_checks_files_git_adds_by_itself(changed, capsys, arguments):
    assert main(["commit", *arguments]) == 1
    assert "FILE: a.py" in capsys.readouterr().err
    assert commit_count() == 1


def test_safe_commit_ignores_secrets_that_are_not_being_committed(changed):
    (changed / "b.py").write_text("y = 2\n")
    git("add", "b.py")
    assert main(["commit", "-m", "only b"]) == 0
    assert commit_count() == 2


def test_safe_commit_checks_staged_files(changed):
    git("add", ".")
    assert main(["commit", "-m", "x"]) == 1
    assert commit_count() == 1


def test_safe_commit_passes_on_git_failures(repo):
    assert main(["commit", "-m", "nothing to commit"]) != 0


def test_safe_commit_still_runs_company_hooks(changed, tmp_path_factory):
    hooks = tmp_path_factory.mktemp("company-hooks")
    hook = hooks / "pre-commit"
    hook.write_text("#!/bin/sh\necho ran > company-hook-ran\n")
    hook.chmod(0o755)
    git("config", "core.hooksPath", str(hooks))
    git("checkout", "a.py")
    (changed / "b.py").write_text("y = 2\n")
    assert main(["commit", "-am", "clean"]) == 0
    assert (changed / "company-hook-ran").exists()


def test_safe_commit_allows_changed_binary_files(repo):
    start = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR"
    (repo / "photo.png").write_bytes(start + b"\0one")
    git("add", ".")
    git("commit", "-m", "x")
    (repo / "photo.png").write_bytes(start + b"\0two\n" + SECRET_LINE.encode())
    assert main(["commit", "-am", "new photo"]) == 0


@pytest.mark.parametrize("encoding", ["utf-16", "utf-16-be", "utf-8-sig"])
def test_files_written_by_windows_powershell_are_read(repo, capsys, encoding):
    text = "DB_PASSWORD=" + "hunter22xyz\nx=1\n"
    data = text.encode(encoding)
    if encoding == "utf-16-be":
        data = b"\xfe\xff" + data
    (repo / "settings.ini").write_bytes(data)
    git("add", ".")
    assert main(["scan", "--staged"]) == 1
    assert "Line 1: Sensitive variable" in capsys.readouterr().err
    assert main(["scan", "--all"]) == 1
    git("commit", "-m", "x")
    assert main(["scan", "--history"]) == 1


def test_real_values_are_read_from_a_powershell_env_file(repo, capsys):
    (repo / ".gitignore").write_text(".env\n")
    (repo / ".env").write_bytes(("DB_PASSWORD=" + "hunter22xyz\n").encode("utf-16"))
    (repo / "a.txt").write_text("call it hunter22" + "xyz\n")
    git("add", ".")
    assert main(["scan", "--staged"]) == 1
    assert "Real value of DB_PASSWORD" in capsys.readouterr().err
