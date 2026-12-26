"""Fake secrets are joined at runtime so this file never triggers a scanner itself."""

import pytest

from secret_guard.scanner import mask, scan_filename, scan_lines

AWS = "AKIA" + "QWERTYUIOP123456"


V = "hunter22xyz"
GMAIL = "abcd efgh " + "ijkl mnop"


def rules(line, path="app.py"):
    return [f.rule for f in scan_lines(path, [(1, line)])]


@pytest.mark.parametrize(
    "line, rule",
    [
        (f'key = "{AWS}"', "aws-access-key"),
        ("ghp" + "_" + "a1B2" * 9, "github-token"),
        ("glpat" + "-" + "a1B2c" * 4, "gitlab-token"),
        ("xoxb" + "-1234567890-abcdef", "slack-token"),
        ("sk" + "_live_" + "a1B2" * 5, "stripe-key"),
        ("AIza" + "a1B2c" * 7, "google-api-key"),
        ("sk" + "-proj-" + "a1B2" * 6, "ai-api-key"),
        ("-----BEGIN RSA " + "PRIVATE KEY-----", "private-key"),
        ("postgres://admin:" + "hunter22@db/app", "database-url"),
        ("DB_PASSWORD = " + '"hunter22"', "secret-variable"),
        ("password: str = " + '"hunter22"', "secret-variable"),
        ('{"api_key": ' + '"hunter22"}', "secret-variable"),
        ("config['secret'] = " + "'hunter22'", "secret-variable"),
        ("password = " + '"$ecret99"', "secret-variable"),
        ("AccountKey=" + "aB3/" * 21 + "aB==;", "azure-storage-key"),
        ("abc" + "8Q~" + "aB3-" * 8, "azure-app-password"),
        ("dop" + "_v1_" + "a1" * 32, "digitalocean-token"),
        ("npm" + "_" + "aB3d" * 9, "npm-token"),
        ("pypi" + "-" + "AgEIcHlwaS5v" * 6, "pypi-token"),
        ("dckr" + "_pat_" + "aB3" * 9, "docker-token"),
        ("FLWSECK" + "-" + "a1b2" * 8 + "-X", "flutterwave-key"),
        ("FLWSECK" + "_TEST-" + "a1b2" * 8 + "-X", "flutterwave-key"),
        ("SG" + "." + "aB3-_x" * 3 + "aB3d." + "aB3-_x" * 7 + "Z.", "sendgrid-key"),
        ("BOT_TOKEN = '110201543" + ":AAHdq" + "TcvCH1vGWJxfSeof" + "SAs0K5PALDsaw'", "telegram-token"),
        ("api.telegram.org/bot4839574812" + ":AAF-" + "a1B2_" * 6 + "x/getMe", "telegram-token"),
        ("card 4539 1488 " + "0343 6467.", "card-number"),
        ('x = "' + "q7Rz2LmX9vKp" + "4TnB8wYc3HdF" + '"', "random-string"),
    ],
)
def test_finds_secrets_once(line, rule):
    assert rules(line) == [rule]


@pytest.mark.parametrize(
    "line",
    [
        'password = os.environ["DB_PASSWORD"]',
        "password = get_password()",
        'password = "${DB_PASSWORD}"',
        'password = "changeme"',
        'api_key = "your_api_key_here"',
        'token_url = "https://example.com/oauth"',
        "postgres://admin:${DB_PASSWORD}@db/app",
        'label = "Please enter your password"',
        'sha = "2fd4e1c67a2d28fced849ee1bb76e7391b93eb12"',
        "card 4242 4242 4242 4242",
        "card 4539 1488 " + "0343 6468",
        "ts = 1766478840000",
        "FLWSECK_TEST-" + "X" * 32 + "-X",
        "FLWPUBK_TEST-" + "a1b2" * 8 + "-X",
        "SG.xxxxxxxx.yyyyyyyy",
        "SG." + "a1B2" * 3 + "." + "a1B2" * 5,
        "import SG.component.name",
        "clm12345:Agency" + "IdentificationCodeContentType",
        "12345678:" + "2fd4e1c67a2d28fced849ee1bb76e7391b93eb12",
        "10:30:45 started, 123456:done",
        'key = "username"',
        'sort_key = "created_at"',
        'tokenizer = "bert-base-uncased"',
        'public_key = "hunter22xyz"',
        'monkey = "hunter22xyz"',
        'bypass = "hunter22xyz"',
        'path = "src/components/common/navigation/index"',
    ],
)
def test_ignores_ordinary_code(line):
    assert rules(line) == []


def test_unquoted_values_only_count_in_config_files():
    line = "DB_PASSWORD=" + "hunter22"
    assert rules(line, "settings.ini") == ["secret-variable"]
    assert rules(line, "notes.md") == []


@pytest.mark.parametrize("path", [".env", "app/.env.production", "certs/server.pem", "id_rsa"])
def test_risky_files(path):
    assert scan_filename(path)


@pytest.mark.parametrize("path", [".env.example", "environment.py", "keys.py"])
def test_safe_files(path):
    assert scan_filename(path) is None


def test_secret_is_never_shown_in_full():
    assert mask("hunter22") == "****"
    finding = scan_lines("a.py", [(1, AWS)])[0]
    assert finding.preview == "AKIA****"
    assert AWS not in repr(finding)
    flutterwave = scan_lines("a.py", [(1, "FLWSECK" + "-" + "a1b2" * 8 + "-X")])[0]
    assert flutterwave.preview == "FLWS****"


@pytest.mark.parametrize(
    "name",
    [
        "API_KEY", "OPENAI_API_KEY", "weatherApiKey", "EMAIL_PASSWORD", "EMAIL_HOST_PASSWORD",
        "EMAIL_PASS", "SMTP_PASS", "DB_PASS", "SECRET_KEY", "JWT_SECRET", "AUTH_TOKEN",
        "ENCRYPTION_KEY", "SIGNING_KEY", "APP_KEY", "GOOGLE_CREDENTIALS", "PASSPHRASE",
        "self.password",
    ],
)
def test_sensitive_names_block_everywhere(name):
    for path, line in [
        ("a.py", f'{name} = "{V}"'), ("a.js", f"{name}: '{V}',"), ("a.yml", f"{name}: {V}"),
        (".env.example", f"{name}={V}"), ("Dockerfile", f"ENV {name}={V}"),
        ("a.py", f'{name} = "{GMAIL}"'), (".env", f"{name}={GMAIL}"),
    ]:
        found = scan_lines(path, [(1, line)])
        assert [(f.rule, f.warn) for f in found] == [("secret-variable", False)], (path, line)


@pytest.mark.parametrize("name", ["REDIS_AUTH", "USER_PIN", "MY_KEY", "SESSION_KEY", "SENTRY_DSN"])
def test_vague_names_only_warn(name):
    found = scan_lines("a.py", [(1, f'{name} = "{V}"')])
    assert [(f.rule, f.warn) for f in found] == [("possible-secret", True)]


@pytest.mark.parametrize("line", ["API_KEY=", "API_KEY=your_api_key", "MAX_TOKENS=128000"])
def test_env_example_can_be_committed(line):
    assert rules(line, ".env.example") == []


def test_long_lines_are_fast():
    import time

    start = time.time()
    for line in ["a" * 200_000, "token" * 40_000, "4 " * 100_000, "a-" * 100_000, '"key": ' * 30_000]:
        rules(line, "a.yml")
    assert time.time() - start < 20


@pytest.mark.parametrize(
    "path, line",
    [
        ("App.java", f'private static final String API_KEY = "{V}";'),
        ("App.java", f'config.setPassword("{V}");'),
        ("App.java", f'builder.password("{V}")'),
        ("App.java", f'client.setClientSecret("{V}");'),
        ("App.java", f'String u = "jdbc:postgresql://db/x?user=a&password={V}";'),
        ("application.properties", f"api.key={V}"),
        ("application.properties", f"spring.datasource.password=${{DB_PASS:{V}}}"),
        ("application.yml", f"    password: {V}"),
        ("settings.xml", f"<password>{V}</password>"),
        ("beans.xml", f'<property name="password" value="{V}"/>'),
    ],
)
def test_java_secrets_block(path, line):
    found = scan_lines(path, [(1, line)])
    assert [(f.rule, f.warn) for f in found] == [("secret-variable", False)]


def test_java_get_connection():
    assert rules(f'DriverManager.getConnection("jdbc:mysql://h/db", "root", "{V}");') == ["db-password"]


@pytest.mark.parametrize(
    "path, line",
    [
        ("App.java", 'String key = System.getenv("API_KEY");'),
        ("App.java", 'config.setPassword(System.getenv("DB_PASS"));'),
        ("App.java", 'config.setPassword(password);'),
        ("App.java", '@Value("${spring.mail.password}") private String mailPassword;'),
        ("App.java", 'request.getToken("username1");'),
        ("App.java", 'getConnection(url, "root", System.getenv("DB_PASS"));'),
        ("App.java", 'url + "?user=a&password=" + password'),
        ("application.properties", "spring.mail.password=${EMAIL_PASS}"),
        ("application.properties", "spring.mail.password=${EMAIL_PASS:changeme}"),
        ("application.properties", "token.url=${TOKEN_URL:https://example.com}"),
        ("mvnw", 'case "${MVNW_PASSWORD:+has-password}" in'),
        ("pom.xml", "<password>${env.DB_PASS}</password>"),
    ],
)
def test_safe_java_is_ignored(path, line):
    assert rules(line, path) == []
