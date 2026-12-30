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


def test_unquoted_values_block_in_config_files_and_warn_in_text_files():
    line = "DB_PASSWORD=" + "hunter22"
    assert rules(line, "settings.ini") == ["secret-variable"]
    assert rules(line, "notes.md") == ["possible-password"]
    assert rules(line, "app.py") == []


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


def warnings(line, path="app.py"):
    return [(f.rule, f.warn) for f in scan_lines(path, [(1, line)])]


POSSIBLE = [("possible-password", True)]


@pytest.mark.parametrize(
    "line",
    [
        "DB_PASSWORD = " + '"my dog is Rex 2024"',
        "dbPassword: String = " + "'my dog is Rex 2024';",
        '{"password": ' + '"blue Tiger 77"}',
        "passphrase = " + '"it\'s Rex 2024"',
        "SMTP_PASS=" + '"two words9"',
    ],
)
def test_passwords_with_spaces_warn(line):
    assert warnings(line) == POSSIBLE


@pytest.mark.parametrize(
    "line",
    [
        'password = "Enter your password"',
        '"password": "Must be at least 8 characters"',
        '"password": "Use 12 or more letters and numbers"',
        'password = "The password expires in 30 days."',
        'PASSWORD_ERROR = "Wrong answer 3 times"',
        'password_hint = "my dog is Rex 2024"',
        'password = "${FIRST} and 2"',
        """sql = "password='" + value1 + "' AND id = 2" """,
        'password = "correct horse battery staple"',  # no digit, so it reads like a sentence
        'title = "my dog is Rex 2024"',
        'password = ""; note = "room 2024 b"',
    ],
)
def test_sentences_about_passwords_are_ignored(line):
    assert warnings(line) == []


@pytest.mark.parametrize("path", ["notes.txt", "docs/README.md"])
@pytest.mark.parametrize(
    "line",
    [
        "password=" + "hunter22", "DB_PASSWORD = " + "correcthorse", "- API_KEY=" + "hunter22xyz",
        "Password: " + "Summer2024", "**Password:** " + "Summer2024", "> `password=" + "hunter22`",
        "export DB_PASS=" + "hunter22",
    ],
)
def test_unquoted_values_in_text_files_warn(path, line):
    assert warnings(line, path) == POSSIBLE


@pytest.mark.parametrize(
    "line",
    [
        "Password: required",
        "Password: must have 8 characters",
        "The password is stored in the vault.",
        "Set password=value in the config file, then restart.",
        "Use a strong password = fewer problems in 2024",
        "## Password reset",
        "Secret: optional",
        "password=",
        "password=<your-password>",
        "API_KEY=your-real-key",
        "DB_PASSWORD=${DB_PASSWORD}",
        "token-bucket==0.3.0",
        "MAX_TOKENS=128000",
        "Token expiry: 30days",
        "SECRET_KEY = f.read().strip()",
        "password2 = forms.CharField(",
        "password = PASSWORD",
        "password=password,",
        "password = settings.DB_PASSWORD",
    ],
)
def test_ordinary_text_is_ignored(line):
    assert warnings(line, "notes.md") == []
    assert warnings(line, "requirements.txt") == []


SHORT = "mo" + "ses"


@pytest.mark.parametrize(
    "path, line",
    [
        ("App.java", f'String password = "{SHORT}";'),
        ("a.py", f"DB_PASSWORD = '{SHORT}'"),
        ("a.json", f'"smtp_pass": "{SHORT}"'),
        ("App.java", f'config.setPassword("{SHORT}");'),
        ("settings.xml", f"<password>{SHORT}</password>"),
        ("application.properties", f"spring.datasource.password={SHORT}"),
        ("application.yml", "  password: ro" + "ot"),
    ],
)
def test_short_passwords_block(path, line):
    assert warnings(line, path) == [("secret-variable", False)]


@pytest.mark.parametrize("value", ["te" + "st", "fo" + "o", "pa" + "ss"])
def test_short_sample_words_only_warn(value):
    assert warnings(f'password = "{value}"') == POSSIBLE


@pytest.mark.parametrize(
    "path, line",
    [
        ("docker-compose.yml", "- MYSQL_ALLOW_EMPTY_PASSWORD=true"),
        ("a.py", 'password = "none"'),
        ("a.py", 'password = "xxx"'),
        ("a.py", 'password = ""'),
        ("package.json", '"pbkdf2-password": "1.2.1"'),
        ("package.json", '"pbkdf2-password": "^1.2"'),
        ("a.sh", 'pwd="/tmp"'),
        ("a.html", '<input type="password" name="pw">'),
        ("a.py", 'token = "abcde"'),
        ("a.py", 'bypass = "moses"'),
        ("notes.md", "password: short"),
    ],
)
def test_short_values_that_are_not_passwords(path, line):
    assert warnings(line, path) == []


def test_envrc_is_read_as_a_settings_file():
    assert warnings(f"export DB_PASSWORD={V}", ".envrc") == [("secret-variable", False)]
    assert scan_filename(".envrc") is None


@pytest.mark.parametrize(
    "line",
    [
        f"curl -u admin:{V} https://example.com",
        f'curl -s --user "admin:{V}" https://example.com',
        f"curl https://example.com -uadmin:{V}",
        f"RUN curl --user=admin:{V} https://example.com",
    ],
)
def test_curl_passwords_block(line):
    assert warnings(line, "deploy.sh") == [("curl-password", False)]


@pytest.mark.parametrize(
    "line",
    [
        "curl -u $USER:$PASS https://example.com",
        'curl -u "admin:${PASS}" https://example.com',
        "curl -u username:password https://example.com",
        "curl -u admin https://example.com:8080/path",
        "curl -u admin: https://example.com",
        "curl https://example.com && docker run -u 1000:1000 app",
    ],
)
def test_harmless_curl_is_ignored(line):
    assert warnings(line, "deploy.sh") == []
