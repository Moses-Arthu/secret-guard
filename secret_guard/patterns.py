"""What counts as a secret. Add your own rules to RULES or RISKY_FILES."""

import re
from dataclasses import dataclass
from typing import Callable, Optional


@dataclass(frozen=True)
class Rule:
    """The regex may define a `secret` group; otherwise the whole match is the secret."""

    id: str
    description: str
    regex: "re.Pattern[str]"
    # Optional second check on the secret; return False to ignore the match.
    check: Optional[Callable[[str], bool]] = None
    # True warns without blocking the commit.
    warn: bool = False
    # The variable this secret belongs to, when it is known in advance.
    name: str = ""


PLACEHOLDER = re.compile(
    r"<.*>|\$\{.*|\$\(.*|\$[A-Z_][A-Z0-9_]*|\{\{.*|%\(.*|\{[\w.]*\}|\*{3,}"
    r"|(?i:x{4,}|your[-_].*|change[-_]?me|placeholder|example|redacted|undefined)"
)


def is_real_value(value: str) -> bool:
    """False for stand-ins such as ${DB_PASSWORD} or changeme."""
    return not PLACEHOLDER.fullmatch(value)


# Lengths and first digits used by Visa, Mastercard, Amex, Diners, JCB and Discover.
CARD_SHAPE = re.compile(
    r"4\d{12}(?:\d{3}){0,2}|5[1-5]\d{14}|2[2-7]\d{14}|3[47]\d{13}"
    r"|3(?:0[0-5]|[68]\d)\d{11}|35\d{14}|6(?:011|5\d\d|4[4-9]\d)\d{12,15}"
)
# Published by payment companies for testing, so safe to commit.
TEST_CARDS = {
    "4242424242424242", "4111111111111111", "4012888888881881", "4000056655665556",
    "4000000000000002", "5555555555554444", "5105105105105100", "5200828282828210",
    "2223003122003222", "378282246310005", "371449635398431", "6011111111111117",
    "6011000990139424", "30569309025904", "3056930009020004", "3530111333300000",
}


def is_real_card(value: str) -> bool:
    digits = re.sub(r"\D", "", value)
    if digits in TEST_CARDS or not CARD_SHAPE.fullmatch(digits):
        return False
    total = 0  # Luhn checksum
    for index, char in enumerate(reversed(digits)):
        number = int(char) * (2 if index % 2 else 1)
        total += number - 9 if number > 9 else number
    return total % 10 == 0


RULES = [
    Rule("aws-access-key", "AWS access key", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")),
    Rule(
        "github-token",
        "GitHub token",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})"),
    ),
    Rule("gitlab-token", "GitLab token", re.compile(r"\bglpat-[\w-]{20,}")),
    Rule("slack-token", "Slack token", re.compile(r"\bxox[abeoprs]-[\w-]{10,}")),
    Rule(
        "slack-webhook",
        "Slack webhook URL",
        re.compile(r"https://hooks\.slack\.com/services/[A-Za-z0-9/]{20,}"),
    ),
    Rule("stripe-key", "Stripe key", re.compile(r"\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,}")),
    Rule("google-api-key", "Google API key", re.compile(r"\bAIza[\w-]{35}")),
    Rule(
        "ai-api-key",
        "AI provider API key (sk-...)",
        re.compile(r"\bsk-(?=[\w-]*\d)[\w-]{20,}"),
    ),
    Rule(
        "jwt",
        "JSON Web Token",
        re.compile(r"\beyJ[\w-]{10,}\.eyJ[\w-]{10,}\.[\w-]{10,}"),
    ),
    Rule(
        "private-key",
        "Private key",
        re.compile(r"-----BEGIN (?:[A-Z]+ ){0,3}PRIVATE KEY(?: BLOCK)?-----"),
    ),
    Rule(
        "database-url",
        "Database URL containing a password",
        re.compile(
            r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb|rediss?|amqps?|mssql)(?:\+\w+)?"
            r"://[^\s:/@\"']*:(?P<secret>[^\s@\"'/]+)@"
        ),
        check=is_real_value,
    ),
    Rule(
        "db-password",
        "Database password typed into getConnection()",
        re.compile(
            r"\bgetConnection\(\s*[^,()]{1,200},\s*[^,()]{1,100},\s*\"(?P<secret>[^\"\s]{6,})\"\s*\)"
        ),
        check=is_real_value,
    ),
    Rule(
        "curl-password",
        "Password typed into a curl command",
        re.compile(
            r"\bcurl\s[^|;&]{0,300}?(?<=\s)(?:-u|--user)[=\s]{0,3}[\"']?[^\s:\"'$]{1,80}:"
            r"(?P<secret>[^\s\"'$]{3,})"
        ),
        check=lambda value: is_real_value(value)
        and value.lower() not in ("password", "passwd", "pass", "token", "secret"),
    ),
    Rule(
        "azure-storage-key",
        "Azure storage key",
        # The excluded key is the public one built into Microsoft's local emulator.
        re.compile(r"AccountKey\s*=\s*(?P<secret>(?!Eby8vdM02xNO)[A-Za-z0-9+/]{86}==)"),
    ),
    Rule(
        "azure-app-password",
        "Azure app password",
        re.compile(r"(?<![\w~.-])[\w~.]{3}\dQ~[\w~.-]{31,34}(?![\w~.-])"),
    ),
    Rule("digitalocean-token", "DigitalOcean token", re.compile(r"\bdo[opr]_v1_[a-f0-9]{64}\b")),
    Rule("npm-token", "npm token", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b")),
    Rule("pypi-token", "PyPI token", re.compile(r"\bpypi-[\w-]{50,}")),
    Rule("docker-token", "Docker token", re.compile(r"\bdckr_[po]at_[\w-]{20,}")),
    Rule(
        "flutterwave-key",
        "Flutterwave secret key",
        # developer.flutterwave.com/docs/authentication: FLWSECK_TEST-<32 characters>-X,
        # and only test keys have _TEST. Public keys (FLWPUBK) are safe to share.
        re.compile(r"\bFLWSECK(?:_TEST)?-[A-Za-z0-9]{32}-"),
        check=lambda value: "X" * 32 not in value.upper(),
    ),
    Rule(
        "sendgrid-key",
        "SendGrid API key",
        # Twilio's API reference: SG.<id>.<secret>, always 69 characters long.
        re.compile(r"\bSG\.[\w-]{1,64}\.[\w-]{1,64}(?![\w-])"),
        check=lambda value: len(value) == 69,
    ),
    Rule(
        "telegram-token",
        "Telegram bot token",
        # core.telegram.org/bots/api gives examples, not a length: 6 to 10 digits, a colon,
        # then 34 characters. Tokens in use have 35, so both are accepted.
        re.compile(r"(?:(?<![\w-])|(?<=/bot))\d{6,12}:[\w-]{34,35}(?![\w-])"),
    ),
    Rule(
        "card-number",
        "Payment card number",
        re.compile(r"(?<![\w.-])[2-6](?:[ -]?\d){12,18}(?![\w-]|\.\d)"),
        check=is_real_card,
    ),
]

# --- Sensitive-looking variables: EMAIL_PASS = "..." -------------------------

# Names that almost certainly hold a secret. These block the commit.
_SURE_NAME = (
    r"(?:[\w.-]{0,40}"
    r"(?:password|passwd|passphrase|pwd|secret|token|credential"
    r"|(?:api|access|private|encryption|signing)[._-]?key"
    r"|(?:master|app|auth|jwt|service|license)[_-]?key)"
    r"s?(?:\d+|[_-][\w-]{0,40}|(?-i:[A-Z])\w{0,40})?"
    r"|(?:[\w.-]{0,40}[._-])?pass)"
)
# Names that might hold one. These only warn, and only if the value has a digit,
# because code is full of lines like key = "username".
_VAGUE_NAME = r"(?:[\w.-]{0,40}[._-])?(?:key|auth|pin|salt|dsn)"

# No spaces, except for Gmail app passwords: abcd efgh ijkl mnop
_GMAIL = r"[a-z]{4}(?: [a-z]{4}){3}"


def _quoted(name: str) -> "re.Pattern[str]":
    """name = "value" in any kind of file, including type hints and JSON."""
    return re.compile(
        r"(?i)(?<![\w.-])(?P<name>" + name + r")[\"']?\]?\s*(?::\s*\w+\s*)?(?::=|=>|=|:)\s*"
        r"[bru]?(?P<quote>[\"'`])(?P<secret>[^\"'`\s]{6,}|" + _GMAIL + r")(?P=quote)"
    )


def _unquoted(name: str) -> "re.Pattern[str]":
    """NAME=value, only used for the file types in CONFIG_FILES."""
    return re.compile(
        r"(?i)^\s*(?:export\s+|env\s+|arg\s+|-\s+)?(?P<name>" + name + r")\s*[=:]\s*"
        r"(?P<secret>[^\s\"'`#]{6,}|" + _GMAIL + r")\s*(?:#.*)?$"
    )


SURE_QUOTED, SURE_UNQUOTED = _quoted(_SURE_NAME), _unquoted(_SURE_NAME)
VAGUE_QUOTED, VAGUE_UNQUOTED = _quoted(_VAGUE_NAME), _unquoted(_VAGUE_NAME)

# Other ways a named secret is written, common in Java projects.
_WORD = r"(?:password|passwd|passphrase|pwd|secret|token|(?:api|access|private|secret)[._-]?key)"
SURE_ANYWHERE = [
    re.compile(pattern)
    for pattern in (
        # config.setPassword("...") and builder.password("...")
        r"(?i)\.(?:(?:set|with)(?=\w)|(?=" + _WORD + r"\())(?P<name>\w{0,30}?" + _WORD + r")"
        r"\(\s*[\"'](?P<secret>[^\"'\s]{6,})[\"']\s*\)",
        # jdbc:postgresql://host/db?user=app&password=...
        r"(?i)[?&;](?P<name>password|passwd|pwd)=(?P<secret>[^&;\s\"'`<>]{6,})",
        # a real value used as the default: ${DB_PASS:...}
        r"(?i)\$\{(?P<name>[\w.-]{0,40}(?:" + _WORD + r"|[._-]pass)\d*):[-=]?(?![+?])(?P<secret>[^${}\s]{6,})\}",
        # <password>...</password>
        r"(?i)<(?P<name>" + _SURE_NAME + r")>\s*(?P<secret>[^<>\s]{6,})\s*</",
        # <property name="password" value="..."/>
        r"(?i)\b(?:name|key|id)\s*=\s*\"(?P<name>" + _SURE_NAME + r")\"\s+"
        r"value\s*=\s*\"(?P<secret>[^\"\s]{6,})\"",
    )
]

CONFIG_FILES = (
    ".env", ".env.*", "*.env", ".envrc", "*.ini", "*.cfg", "*.conf", "*.properties", "*.yml", "*.yaml",
    "*.tfvars", "*.sh", "dockerfile*",
)

# --- Short passwords, 3 to 5 characters. Only for names that end in a password word. ---

_PASSWORD_NAME = (
    r"(?P<name>(?:[\w.-]{0,40}(?:password|passwd|passphrase|pwd)"
    r"|(?:[\w.-]{0,40}[._-])?pass)\d*)"
)
_SHORT = r"(?P<secret>[^\s\"'`<>#/.(){}$][^\s\"'`<>#/(){}$]{2,4})"
SHORT_ANYWHERE = [
    re.compile(pattern)
    for pattern in (
        r"(?i)(?<![\w.-])" + _PASSWORD_NAME + r"[\"']?\]?\s*(?::\s*\w+\s*)?(?::=|=>|=|:)\s*"
        r"[bru]?(?P<quote>[\"'`])" + _SHORT + r"(?P=quote)",
        r"(?i)\.(?:set|with)" + _PASSWORD_NAME + r"\(\s*\"" + _SHORT + r"\"\s*\)",
        r"(?i)<" + _PASSWORD_NAME + r">" + _SHORT + r"</",
    )
]
SHORT_UNQUOTED = re.compile(
    r"(?i)^\s*(?:export\s+|env\s+|arg\s+|-\s+)?" + _PASSWORD_NAME + r"\s*[=:]\s*" + _SHORT
    + r"\s*(?:#.*)?$"
)
NOT_A_PASSWORD = re.compile(r"(?i)true|false|none|null|nil|text|x+|\*+|[\^~]?\d+(?:\.[\dx]+)+")
# Usually an example, so these only warn.
SAMPLE_WORD = re.compile(r"(?i)test\d*|foo|bar|baz|abc|pass\d*|pwd\d*")

# --- Possible passwords. These only warn, because ordinary writing looks similar. ---

# A quoted value with spaces and a digit. The name must end in a password word, so that
# PASSWORD_ERROR = "Wrong answer 3 times" does not count.
SPACED_PASSWORD = re.compile(
    r"(?i)(?<![\w.-])(?P<name>(?:[\w.-]{0,40}(?:password|passwd|passphrase|pwd)"
    r"|(?:[\w.-]{0,40}[._-])?pass)\d*)[\"']?\]?\s*(?::\s*\w+\s*)?(?::=|=>|=|:)\s*"
    r"[bru]?(?P<quote>[\"'`])(?P<secret>(?:(?!(?P=quote)).){6,80})(?P=quote)"
)
# Words found in messages about passwords, such as "Must be at least 8 characters".
_MESSAGE_WORDS = re.compile(
    r"(?i)\b(?:must|should|please|enter|use|your|password|passphrase|characters?|chars|letters"
    r"|digits|numbers|least|minimum|maximum|required|invalid|incorrect|wrong|expire[sd]?"
    r"|minutes|hours|days)\b"
)
# "${FIRST} and 2", or a string joined from parts: "password='" + value + "'"
_FILLED_IN_LATER = re.compile(r"\{[\w.]*\}|%[sd]|[\"'`]\s*\+|\+\s*[\"'`]")


def is_spaced_password(value: str) -> bool:
    return (
        " " in value.strip()
        and any(char.isdigit() for char in value)
        and not value.rstrip().endswith((".", "?", ":"))
        and not _MESSAGE_WORDS.search(value)
        and not _FILLED_IN_LATER.search(value)
    )


# A whole line such as password=value in notes, including Markdown: - **Password:** value
TEXT_FILES = ("*.txt", "*.md")
TEXT_PASSWORD = re.compile(
    r"(?i)^[\s>*`-]*(?:export\s+|set\s+)?(?P<name>" + _SURE_NAME + r")[*`]*\s*"
    r"(?P<sign>[=:])(?!=)[*`]*\s*(?P<secret>[^\s\"'`]{6,})[*`]*\s*$"
)


# Code examples: get_password(...), settings.DB_PASSWORD
_CODE = re.compile(r"[A-Za-z_][\w.]*\(.*|[A-Za-z_]+(?:\.[A-Za-z_]+)+,?")


def is_text_password(name: str, sign: str, value: str) -> bool:
    if not is_real_value(value) or _CODE.fullmatch(value):
        return False
    if value.rstrip(",;").lower() == name.lower():  # password = PASSWORD
        return False
    # "Password: required" is ordinary writing, so after a colon ask for a digit.
    return sign == "=" or any(char.isdigit() for char in value)


# Names that mention a secret without holding one: token_url, max_tokens, public_key
HARMLESS_NAME = re.compile(
    r"(?i)(?:url|uri|path|file|name|length|len|type|field|header|expiry|expires|ttl"
    r"|hint|label|pattern|regex|prefix|min|max|policy|limit|count|format|tokenizer"
    r"|(?:public|primary|foreign|sort|cache|partition)[_-]?key)$"
    r"|^(?:max|min|num|total)[_-]"
)

# --- Files that should not be committed, whatever they contain --------------

RISKY_FILES = {
    ".env": "environment files usually hold real passwords and keys",
    ".env.*": "environment files usually hold real passwords and keys",
    "*.pem": "it is a key or certificate file",
    "*.key": "it is a key file",
    "*.p12": "it is a key store",
    "*.pfx": "it is a key store",
    "*.jks": "it is a key store",
    "*.keystore": "it is a key store",
    "*.kdbx": "it is a password database",
    "id_rsa": "it is a private SSH key",
    "id_dsa": "it is a private SSH key",
    "id_ecdsa": "it is a private SSH key",
    "id_ed25519": "it is a private SSH key",
    ".netrc": "it stores login details",
    ".pgpass": "it stores database passwords",
    ".git-credentials": "it stores Git logins",
    "*.tfstate": "Terraform state often contains secrets in plain text",
}

# Templates are meant to be committed. Their contents are still scanned.
SAFE_FILES = ("*.example", "*.sample", "*.template", "*.dist")
