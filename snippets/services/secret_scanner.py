from dataclasses import dataclass
import hashlib
import math
import re


@dataclass(frozen=True)
class SecretFinding:
    category: str
    line_number: int
    explanation: str
    severity: str
    masked_preview: str


_PLACEHOLDER_MARKERS = (
    'your-',
    'your_',
    'your ',
    'example',
    'sample',
    'dummy',
    'placeholder',
    'changeme',
    'change-me',
    'change_me',
    'replace-me',
    'replace_me',
    'replace-with',
    'replace_with',
    'insert-here',
    'insert_here',
    'put-your',
    'enter-your',
    'fill-in',
    '_here',
    '-here',
    'tutorial',
    'mock_',
    'mock-',
    'fake_',
    'fake-',
    'not-a-secret',
    'not_a_secret',
    'akiaiosfodnn7example',
)

_TUTORIAL_PASSWORDS = frozenset({
    'password',
    'passwd',
    'pass',
    'secret',
    '123456',
    '12345678',
    '123456789',
    'admin',
    'root',
    'test',
    'testing',
    'demo',
    'user',
    'guest',
    'postgres',
    'mysql',
    'qwerty',
    'letmein',
})

_NON_SECRET_LITERAL_VALUES = frozenset({
    'true',
    'false',
    'none',
    'null',
    'undefined',
    'localhost',
    '127.0.0.1',
})

_PRIVATE_KEY_RE = re.compile(
    r'-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----'
)
_AWS_ACCESS_KEY_RE = re.compile(r'\b((?:AKIA|ASIA)[0-9A-Z]{16})\b')
_AWS_SECRET_ASSIGN_RE = re.compile(
    r'(?i)\b(aws[_-]?secret[_-]?(?:access[_-]?)?key)\b\s*(?<![=!<>])[:=](?!=)\s*[\'"]?([A-Za-z0-9/+=]{24,48})[\'"]?'
)
_GOOGLE_API_KEY_RE = re.compile(r'\b(AIza[0-9A-Za-z\-_]{35})\b')
_AZURE_KEY_RE = re.compile(
    r'(?i)\b(AccountKey|SharedAccessKey)\s*=\s*([A-Za-z0-9+/=]{20,})'
)
_GITHUB_TOKEN_RE = re.compile(
    r'\b(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b'
)
_STRIPE_TOKEN_RE = re.compile(
    r'\b((?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,})\b'
)
_SLACK_TOKEN_RE = re.compile(
    r'\b(xox[baprs]-[0-9A-Za-z-]{10,})\b'
)
_AI_PLATFORM_TOKEN_RE = re.compile(
    r'\b(sk-ant-[A-Za-z0-9\-_]{20,}|sk-(?:proj-)?[A-Za-z0-9\-_]{20,}|hf_[A-Za-z0-9]{20,})\b'
)
_JWT_RE = re.compile(
    r'\b(eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})\b'
)
_AUTH_HEADER_RE = re.compile(
    r'(?i)\b(Authorization)\b\s*(?<![=!<>])[:=](?!=)\s*[\'"]?(?:Bearer|Basic|Token)\s+([A-Za-z0-9\-._~+/=]{8,})[\'"]?'
)
_DB_URI_RE = re.compile(
    r'(?i)\b((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|mssql)://)([^\s:/\'"`]+):([^\s@\'"`]+)@([^\s\'"`]+)'
)
_DB_PASSWORD_ASSIGN_RE = re.compile(
    r'(?i)\b(DB_PASSWORD|DATABASE_PASSWORD|PGPASSWORD|MYSQL_PWD)\b\s*(?<![=!<>])[:=](?!=)\s*(?:[\'"]([^\'"\n]{4,})[\'"]|([^\s\'"`;,#()]{4,}))'
)
_API_KEY_ASSIGN_RE = re.compile(
    r'(?i)\b([A-Z0-9_]*(?:API_KEY|APIKEY|API_SECRET|SECRET_KEY|CLIENT_SECRET|PRIVATE_KEY|ACCESS_KEY|AUTH_TOKEN|ACCESS_TOKEN|REFRESH_TOKEN|SIGNING_SECRET|WEBHOOK_SECRET))\b\s*(?<![=!<>])[:=](?!=)\s*(?:[\'"]([^\'"\n]{6,})[\'"]|([A-Za-z0-9_\-./+=]{8,}))'
)
_PASSWORD_ASSIGN_RE = re.compile(
    r'(?i)\b([A-Z0-9_]*(?:PASSWORD|PASSWD|PWD|DB_PASS|ADMIN_PASS|USER_PASS))\b\s*(?<![=!<>])[:=](?!=)\s*(?:[\'"]([^\'"\n]{6,})[\'"]|([^\s\'"`;,#()]{8,}))'
)
_CONTEXTUAL_SECRET_KEY_RE = re.compile(
    r'(?i)\b(secret|token|auth|credential|key|salt|bearer)\b'
)
_QUOTED_HIGH_ENTROPY_RE = re.compile(r'[\'"]([A-Za-z0-9_\-./+=]{16,})[\'"]')


def _shannon_entropy(value):
    if not value:
        return 0.0
    length = len(value)
    counts = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _is_placeholder_value(value):
    if not value:
        return True
    cleaned = value.strip()
    if len(cleaned) < 4:
        return True
    lower = cleaned.lower()

    if lower in _NON_SECRET_LITERAL_VALUES or lower in _TUTORIAL_PASSWORDS:
        return True

    if any(marker in lower for marker in _PLACEHOLDER_MARKERS):
        return True

    if (
        (cleaned.startswith('<') and cleaned.endswith('>'))
        or ('${' in cleaned and '}' in cleaned)
        or ('{{' in cleaned and '}}' in cleaned)
    ):
        return True

    # Repeated single character or simple mock sequences like xxxx / 000000
    unique_chars = set(lower)
    if len(unique_chars) <= 2:
        return True
    if 'xxxx' in lower or '****' in lower or '....' in lower:
        return True
    if lower.startswith(('http://', 'https://', '/static/', '/api/')):
        return True
    if re.fullmatch(r'[0-9]+', cleaned) and cleaned in ('123456', '12345678', '123456789', '000000'):
        return True

    return False


def _mask_token_prefix(token, prefix_len=4):
    cleaned = (token or '').strip()
    if len(cleaned) <= prefix_len + 2:
        return '********'
    return f'{cleaned[:prefix_len]}****'


def _mask_assignment(key_name):
    return f'{key_name} = "********"'


def _scan_line(line, line_number, *, location_suffix=''):
    findings = []
    seen_categories = set()

    def add_finding(category, explanation, severity, masked_preview):
        if category in seen_categories:
            return
        seen_categories.add(category)
        findings.append(
            SecretFinding(
                category=category,
                line_number=line_number,
                explanation=f'{explanation}{location_suffix}',
                severity=severity,
                masked_preview=masked_preview,
            )
        )

    if _PRIVATE_KEY_RE.search(line):
        add_finding(
            'Private Key',
            'Detected a private key header marker.',
            'high',
            '-----BEGIN *** PRIVATE KEY-----',
        )

    aws_key_match = _AWS_ACCESS_KEY_RE.search(line)
    if aws_key_match and not _is_placeholder_value(aws_key_match.group(1)):
        add_finding(
            'Cloud Credentials',
            'Detected an AWS access key ID.',
            'high',
            _mask_token_prefix(aws_key_match.group(1), 4),
        )

    aws_secret_match = _AWS_SECRET_ASSIGN_RE.search(line)
    if aws_secret_match and not _is_placeholder_value(aws_secret_match.group(2)):
        add_finding(
            'Cloud Credentials',
            'Detected an AWS secret access key assignment.',
            'high',
            _mask_assignment(aws_secret_match.group(1)),
        )

    google_key_match = _GOOGLE_API_KEY_RE.search(line)
    if google_key_match and not _is_placeholder_value(google_key_match.group(1)):
        add_finding(
            'Cloud Credentials',
            'Detected a Google API key pattern.',
            'high',
            _mask_token_prefix(google_key_match.group(1), 4),
        )

    azure_match = _AZURE_KEY_RE.search(line)
    if azure_match and not _is_placeholder_value(azure_match.group(2)):
        add_finding(
            'Cloud Credentials',
            'Detected an Azure storage or shared access key.',
            'high',
            _mask_assignment(azure_match.group(1)),
        )

    for token_re, prefix_len, label in (
        (_GITHUB_TOKEN_RE, 4, 'GitHub personal access token'),
        (_STRIPE_TOKEN_RE, 7, 'Stripe secret key'),
        (_SLACK_TOKEN_RE, 5, 'Slack access token'),
        (_AI_PLATFORM_TOKEN_RE, 4, 'API access token'),
        (_JWT_RE, 4, 'JSON Web Token (JWT)'),
    ):
        match = token_re.search(line)
        if match and not _is_placeholder_value(match.group(1)):
            add_finding(
                'Access Token',
                f'Detected a {label}.',
                'high',
                _mask_token_prefix(match.group(1), prefix_len),
            )
            break

    auth_match = _AUTH_HEADER_RE.search(line)
    if auth_match and not _is_placeholder_value(auth_match.group(2)):
        add_finding(
            'Authentication Token',
            'Detected a hardcoded Authorization credential.',
            'high',
            'Authorization: ****',
        )

    db_uri_match = _DB_URI_RE.search(line)
    if db_uri_match and not _is_placeholder_value(db_uri_match.group(3)):
        scheme, _user, _pwd, host_part = db_uri_match.groups()
        safe_host = host_part.split('/')[0]
        add_finding(
            'Database Credentials',
            'Detected database connection credentials in a URI.',
            'high',
            f'{scheme}***:***@{safe_host}/***',
        )

    db_pwd_match = _DB_PASSWORD_ASSIGN_RE.search(line)
    if db_pwd_match:
        val = db_pwd_match.group(2) or db_pwd_match.group(3) or ''
        if not _is_placeholder_value(val):
            add_finding(
                'Database Credentials',
                'Detected a database password assignment.',
                'high',
                _mask_assignment(db_pwd_match.group(1)),
            )

    api_assign_match = _API_KEY_ASSIGN_RE.search(line)
    if api_assign_match:
        val = api_assign_match.group(2) or api_assign_match.group(3) or ''
        if not _is_placeholder_value(val):
            add_finding(
                'API Key',
                'Detected a hardcoded API key or secret key assignment.',
                'high',
                _mask_assignment(api_assign_match.group(1)),
            )

    pwd_assign_match = _PASSWORD_ASSIGN_RE.search(line)
    if pwd_assign_match:
        val = pwd_assign_match.group(2) or pwd_assign_match.group(3) or ''
        if not _is_placeholder_value(val):
            add_finding(
                'Password Assignment',
                'Detected a hardcoded password assignment.',
                'medium',
                _mask_assignment(pwd_assign_match.group(1)),
            )

    # Contextual entropy fallback: only inspect quoted literals on lines with secret-like identifiers
    if not findings and _CONTEXTUAL_SECRET_KEY_RE.search(line):
        for q_match in _QUOTED_HIGH_ENTROPY_RE.finditer(line):
            candidate = q_match.group(1)
            if _is_placeholder_value(candidate):
                continue
            has_mixed_classes = (
                any(c.islower() for c in candidate)
                and (any(c.isupper() for c in candidate) or any(c.isdigit() for c in candidate))
            )
            if has_mixed_classes and _shannon_entropy(candidate) >= 3.5:
                add_finding(
                    'High-Entropy Secret',
                    'Detected a high-entropy string near a sensitive variable name.',
                    'medium',
                    _mask_token_prefix(candidate, 3),
                )
                break

    return findings


def scan_code_for_secrets(code, description=''):
    """Scan snippet code (and optional description) and return masked SecretFinding entries."""
    findings = []
    for idx, line in enumerate((code or '').splitlines(), start=1):
        if line.strip():
            findings.extend(_scan_line(line, idx))

    if description and description.strip():
        for idx, line in enumerate(description.splitlines(), start=1):
            if line.strip():
                findings.extend(
                    _scan_line(line, idx, location_suffix=' (Found in description)')
                )

    return findings


def compute_scan_digest(code, description=''):
    """Compute a deterministic digest of the scanned content for confirmation verification."""
    payload = f'{code or ""}\x00{description or ""}'.encode('utf-8')
    return hashlib.sha256(payload).hexdigest()
