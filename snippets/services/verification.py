import hashlib
import json
from django.core import signing
from django.db import transaction
from django.utils import timezone

from .secret_scanner import scan_code_for_secrets

SUPPORTED_VERIFICATION_LANGUAGES = frozenset({'javascript'})

EXECUTION_TIMEOUT_MS = 2000
MAX_TEST_INPUT_CHARS = 10_000
MAX_TEST_EXPECTED_CHARS = 10_000
MAX_TEST_OUTPUT_CHARS = 10_000
MAX_ERROR_MESSAGE_CHARS = 300
CHALLENGE_MAX_AGE_SECONDS = 300
CHALLENGE_SALT = 'snippets.verified_snippet_challenge.v1'


def is_supported_verification_language(language):
    return (language or '').strip().lower() in SUPPORTED_VERIFICATION_LANGUAGES


def normalize_output(value):
    """
    Normalize output text for deterministic comparison across platforms.

    - Converts CRLF/CR newlines to LF.
    - Strips trailing spaces/tabs on each line.
    - Strips leading and trailing blank newlines.
    """
    if value is None:
        return ''
    text = str(value).replace('\r\n', '\n').replace('\r', '\n')
    lines = [line.rstrip(' \t') for line in text.split('\n')]
    return '\n'.join(lines).strip('\n')


def compare_outputs(actual_output, expected_output):
    return normalize_output(actual_output) == normalize_output(expected_output)


def compute_code_language_hash(code, language):
    payload = f'{language or ""}\x00{code or ""}'.encode('utf-8')
    return hashlib.sha256(payload).hexdigest()


def compute_required_tests_hash(snippet):
    if not snippet or not snippet.pk:
        return ''
    rows = list(
        snippet.test_cases.filter(is_required=True)
        .order_by('created_at', 'id')
        .values_list('id', 'input_data', 'expected_output')
    )
    if not rows:
        return ''
    serialized = json.dumps(
        [[pk, inp, exp] for pk, inp, exp in rows],
        separators=(',', ':'),
        ensure_ascii=False,
    )
    return hashlib.sha256(serialized.encode('utf-8')).hexdigest()


def compute_verification_fingerprint(snippet):
    code_hash = compute_code_language_hash(snippet.code, snippet.language)
    suite_hash = compute_required_tests_hash(snippet)
    if not suite_hash:
        return ''
    return hashlib.sha256(f'{code_hash}:{suite_hash}'.encode('utf-8')).hexdigest()


def sanitize_execution_text(text, max_chars=MAX_TEST_OUTPUT_CHARS):
    """Mask any line resembling a credential or secret before persisting/displaying output."""
    if not text:
        return ''
    clipped = str(text)[:max_chars]
    findings = scan_code_for_secrets(clipped)
    if not findings:
        return clipped
    flagged_lines = {item.line_number for item in findings}
    safe_lines = [
        '[REDACTED: potential secret hidden from execution output]'
        if idx in flagged_lines
        else line
        for idx, line in enumerate(clipped.splitlines(), start=1)
    ]
    return '\n'.join(safe_lines)[:max_chars]


def build_verification_challenge(snippet, user_id):
    """Create a server-signed challenge tying a test run to current snippet + required tests."""
    fingerprint = compute_verification_fingerprint(snippet)
    payload = {
        'snippet_pk': snippet.pk,
        'user_id': user_id,
        'code_hash': compute_code_language_hash(snippet.code, snippet.language),
        'suite_hash': compute_required_tests_hash(snippet),
        'fingerprint': fingerprint,
    }
    return signing.dumps(payload, salt=CHALLENGE_SALT)


def validate_verification_challenge(token, snippet, user_id):
    """Verify signed challenge token and confirm snippet code/language/required tests have not changed."""
    if not token or not isinstance(token, str):
        raise ValueError('Missing verification run challenge token.')
    try:
        payload = signing.loads(token, salt=CHALLENGE_SALT, max_age=CHALLENGE_MAX_AGE_SECONDS)
    except signing.SignatureExpired as exc:
        raise ValueError('Verification run expired. Please run the test suite again.') from exc
    except signing.BadSignature as exc:
        raise ValueError('Invalid verification run challenge token.') from exc

    if payload.get('snippet_pk') != snippet.pk or payload.get('user_id') != user_id:
        raise ValueError('Verification challenge does not match this snippet or user.')

    expected_code_hash = compute_code_language_hash(snippet.code, snippet.language)
    expected_suite_hash = compute_required_tests_hash(snippet)
    if not expected_suite_hash:
        raise ValueError('Add at least one required test case before verifying this snippet.')

    if (
        payload.get('code_hash') != expected_code_hash
        or payload.get('suite_hash') != expected_suite_hash
        or payload.get('fingerprint') != compute_verification_fingerprint(snippet)
    ):
        raise ValueError('Snippet code, language, or required test cases changed. Re-run tests to verify.')


def is_snippet_verified(snippet):
    """Authoritative check confirming stored hashes match current code, language, and passing required tests."""
    if not snippet or not snippet.pk:
        return False
    if not is_supported_verification_language(snippet.language):
        return False
    if not snippet.verified_at or not snippet.verification_code_hash or not snippet.verification_suite_hash:
        return False

    current_code_hash = compute_code_language_hash(snippet.code, snippet.language)
    if snippet.verification_code_hash != current_code_hash:
        return False

    current_suite_hash = compute_required_tests_hash(snippet)
    if not current_suite_hash or snippet.verification_suite_hash != current_suite_hash:
        return False

    required_statuses = list(
        snippet.test_cases.filter(is_required=True).values_list('last_status', flat=True)
    )
    if not required_statuses:
        return False
    return all(status == 'passed' for status in required_statuses)


def get_verification_summary(snippet):
    """Return structured status counts and authoritative verified state for templates."""
    cases = list(snippet.test_cases.all())
    required_cases = [tc for tc in cases if tc.is_required]
    optional_cases = [tc for tc in cases if not tc.is_required]

    passed_count = sum(1 for tc in cases if tc.last_status == 'passed')
    failed_count = sum(1 for tc in cases if tc.last_status == 'failed')
    error_count = sum(1 for tc in cases if tc.last_status == 'error')
    not_run_count = sum(1 for tc in cases if tc.last_status == 'not_run')

    req_passed = sum(1 for tc in required_cases if tc.last_status == 'passed')
    req_total = len(required_cases)
    opt_passed = sum(1 for tc in optional_cases if tc.last_status == 'passed')
    opt_failed = sum(1 for tc in optional_cases if tc.last_status in {'failed', 'error'})

    verified = is_snippet_verified(snippet)
    return {
        'supported': is_supported_verification_language(snippet.language),
        'verified': verified,
        'total_count': len(cases),
        'required_total': req_total,
        'required_passed': req_passed,
        'optional_total': len(optional_cases),
        'optional_passed': opt_passed,
        'optional_issues': opt_failed,
        'passed_count': passed_count,
        'failed_count': failed_count,
        'error_count': error_count,
        'not_run_count': not_run_count,
        'verified_at': snippet.verified_at if verified else None,
    }


def evaluate_and_record_verification(snippet, user_id, challenge_token, submitted_results):
    """
    Independently evaluate raw test execution evidence against authoritative DB test cases.

    Client-supplied pass/fail flags or hashes are never trusted or consumed.
    """
    if not is_supported_verification_language(snippet.language):
        raise ValueError(f'Automated verification is not supported for {snippet.get_language_display()}.')

    validate_verification_challenge(challenge_token, snippet, user_id)

    if not isinstance(submitted_results, list):
        raise ValueError('Submitted test results must be a list.')

    all_cases = list(snippet.test_cases.order_by('created_at', 'id'))
    if not all_cases:
        raise ValueError('Add at least one required test case before running verification.')

    required_cases = [tc for tc in all_cases if tc.is_required]
    if not required_cases:
        raise ValueError('At least one required test case is needed to verify a snippet.')

    by_id = {}
    for entry in submitted_results:
        if not isinstance(entry, dict):
            raise ValueError('Each test result entry must be an object.')
        try:
            tc_id = int(entry.get('test_case_id'))
        except (TypeError, ValueError) as exc:
            raise ValueError('Invalid test_case_id in verification submission.') from exc
        if tc_id in by_id:
            raise ValueError('Duplicate test_case_id in verification submission.')
        by_id[tc_id] = entry

    expected_ids = {tc.pk for tc in all_cases}
    if set(by_id.keys()) != expected_ids:
        raise ValueError('Verification submission must include raw results for every test case on this snippet.')

    now = timezone.now()
    evaluated_rows = []
    all_required_passed = True

    with transaction.atomic():
        for tc in all_cases:
            raw = by_id[tc.pk]
            exec_status = raw.get('status')
            if exec_status not in {'ok', 'error', 'timeout'}:
                raise ValueError('Invalid execution status in verification submission.')

            raw_output = raw.get('actual_output', '')
            if raw_output is None:
                raw_output = ''
            if not isinstance(raw_output, str):
                raise ValueError('actual_output must be a string.')
            if len(raw_output) > MAX_TEST_OUTPUT_CHARS:
                raise ValueError(f'Output exceeds maximum limit of {MAX_TEST_OUTPUT_CHARS:,} characters.')

            raw_error = raw.get('error_message', '')
            if raw_error is None:
                raw_error = ''
            if not isinstance(raw_error, str):
                raise ValueError('error_message must be a string.')

            safe_output = sanitize_execution_text(raw_output, MAX_TEST_OUTPUT_CHARS)
            safe_error = sanitize_execution_text(raw_error, MAX_ERROR_MESSAGE_CHARS).splitlines()[0] if raw_error else ''

            if exec_status == 'timeout':
                final_status = 'error'
                final_output = safe_output
                final_error = safe_error or f'Execution timed out after {EXECUTION_TIMEOUT_MS}ms.'
            elif exec_status == 'error':
                final_status = 'error'
                final_output = safe_output
                final_error = safe_error or 'Runtime error during execution.'
            else:
                final_output = safe_output
                final_error = ''
                if compare_outputs(safe_output, tc.expected_output):
                    final_status = 'passed'
                else:
                    final_status = 'failed'

            if tc.is_required and final_status != 'passed':
                all_required_passed = False

            tc.last_status = final_status
            tc.last_actual_output = final_output
            tc.last_error_message = final_error
            tc.last_run_at = now
            tc.save(
                update_fields=[
                    'last_status',
                    'last_actual_output',
                    'last_error_message',
                    'last_run_at',
                ]
            )

            evaluated_rows.append({
                'test_case_id': tc.pk,
                'is_required': tc.is_required,
                'status': final_status,
                'actual_output': final_output,
                'expected_output': tc.expected_output,
                'error_message': final_error,
            })

        if all_required_passed:
            snippet.verification_code_hash = compute_code_language_hash(snippet.code, snippet.language)
            snippet.verification_suite_hash = compute_required_tests_hash(snippet)
            snippet.verified_at = now
        else:
            snippet.verification_code_hash = ''
            snippet.verification_suite_hash = ''
            snippet.verified_at = None

        snippet.save(
            update_fields=[
                'verification_code_hash',
                'verification_suite_hash',
                'verified_at',
            ]
        )

    summary = get_verification_summary(snippet)
    return {
        'verified': summary['verified'],
        'verified_at': snippet.verified_at.isoformat() if summary['verified'] and snippet.verified_at else None,
        'summary': summary,
        'results': evaluated_rows,
    }
