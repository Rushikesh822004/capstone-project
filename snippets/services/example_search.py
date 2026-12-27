import hashlib
from django.db.models import Exists, OuterRef


def normalize_example_text(value):
    """
    Normalize example input/expected output deterministically for Search by Example.

    - Converts CRLF/CR line endings to LF.
    - Strips trailing spaces/tabs on each line.
    - Strips leading and trailing whitespace around the full example block
      while preserving internal indentation/spacing and line breaks.
    """
    if value is None:
        return ''
    text = str(value).replace('\r\n', '\n').replace('\r', '\n')
    lines = [line.rstrip(' \t') for line in text.split('\n')]
    return '\n'.join(lines).strip()


def compute_example_hash(value):
    """Return a fixed-width SHA-256 hex digest of normalized example text."""
    normalized = normalize_example_text(value)
    return hashlib.sha256(normalized.encode('utf-8')).hexdigest()


def search_public_snippets_by_example(base_queryset, example_input, example_output, *, language=''):
    """
    Filter public snippets in the database using indexed normalized test-case hashes.

    Never executes user snippet code and strictly enforces ``is_public=True``.
    """
    from snippets.models import SnippetTestCase

    input_hash = compute_example_hash(example_input)
    expected_hash = compute_example_hash(example_output)

    matching_tests = SnippetTestCase.objects.filter(
        snippet=OuterRef('pk'),
        snippet__is_public=True,
        normalized_input_hash=input_hash,
        normalized_expected_hash=expected_hash,
    )
    qs = base_queryset.filter(is_public=True).filter(Exists(matching_tests))
    if language:
        qs = qs.filter(language=language)
    return qs.order_by('-verified_at', '-updated_at', '-id')


def attach_matching_examples(page_snippets, example_input, example_output):
    """Attach the matching public SnippetTestCase for each snippet on the current page."""
    from snippets.models import SnippetTestCase

    items = list(page_snippets)
    if not items:
        return

    input_hash = compute_example_hash(example_input)
    expected_hash = compute_example_hash(example_output)
    snippet_ids = [item.pk for item in items]

    matched_by_snippet = {}
    matching_qs = SnippetTestCase.objects.filter(
        snippet_id__in=snippet_ids,
        snippet__is_public=True,
        normalized_input_hash=input_hash,
        normalized_expected_hash=expected_hash,
    ).order_by('created_at', 'id')
    for tc in matching_qs:
        if tc.snippet_id not in matched_by_snippet:
            matched_by_snippet[tc.snippet_id] = tc

    for item in items:
        item.matched_example = matched_by_snippet.get(item.pk)
