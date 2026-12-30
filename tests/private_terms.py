"""Load optional private terms for sanitization tests."""

import os

PRIVATE_TERMS_FILENAME = ".private-terms"


def repo_root():
    """Return the repository root directory."""
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def private_terms_path():
    """Return the path to the optional .private-terms file."""
    return os.path.join(repo_root(), PRIVATE_TERMS_FILENAME)


def load_private_terms():
    """
    Load forbidden terms from .private-terms (one term per line).

    Blank lines and # comments are ignored. Matching is case-insensitive
    at the call site; terms are returned as stripped strings.

    Returns:
        A list of terms, or None if the file is absent.
    """
    path = private_terms_path()
    if not os.path.isfile(path):
        return None

    terms = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            terms.append(line)
    return terms
