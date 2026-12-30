"""Tests to verify complete sanitization of personal references."""

import os
import unittest
import subprocess

try:
    from .private_terms import load_private_terms, repo_root, PRIVATE_TERMS_FILENAME
except ImportError:
    from private_terms import load_private_terms, repo_root, PRIVATE_TERMS_FILENAME


class TestSanitization(unittest.TestCase):
    """Verify no private terms from .private-terms exist in the codebase."""

    EXCLUDED_DIRS = [
        ".git",
        "__pycache__",
        "_ref",
        "node_modules",
    ]

    EXCLUDED_PATTERNS = [
        "*.tar.gz",
        "*.zip",
        "*.deb",
        "*.pyc",
        PRIVATE_TERMS_FILENAME,
    ]

    @classmethod
    def setUpClass(cls):
        """Find the repository root."""
        cls.repo_root = repo_root()

    def _require_terms(self):
        """Load private terms or skip if .private-terms is absent."""
        terms = load_private_terms()
        if terms is None:
            self.skipTest(
                f"{PRIVATE_TERMS_FILENAME} not found; "
                "skipping private-term sanitization checks"
            )
        return terms

    def _match_location(self, line):
        """
        Extract path:lineno from a grep -n line without including matched text.
        """
        # Format: path:lineno:content — content may contain the term, so drop it.
        parts = line.split(":", 2)
        if len(parts) >= 2 and parts[1].isdigit():
            return f"{parts[0]}:{parts[1]}"
        return parts[0]

    def _search_term(self, term):
        """
        Search for a term in the repository.
        Returns list of path:lineno locations (no matched text).
        """
        exclude_args = []
        for d in self.EXCLUDED_DIRS:
            exclude_args.extend(["--exclude-dir", d])
        for pattern in self.EXCLUDED_PATTERNS:
            exclude_args.extend(["--exclude", pattern])

        try:
            result = subprocess.run(
                ["grep", "-r", "-i", "-n"] + exclude_args + [term, self.repo_root],
                capture_output=True,
                text=True,
                timeout=30,
            )
        except subprocess.TimeoutExpired:
            self.fail("Private-term search timed out")
        except FileNotFoundError:
            self.skipTest("grep not available")

        locations = []
        for line in result.stdout.strip().split("\n"):
            if not line or ":" not in line:
                continue
            # Skip test helper / sanitization / driver personal-ref test sources
            if "/tests/test_sanitization.py:" in line:
                continue
            if "/tests/test_drivers.py:" in line:
                continue
            if "/tests/private_terms.py:" in line:
                continue
            if "/_ref/" in line:
                continue
            if "/.git/" in line:
                continue
            locations.append(self._match_location(line))
        return locations

    def test_no_private_terms_in_repository(self):
        """No terms from .private-terms should appear in the repository."""
        terms = self._require_terms()
        violations = []
        for term in terms:
            for location in self._search_term(term):
                violations.append(location)

        if violations:
            # Deduplicate while preserving order; never print the term itself.
            seen = set()
            unique = []
            for loc in violations:
                if loc not in seen:
                    seen.add(loc)
                    unique.append(loc)
            self.fail(
                "Forbidden term from .private-terms found in:\n"
                + "\n".join(unique[:20])
            )


class TestFileStructure(unittest.TestCase):
    """Verify expected file structure exists."""

    @classmethod
    def setUpClass(cls):
        cls.repo_root = repo_root()

    def test_panel_app_exists(self):
        """panel/app.py should exist."""
        path = os.path.join(self.repo_root, "panel", "app.py")
        self.assertTrue(os.path.exists(path), f"Missing: {path}")

    def test_drivers_base_exists(self):
        """panel/drivers/base.py should exist."""
        path = os.path.join(self.repo_root, "panel", "drivers", "base.py")
        self.assertTrue(os.path.exists(path), f"Missing: {path}")

    def test_dns_server_exists(self):
        """dns/kvn-dns.py should exist."""
        path = os.path.join(self.repo_root, "dns", "kvn-dns.py")
        self.assertTrue(os.path.exists(path), f"Missing: {path}")

    def test_compose_exists(self):
        """compose.yaml should exist."""
        path = os.path.join(self.repo_root, "compose.yaml")
        self.assertTrue(os.path.exists(path), f"Missing: {path}")

    def test_readme_exists(self):
        """README.md should exist."""
        path = os.path.join(self.repo_root, "README.md")
        self.assertTrue(os.path.exists(path), f"Missing: {path}")

    def test_contributing_exists(self):
        """CONTRIBUTING.md should exist."""
        path = os.path.join(self.repo_root, "CONTRIBUTING.md")
        self.assertTrue(os.path.exists(path), f"Missing: {path}")

    def test_gitignore_exists(self):
        """.gitignore should exist."""
        path = os.path.join(self.repo_root, ".gitignore")
        self.assertTrue(os.path.exists(path), f"Missing: {path}")


if __name__ == "__main__":
    unittest.main()
