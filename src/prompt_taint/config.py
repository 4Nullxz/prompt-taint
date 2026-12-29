"""Scanner defaults and bounded processing limits."""

DEFAULT_MAX_FILE_SIZE = 1024 * 1024
MAX_SNIPPET_LENGTH = 180
CORRELATION_LINE_WINDOW = 2
BASE64_MIN_LENGTH = 32

IGNORED_DIRECTORIES = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "env",
        "__pycache__",
        "node_modules",
        ".tox",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".cache",
        "build",
        "dist",
        "site-packages",
    }
)
