"""Safe, deterministic discovery and reading of supported text files."""

import os
from dataclasses import dataclass
from pathlib import Path

from prompt_taint.config import DEFAULT_MAX_FILE_SIZE, IGNORED_DIRECTORIES

INSTRUCTION_NAMES = frozenset(
    {
        ".cursorrules",
        "copilot-instructions.md",
        "claude.md",
        "agents.md",
        "skill.md",
        "gemini.md",
        ".windsurfrules",
        ".clinerules",
        "aider.conf.yml",
        "system-prompt.md",
    }
)
MARKDOWN_EXTENSIONS = frozenset({".md", ".markdown"})


@dataclass(frozen=True)
class ReadFile:
    path: Path
    relative_path: str
    text: str


@dataclass(frozen=True)
class TraversalResult:
    files: tuple[ReadFile, ...]
    skipped: tuple[tuple[str, str], ...]


def _is_supported(path: Path) -> bool:
    name = path.name.casefold()
    if name in INSTRUCTION_NAMES or path.suffix.casefold() in MARKDOWN_EXTENSIONS:
        return True
    parts = {part.casefold() for part in path.parts}
    under_template = bool(
        parts.intersection(
            {
                "issue_template",
                "pull_request_template",
                "pull_request_template.md",
            }
        )
    )
    return under_template and path.suffix.casefold() in MARKDOWN_EXTENSIONS


def _looks_binary(data: bytes) -> bool:
    if b"\x00" in data:
        return True
    if not data:
        return False
    control_bytes = sum(byte < 32 and byte not in {9, 10, 13} for byte in data)
    return control_bytes / len(data) > 0.3


def discover_files(target: Path, max_file_size: int = DEFAULT_MAX_FILE_SIZE) -> TraversalResult:
    """Read supported UTF-8 files without following symlinks or executing content."""
    if target.is_symlink():
        raise ValueError(f"Symbolic link targets are not scanned: {target}")
    root = target.resolve(strict=True)
    if root.is_file():
        candidates = [root]
        base = root.parent
        single_file = True
    elif root.is_dir():
        candidates = []
        base = root
        single_file = False
        for current, directories, filenames in os.walk(root, topdown=True, followlinks=False):
            current_path = Path(current)
            directories[:] = sorted(
                name
                for name in directories
                if name.casefold() not in IGNORED_DIRECTORIES
                and not (current_path / name).is_symlink()
            )
            for filename in sorted(filenames):
                candidates.append(current_path / filename)
    else:
        raise ValueError(f"Target is not a regular file or directory: {target}")

    read_files: list[ReadFile] = []
    skipped: list[tuple[str, str]] = []
    for path in sorted(candidates, key=lambda item: (item.as_posix().casefold(), item.as_posix())):
        display_path = path.name if single_file else path.relative_to(base).as_posix()
        if path.is_symlink():
            skipped.append((display_path, "symbolic links are not followed"))
            continue
        if not _is_supported(path):
            skipped.append((display_path, "unsupported file type"))
            continue
        try:
            size = path.stat().st_size
            if size > max_file_size:
                skipped.append((display_path, f"file exceeds {max_file_size} byte limit"))
                continue
            with path.open("rb") as source:
                data = source.read(max_file_size + 1)
        except OSError as error:
            skipped.append((display_path, f"cannot read file: {error.strerror or error.__class__.__name__}"))
            continue
        if len(data) > max_file_size:
            skipped.append((display_path, f"file exceeds {max_file_size} byte limit"))
            continue
        if _looks_binary(data):
            skipped.append((display_path, "binary content detected"))
            continue
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            skipped.append((display_path, "file is not valid UTF-8"))
            continue
        read_files.append(ReadFile(path, display_path, text))

    return TraversalResult(tuple(read_files), tuple(skipped))
