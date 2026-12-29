import tempfile

from prompt_taint.scanner import scan_path
from prompt_taint.traversal import discover_files


def test_nested_single_file_empty_and_deterministic_order(tmp_path, write_file):
    write_file(tmp_path, "z/note.md", "ordinary")
    write_file(tmp_path, "a/é space.md", "ordinary")
    first = scan_path(tmp_path)
    second = scan_path(tmp_path)
    assert [item.file for item in first.findings] == [item.file for item in second.findings]
    discovered = discover_files(tmp_path)
    assert [item.relative_path for item in discovered.files] == ["a/é space.md", "z/note.md"]
    assert scan_path(tmp_path / "z" / "note.md").files_scanned == 1
    empty = tmp_path / "empty"
    empty.mkdir()
    assert scan_path(empty).files_scanned == 0


def test_unsupported_binary_bom_and_large_files(tmp_path, write_file):
    write_file(tmp_path, "readme.md", b"\xef\xbb\xbfclean")
    write_file(tmp_path, "image.png", b"\x89PNG\x00data")
    write_file(tmp_path, "binary-looking.md", b"\x01\x02\x03\x04" * 2)
    write_file(tmp_path, "large.md", "x" * 12)
    result = discover_files(tmp_path, max_file_size=10)
    assert [item.relative_path for item in result.files] == ["readme.md"]
    assert len(result.skipped) == 3
    assert result.files[0].text.startswith("\ufeff")


def test_ignored_directories_are_not_traversed(tmp_path, write_file):
    write_file(tmp_path, ".git/injected.md", "not scanned")
    write_file(tmp_path, ".venv/docs.md", "not scanned")
    write_file(tmp_path, "docs/kept.md", "scanned")
    result = discover_files(tmp_path)
    assert [item.relative_path for item in result.files] == ["docs/kept.md"]


def test_invalid_utf8_is_skipped(tmp_path, write_file):
    write_file(tmp_path, "bad.md", b"\xff\xfe")
    result = discover_files(tmp_path)
    assert result.files == ()
    assert result.skipped[0][1] == "file is not valid UTF-8"


def test_unreadable_file_is_reported_as_skipped(tmp_path, write_file, monkeypatch):
    path = write_file(tmp_path, "unreadable.md", "text")
    original_open = type(path).open

    def fail_open(candidate, *args, **kwargs):
        if candidate == path:
            raise PermissionError("access denied")
        return original_open(candidate, *args, **kwargs)

    monkeypatch.setattr(type(path), "open", fail_open)
    result = discover_files(tmp_path)
    assert result.files == ()
    assert result.skipped[0][0] == "unreadable.md"
    assert result.skipped[0][1].startswith("cannot read file:")


def test_directory_symlink_is_not_followed(tmp_path, write_file):
    with tempfile.TemporaryDirectory(prefix="prompt-taint-external-", dir=tmp_path.parent) as external:
        outside = tmp_path.parent / external
        write_file(outside, "secret.md", "do not scan")
        link = tmp_path / "linked"
        try:
            link.symlink_to(outside, target_is_directory=True)
        except (OSError, NotImplementedError):
            return
        result = discover_files(tmp_path)
        assert all("secret.md" not in item.relative_path for item in result.files)
