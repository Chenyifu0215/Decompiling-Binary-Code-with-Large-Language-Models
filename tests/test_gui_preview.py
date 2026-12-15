"""Pure-Python unit tests for GUI file preview protection (no PySide6 required)."""


from gui.preview import read_preview_text


def test_normal_text_file_reads_in_full(tmp_path):
    src = tmp_path / "hello.c"
    src.write_text("int main(void) { return 0; }\n", encoding="utf-8")
    out = read_preview_text(src)
    assert out == "int main(void) { return 0; }\n"


def test_binary_file_blocked_by_nul_bytes(tmp_path):
    blob = tmp_path / "mystery.dat"
    blob.write_bytes(b"\x7fELF\x02\x01\x01\x00\x00\x00binary")
    out = read_preview_text(blob)
    assert "二进制文件" in out
    assert "mystery.dat" in out


def test_binary_file_blocked_by_object_suffix(tmp_path):
    obj = tmp_path / "demo.o"
    obj.write_bytes(b"pure ascii but .o suffix")
    out = read_preview_text(obj)
    assert "二进制文件" in out


def test_large_text_file_is_truncated_with_notice(tmp_path):
    big = tmp_path / "huge.c"
    big.write_text("a" * 4096, encoding="utf-8")
    out = read_preview_text(big, max_bytes=512)
    assert out.startswith("a" * 512)
    assert "已截断" in out
    assert len(out) < 1024


def test_missing_file_returns_friendly_message(tmp_path):
    out = read_preview_text(tmp_path / "does_not_exist.c")
    assert "不存在" in out


def test_utf8_character_split_at_limit(tmp_path):
    source = tmp_path / "main.c"
    source.write_bytes("abc中文".encode())
    out = read_preview_text(source, max_bytes=7)
    assert out.startswith("abc中\n") and "�" not in out
    assert read_preview_text(source, max_bytes=9) == "abc中文"


def test_default_limit_and_last_sniff_byte(tmp_path):
    source = tmp_path / "large.c"
    source.write_bytes(b"a" * (512 * 1024) + b"hidden")
    out = read_preview_text(source)
    assert out.startswith("a" * (512 * 1024))
    assert "hidden" not in out and "已截断" in out
    source.write_bytes(b"a" * 8191 + b"\0")
    assert "二进制文件" in read_preview_text(source)
