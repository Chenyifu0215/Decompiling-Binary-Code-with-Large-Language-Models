"""Safe file preview helper for the desktop GUI (pure Python, no Qt dependency)."""

import codecs
from pathlib import Path

DEFAULT_MAX_PREVIEW_BYTES = 512 * 1024  # 512 KiB
BINARY_SNIFF_BYTES = 8192

_BINARY_SUFFIXES = frozenset({
    ".o", ".obj", ".so", ".dll", ".exe", ".bin", ".a", ".lib",
    ".elf", ".pyc", ".pyo", ".zip", ".tar", ".gz", ".png", ".jpg", ".pdf",
})


def read_preview_text(path, *, max_bytes: int = DEFAULT_MAX_PREVIEW_BYTES) -> str:
    """Read a bounded UTF-8 preview, omitting any partial last character."""
    if max_bytes < 0:
        raise ValueError("max_bytes must be nonnegative")
    p = Path(path)
    try:
        if not p.is_file():
            return f"（文件不存在或不是普通文件：{p}）"
        size = p.stat().st_size
        binary_notice = f"（检测到二进制文件，已跳过预览：{p.name}，大小 {size / 1024:.1f} KiB）"
        if p.suffix.lower() in _BINARY_SUFFIXES:
            return binary_notice
        with p.open("rb") as stream:
            head = stream.read(min(BINARY_SNIFF_BYTES, max_bytes))
            if b"\x00" in head:
                return binary_notice
            chunk = head + stream.read(max_bytes - len(head))
    except OSError as exc:
        return f"（无法读取文件：{exc}）"

    truncated = size > max_bytes
    decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
    text = decoder.decode(chunk, final=not truncated)
    if truncated:
        text += f"\n\n/* 文件共 {size / 1024:.1f} KiB，已截断，仅预览前 {max_bytes / 1024:g} KiB */\n"
    return text
