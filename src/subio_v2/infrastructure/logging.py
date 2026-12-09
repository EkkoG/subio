from collections import Counter
from collections.abc import Iterable, Sequence
from contextlib import contextmanager
from datetime import datetime, timezone
import json
import re

from rich.cells import cell_len
from rich.console import Console
from rich.text import Text
from rich.theme import Theme

custom_theme = Theme({
    "info": "cyan", "warning": "yellow", "error": "bold red", "success": "green",
    "highlight": "magenta", "accent": "bold", "badge": "cyan", "tag": "magenta",
    "dim": "dim", "tree": "bright_black", "diff_add": "green", "diff_del": "red",
})

_LINE_FIELD_RE = re.compile(r"^line\s+(\d+)$")
_TIMEOUT_ERRORS = frozenset({
    "ReadTimeout", "ReadTimeoutError", "ConnectTimeout", "ConnectTimeoutError",
    "Timeout", "TimeoutError",
})
_CONNECTION_ERRORS = frozenset({"ConnectionError", "NewConnectionError", "MaxRetryError"})
_DIFF_ICONS = {"A": ("+", "diff_add"), "D": ("-", "diff_del"), "M": ("~", "warning")}


def format_bytes(size: int) -> str:
    if size < 1024:
        return f"{size} B"
    if size < 1024 * 1024:
        return f"{size / 1024:.1f} KiB"
    return f"{size / (1024 * 1024):.1f} MiB"


def format_duration(seconds: float) -> str:
    if seconds < 1.0:
        return f"{int(round(seconds * 1000))}ms"
    if seconds < 60.0:
        return f"{seconds:.1f}s"
    minutes, rem = divmod(seconds, 60.0)
    return f"{int(minutes)}m {rem:.1f}s"


def format_count(count: int, singular: str, plural: str | None = None) -> str:
    noun = singular if count == 1 else (plural or f"{singular}s")
    return f"{count} {noun}"


def friendly_error_reason(exc: BaseException) -> str:
    """Map common transport/IO exceptions to concise, safe user-facing reasons."""
    chain: list[BaseException] = []
    current: BaseException | None = exc
    while current is not None and current not in chain:
        chain.append(current)
        current = current.__cause__
    for item in reversed(chain):
        name = type(item).__name__
        if name in _TIMEOUT_ERRORS:
            return "request timed out"
        if name == "SSLError":
            return "TLS handshake failed"
        if name in _CONNECTION_ERRORS:
            return "connection failed"
        if name == "HTTPError":
            status = getattr(getattr(item, "response", None), "status_code", None)
            return f"HTTP {status}" if isinstance(status, int) else "HTTP error"
        if isinstance(item, FileNotFoundError):
            return "file not found"
        if isinstance(item, PermissionError):
            return "permission denied"
    return type(chain[-1]).__name__


def display_width(text: str) -> int:
    return cell_len(text)


def compute_column_width(names: Iterable[str], *, min_width: int = 12, max_width: int = 34) -> int:
    widest = max((w for name in names if (w := cell_len(name)) <= max_width), default=0)
    return max(min_width, widest) if widest else min_width


def pad_display(text: str, width: int, *, align: str = "left") -> str:
    pad = max(0, width - cell_len(text))
    if not pad:
        return text
    return (" " * pad) + text if align == "right" else text + (" " * pad)


def summarize_names(names: Sequence[str], *, limit: int = 3) -> str:
    counts = Counter(names)
    ordered = [f"{name} ×{count}" if count > 1 else name for name, count in counts.items()]
    if limit <= 0 or len(ordered) <= limit:
        return ", ".join(ordered)
    remaining = sum(counts[name] for name in list(counts)[limit:])
    return f"{', '.join(ordered[:limit])}, +{remaining} more"


def compact_line_fields(fields: Sequence[str | None]) -> str | None:
    line_numbers: list[int] = []
    other: list[str] = []
    for field in fields:
        if not field:
            continue
        match = _LINE_FIELD_RE.match(field.strip())
        if match:
            line_numbers.append(int(match.group(1)))
        elif field not in other:
            other.append(field)
    parts: list[str] = []
    if line_numbers:
        unique = sorted(set(line_numbers))
        ranges: list[str] = []
        start = prev = unique[0]
        for num in unique[1:]:
            if num == prev + 1:
                prev = num
            else:
                ranges.append(f"{start}" if start == prev else f"{start}-{prev}")
                start = prev = num
        ranges.append(f"{start}" if start == prev else f"{start}-{prev}")
        parts.append(f"{'line' if len(unique) == 1 else 'lines'} {', '.join(ranges)}")
    parts.extend(other)
    return ", ".join(parts) if parts else None


class _SilentStatus:
    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def update(self, message: str):
        return None


class _RedactedStatus:
    def __init__(self, status, redact, *, on_exit=None):
        self._status, self._redact, self._on_exit = status, redact, on_exit

    def __enter__(self):
        self._status.__enter__()
        return self

    def __exit__(self, *args):
        result = self._status.__exit__(*args)
        if self._on_exit is not None:
            self._on_exit()
        return result

    def update(self, message: str):
        self._status.update(Text(self._redact(message), style="dim"))


console = Console(theme=custom_theme, soft_wrap=True)
LOG_LEVELS = {"debug": 10, "info": 20, "warning": 30, "error": 40, "critical": 50}


class Logger:
    def __init__(self, *, timestamps: bool = False):
        self.console = console
        self._quiet = False
        self._level = LOG_LEVELS["info"]
        self._timestamps = timestamps
        self._redactions: tuple[str, ...] = ()
        self._pending_blank = False

    @property
    def is_verbose(self) -> bool:
        return self._level <= LOG_LEVELS["debug"]

    @contextmanager
    def redacting(self, values):
        previous = self._redactions
        variants = set(previous)
        for value in values:
            if not isinstance(value, str) or not value:
                continue
            variants.update((
                value,
                repr(value)[1:-1],
                json.dumps(value, ensure_ascii=False)[1:-1],
                json.dumps(value, ensure_ascii=True)[1:-1],
            ))
        self._redactions = tuple(sorted(variants, key=len, reverse=True))
        try:
            yield
        finally:
            self._redactions = previous

    def _redact(self, message: str) -> str:
        for value in self._redactions:
            message = message.replace(value, "<redacted>")
        return message

    def redact(self, value):
        if isinstance(value, str):
            return self._redact(value)
        if isinstance(value, dict):
            return {key: self.redact(item) for key, item in value.items()}
        if isinstance(value, list):
            return [self.redact(item) for item in value]
        return value

    @contextmanager
    def at_level(self, level: str):
        previous, self._level = self._level, LOG_LEVELS[level]
        try:
            yield
        finally:
            self._level = previous

    @contextmanager
    def silenced(self):
        previous, self._quiet = self._quiet, True
        try:
            yield
        finally:
            self._quiet = previous

    def _enabled(self, level: str) -> bool:
        return not self._quiet and LOG_LEVELS[level] >= self._level

    def _print(self, renderable) -> None:
        self._pending_blank = False
        self.console.print(renderable)

    def _print_blank(self) -> None:
        if self._pending_blank:
            self._pending_blank = False
            return
        self.console.print()

    def _text(self, *parts: tuple[str, str]) -> Text:
        text = Text()
        for value, style in parts:
            text.append(self._redact(value), style=style)
        return text

    def _emit(self, level: str, label: str, icon: str, style: str, message: str, *, message_style: str = "none"):
        if not self._enabled(level):
            return
        if self._timestamps:
            stamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
            parts = [(f"{stamp} ", "dim"), (f"{label}: ", style), (message, message_style)]
        else:
            parts = [(f"{icon} ", style), (message, message_style)]
        self._print(self._text(*parts))

    def info(self, message: str):
        self._emit("info", "INFO", "·", "info", message)

    def debug(self, message: str):
        self._emit("debug", "DEBUG", "·", "dim", message, message_style="dim")

    def success(self, message: str):
        self._emit("info", "SUCCESS", "✓", "success", message)

    def warning(self, message: str):
        self._emit("warning", "WARNING", "!", "warning", message)

    def error(self, message: str):
        self._emit("error", "ERROR", "✗", "error", message)

    def critical(self, message: str):
        self._emit("critical", "CRITICAL", "✗", "error", message)

    def step(self, message: str):
        if self._enabled("info"):
            self._print(self._text(("▸ ", "bold cyan"), (message, "accent")))

    def dim(self, message: str):
        if self._enabled("info"):
            self._print(self._text((message, "dim")))

    def header(self, title: str, subtitle: str | None = None, *, badge: str | None = None):
        if not self._enabled("info"):
            return
        parts: list[tuple[str, str]] = [(title, "accent")]
        if subtitle:
            parts.extend((("  ", "none"), (subtitle, "dim")))
        if badge:
            parts.extend((("  ", "none"), (badge, "warning")))
        self._print(self._text(*parts))

    def section(self, title: str, count: int | None = None):
        if not self._enabled("info"):
            return
        parts: list[tuple[str, str]] = [(title, "accent")]
        if count is not None:
            parts.append((f" ({count})", "dim"))
        self._print_blank()
        self._print(self._text(*parts))

    def item(
        self, icon: str, icon_style: str, label: str, columns: Sequence[tuple[str, str]] = (),
        *, label_width: int = 0, label_style: str = "none", level: str = "info",
    ):
        if not self._enabled(level):
            return
        redacted_label = self._redact(label)
        rendered_label = pad_display(redacted_label, label_width) if label_width > 0 else redacted_label
        parts: list[tuple[str, str]] = [("  ", "none"), (f"{icon} ", icon_style), (rendered_label, label_style)]
        for value, style in columns:
            if value:
                parts.extend((("  ", "none"), (value, style)))
        self._print(self._text(*parts))

    def tree_line(
        self, branch: str, tag: str | None, tag_style: str, message: str,
        *, message_style: str = "none", extra: str | None = None, extra_style: str = "dim", level: str = "info",
    ):
        if not self._enabled(level):
            return
        parts: list[tuple[str, str]] = [(f"    {branch} ", "tree")]
        if tag:
            parts.extend(((pad_display(self._redact(tag), 5), tag_style), (" ", "none")))
        parts.append((message, message_style))
        if extra:
            parts.extend((("  ", "none"), (extra, extra_style)))
        self._print(self._text(*parts))

    def diff_file_line(
        self, branch: str, status: str, filename: str, added: int | None, deleted: int | None,
        *, name_width: int = 0, add_width: int = 0, del_width: int = 0,
    ):
        if not self._enabled("info"):
            return
        icon, icon_style = _DIFF_ICONS.get(status, ("~", "dim"))
        redacted_name = self._redact(filename)
        rendered_name = pad_display(redacted_name, name_width) if name_width > 0 else redacted_name
        parts: list[tuple[str, str]] = [(f"    {branch} ", "tree"), (f"{icon} ", icon_style), (rendered_name, "none")]
        if added is None and deleted is None:
            parts.append(("  binary", "dim"))
        else:
            for count, prefix, width, style in (
                (added, "+", add_width, "diff_add"),
                (deleted, "-", del_width, "diff_del"),
            ):
                if width > 0:
                    text_val = f"{prefix}{count:,}" if count else ""
                    parts.extend((("  ", "none"), (pad_display(text_val, width, align="right"), style if text_val else "none")))
        self._print(self._text(*parts))

    def summary(self, ok: bool, message: str, parts: Sequence[tuple[str, str]] = ()):
        if not self._enabled("info" if ok else "error"):
            return
        items: list[tuple[str, str]] = [
            ("✓ " if ok else "✗ ", "success" if ok else "error"),
            (message, "accent" if ok else "error"),
        ]
        for value, style in parts:
            if value:
                items.extend(((" · ", "tree"), (value, style)))
        self._print_blank()
        self._print(self._text(*items))

    def status(self, message: str):
        if not self._enabled("info"):
            return _SilentStatus()
        return _RedactedStatus(
            self.console.status(Text(self._redact(message), style="dim"), spinner="dots"),
            self._redact,
            on_exit=lambda: setattr(self, "_pending_blank", True),
        )


logger = Logger()
