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

# Custom theme: restrained, legible on both dark and light terminals.
custom_theme = Theme(
    {
        "info": "cyan",
        "warning": "yellow",
        "error": "bold red",
        "success": "green",
        "highlight": "magenta",
        "accent": "bold",
        "badge": "cyan",
        "tag": "magenta",
        "dim": "dim",
        "tree": "bright_black",
        "diff_add": "green",
        "diff_del": "red",
    }
)

_LINE_FIELD_RE = re.compile(r"^line\s+(\d+)$")


def format_bytes(size: int) -> str:
    """Format byte counts in compact human-readable units."""
    if size < 1024:
        return f"{size} B"
    if size < 1024 * 1024:
        return f"{size / 1024:.1f} KiB"
    return f"{size / (1024 * 1024):.1f} MiB"


def format_duration(seconds: float) -> str:
    """Format elapsed durations compactly."""
    if seconds < 1.0:
        ms = int(round(seconds * 1000))
        return f"{ms}ms"
    if seconds < 60.0:
        return f"{seconds:.1f}s"
    minutes, rem = divmod(seconds, 60.0)
    return f"{int(minutes)}m {rem:.1f}s"


def format_count(count: int, singular: str, plural: str | None = None) -> str:
    """Format a count with proper singular/plural noun."""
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
        if name in {
            "ReadTimeout",
            "ReadTimeoutError",
            "ConnectTimeout",
            "ConnectTimeoutError",
            "Timeout",
            "TimeoutError",
        }:
            return "request timed out"
        if name == "SSLError":
            return "TLS handshake failed"
        if name in {"ConnectionError", "NewConnectionError", "MaxRetryError"}:
            return "connection failed"
        if name == "HTTPError":
            response = getattr(item, "response", None)
            status = getattr(response, "status_code", None)
            return f"HTTP {status}" if isinstance(status, int) else "HTTP error"
        if isinstance(item, FileNotFoundError):
            return "file not found"
        if isinstance(item, PermissionError):
            return "permission denied"
    return type(chain[-1]).__name__


def display_width(text: str) -> int:
    """Return terminal cell width of text (handling CJK and emoji)."""
    return cell_len(text)


def compute_column_width(
    names: Iterable[str],
    *,
    min_width: int = 12,
    max_width: int = 34,
) -> int:
    """Choose a balanced display column width for aligned CLI rows."""
    widest = 0
    for name in names:
        width = display_width(name)
        if width <= max_width and width > widest:
            widest = width
    return max(min_width, widest) if widest else min_width


def pad_display(text: str, width: int, *, align: str = "left") -> str:
    """Pad text to a target terminal cell width."""
    pad = max(0, width - display_width(text))
    if not pad:
        return text
    if align == "right":
        return (" " * pad) + text
    return text + (" " * pad)


def summarize_names(names: Sequence[str], *, limit: int = 3) -> str:
    """Deduplicate and compact a sequence of item names for inline previews."""
    counts = Counter(names)
    ordered: list[str] = []
    for name, count in counts.items():
        ordered.append(f"{name} ×{count}" if count > 1 else name)
    if limit <= 0 or len(ordered) <= limit:
        return ", ".join(ordered)
    shown = ordered[:limit]
    remaining_entries = sum(counts[name] for name in list(counts)[limit:])
    return f"{', '.join(shown)}, +{remaining_entries} more"


def compact_line_fields(fields: Sequence[str | None]) -> str | None:
    """Compact repeated 'line N' fields into readable ranges like 'lines 2-6'."""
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
        unique_lines = sorted(set(line_numbers))
        ranges: list[str] = []
        start = prev = unique_lines[0]
        for num in unique_lines[1:]:
            if num == prev + 1:
                prev = num
            else:
                ranges.append(f"{start}" if start == prev else f"{start}-{prev}")
                start = prev = num
        ranges.append(f"{start}" if start == prev else f"{start}-{prev}")
        prefix = "line" if len(unique_lines) == 1 else "lines"
        parts.append(f"{prefix} {', '.join(ranges)}")
    parts.extend(other)
    return ", ".join(parts) if parts else None


class _SilentStatus:
    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        return False

    def update(self, message: str):
        return None


class _RedactedStatus:
    def __init__(self, status, redact, *, on_exit=None):
        self._status = status
        self._redact = redact
        self._on_exit = on_exit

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
            variants.update((value, repr(value)[1:-1]))
            variants.update(
                json.dumps(value, ensure_ascii=ascii_only)[1:-1]
                for ascii_only in (False, True)
            )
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
        previous = self._level
        self._level = LOG_LEVELS[level]
        try:
            yield
        finally:
            self._level = previous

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

    def _emit(
        self,
        level: str,
        label: str,
        icon: str,
        style: str,
        message: str,
        *,
        message_style: str = "none",
    ):
        if not self._enabled(level):
            return
        text = Text()
        if self._timestamps:
            stamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
            text.append(f"{stamp} ", style="dim")
            text.append(f"{label}: ", style=style)
        else:
            text.append(f"{icon} ", style=style)
        text.append(self._redact(message), style=message_style)
        self._print(text)

    @contextmanager
    def silenced(self):
        previous = self._quiet
        self._quiet = True
        try:
            yield
        finally:
            self._quiet = previous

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
        if not self._enabled("info"):
            return
        text = Text()
        text.append("▸ ", style="bold cyan")
        text.append(self._redact(message), style="accent")
        self._print(text)

    def dim(self, message: str):
        if not self._enabled("info"):
            return
        self._print(Text(self._redact(message), style="dim"))

    def header(
        self,
        title: str,
        subtitle: str | None = None,
        *,
        badge: str | None = None,
    ):
        if not self._enabled("info"):
            return
        text = Text()
        text.append(self._redact(title), style="accent")
        if subtitle:
            text.append("  ", style="none")
            text.append(self._redact(subtitle), style="dim")
        if badge:
            text.append("  ", style="none")
            text.append(self._redact(badge), style="warning")
        self._print(text)

    def section(self, title: str, count: int | None = None):
        if not self._enabled("info"):
            return
        text = Text()
        text.append(self._redact(title), style="accent")
        if count is not None:
            text.append(f" ({count})", style="dim")
        self._print_blank()
        self._print(text)

    def item(
        self,
        icon: str,
        icon_style: str,
        label: str,
        columns: Sequence[tuple[str, str]] = (),
        *,
        label_width: int = 0,
        label_style: str = "none",
        level: str = "info",
    ):
        if not self._enabled(level):
            return
        redacted_label = self._redact(label)
        text = Text()
        text.append("  ", style="none")
        text.append(f"{icon} ", style=icon_style)
        if label_width > 0:
            text.append(pad_display(redacted_label, label_width), style=label_style)
        else:
            text.append(redacted_label, style=label_style)
        for value, style in columns:
            if not value:
                continue
            text.append("  ", style="none")
            text.append(self._redact(value), style=style)
        self._print(text)

    def tree_line(
        self,
        branch: str,
        tag: str | None,
        tag_style: str,
        message: str,
        *,
        message_style: str = "none",
        extra: str | None = None,
        extra_style: str = "dim",
        level: str = "info",
    ):
        if not self._enabled(level):
            return
        text = Text()
        text.append(f"    {branch} ", style="tree")
        if tag:
            text.append(pad_display(self._redact(tag), 5), style=tag_style)
            text.append(" ", style="none")
        text.append(self._redact(message), style=message_style)
        if extra:
            text.append("  ", style="none")
            text.append(self._redact(extra), style=extra_style)
        self._print(text)

    def diff_file_line(
        self,
        branch: str,
        status: str,
        filename: str,
        added: int | None,
        deleted: int | None,
        *,
        name_width: int = 0,
        add_width: int = 0,
        del_width: int = 0,
    ):
        if not self._enabled("info"):
            return
        icon, icon_style = {
            "A": ("+", "diff_add"),
            "D": ("-", "diff_del"),
            "M": ("~", "warning"),
        }.get(status, ("~", "dim"))
        redacted_name = self._redact(filename)
        text = Text()
        text.append(f"    {branch} ", style="tree")
        text.append(f"{icon} ", style=icon_style)
        if name_width > 0:
            text.append(pad_display(redacted_name, name_width), style="none")
        else:
            text.append(redacted_name, style="none")
        if added is None and deleted is None:
            text.append("  binary", style="dim")
        else:
            if add_width > 0:
                add_text = f"+{added:,}" if added else ""
                text.append("  ", style="none")
                text.append(
                    pad_display(add_text, add_width, align="right"),
                    style="diff_add" if add_text else "none",
                )
            if del_width > 0:
                del_text = f"-{deleted:,}" if deleted else ""
                text.append("  ", style="none")
                text.append(
                    pad_display(del_text, del_width, align="right"),
                    style="diff_del" if del_text else "none",
                )
        self._print(text)

    def summary(
        self,
        ok: bool,
        message: str,
        parts: Sequence[tuple[str, str]] = (),
    ):
        level = "info" if ok else "error"
        if not self._enabled(level):
            return
        text = Text()
        text.append("✓ " if ok else "✗ ", style="success" if ok else "error")
        text.append(self._redact(message), style="accent" if ok else "error")
        for value, style in parts:
            if not value:
                continue
            text.append(" · ", style="tree")
            text.append(self._redact(value), style=style)
        self._print_blank()
        self._print(text)

    def status(self, message: str):
        if not self._enabled("info"):
            return _SilentStatus()

        def _mark_blank():
            self._pending_blank = True

        return _RedactedStatus(
            self.console.status(Text(self._redact(message), style="dim"), spinner="dots"),
            self._redact,
            on_exit=_mark_blank,
        )


logger = Logger()
