from contextlib import contextmanager
from datetime import datetime, timezone
import json

from rich.console import Console
from rich.text import Text
from rich.theme import Theme

custom_theme = Theme({
    "info": "cyan", "warning": "yellow", "error": "bold red", "success": "green", "dim": "dim",
})

_TIMEOUT_ERRORS = frozenset({
    "ReadTimeout", "ReadTimeoutError", "ConnectTimeout", "ConnectTimeoutError",
    "Timeout", "TimeoutError",
})
_CONNECTION_ERRORS = frozenset({"ConnectionError", "NewConnectionError", "MaxRetryError"})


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


def iter_exception_chain(
    exc: BaseException, *, include_context: bool = False, max_depth: int | None = None
) -> list[BaseException]:
    """Walk an exception chain without looping on cycles."""
    chain: list[BaseException] = []
    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen and (max_depth is None or len(chain) < max_depth):
        seen.add(id(current))
        chain.append(current)
        current = (current.__cause__ or current.__context__) if include_context else current.__cause__
    return chain


def exception_location(exc: BaseException) -> tuple[int | None, int | None]:
    """Extract 1-based (line, column) from parser/config exceptions when present."""
    if (mark := getattr(exc, "problem_mark", None)) is not None:
        return mark.line + 1, mark.column + 1
    line = getattr(exc, "lineno", None)
    column = getattr(exc, "colno", None)
    if line is None:
        line, column = getattr(exc, "line", None), getattr(exc, "column", None)
    return (line if type(line) is int else None), (column if type(column) is int else None)


def friendly_error_reason(exc: BaseException) -> str:
    """Map common transport/IO exceptions to concise, safe user-facing reasons."""
    chain = iter_exception_chain(exc)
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


console = Console(theme=custom_theme, soft_wrap=True)
LOG_LEVELS = {"debug": 10, "info": 20, "warning": 30, "error": 40, "critical": 50}


class Logger:
    def __init__(self, *, timestamps: bool = False):
        self.console = console
        self._quiet = False
        self._level = LOG_LEVELS["info"]
        self._timestamps = timestamps
        self._redactions: tuple[str, ...] = ()

    @property
    def is_verbose(self) -> bool:
        return self._level <= LOG_LEVELS["debug"]

    @contextmanager
    def redacting(self, values):
        previous = self._redactions
        variants = set(previous)
        for value in values:
            if isinstance(value, str) and value:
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

    def _emit(self, level: str, label: str, icon: str, style: str, message: str, *, message_style: str = "none"):
        if self._quiet or LOG_LEVELS[level] < self._level:
            return
        text = Text()
        if self._timestamps:
            stamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
            text.append(f"{stamp} ", style="dim")
            text.append(f"{label}: ", style=style)
        else:
            text.append(f"{icon} ", style=style)
        text.append(self._redact(message), style=message_style)
        self.console.print(text)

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


logger = Logger()
