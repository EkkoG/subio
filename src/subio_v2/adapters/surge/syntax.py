"""Lossless-enough syntax handling for one Surge proxy definition line."""

from __future__ import annotations

from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, field
import re
from typing import overload

_NEWLINES = frozenset("\n\r\v\f\x1c\x1d\x1e\x85\u2028\u2029")
_QUOTED_ATOM_RE = re.compile(r'"((?:[^"\\]|\\.)*)"', re.DOTALL)
_UNESCAPE_RE = re.compile(r'\\(["\\])')


@dataclass(frozen=True)
class SurgeParameter:
    """One ordered key/value parameter from a Surge proxy line."""

    key: str
    value: str


@dataclass(frozen=True, init=False)
class SurgeParameters(Sequence[SurgeParameter]):
    """Ordered parameters that retain duplicate keys."""

    _entries: tuple[SurgeParameter, ...]

    def __init__(self, entries: Iterable[SurgeParameter] = ()) -> None:
        object.__setattr__(self, "_entries", tuple(entries))

    @overload
    def __getitem__(self, index: int) -> SurgeParameter: ...
    @overload
    def __getitem__(self, index: slice) -> tuple[SurgeParameter, ...]: ...
    def __getitem__(self, index: int | slice) -> SurgeParameter | tuple[SurgeParameter, ...]:
        return self._entries[index]

    def __iter__(self) -> Iterator[SurgeParameter]:
        return iter(self._entries)

    def __len__(self) -> int:
        return len(self._entries)

    def items(self) -> tuple[tuple[str, str], ...]:
        return tuple((e.key, e.value) for e in self._entries)

    def get_all(self, key: str) -> tuple[str, ...]:
        return tuple(e.value for e in self._entries if e.key == key)

    def get(self, key: str, default: str | None = None) -> str | None:
        return next((e.value for e in reversed(self._entries) if e.key == key), default)

    @property
    def last_values(self) -> dict[str, str]:
        return {e.key: e.value for e in self._entries}


@dataclass(frozen=True)
class SurgeProxyRecord:
    """Parsed representation of ``name = type, ...``."""

    name: str
    type: str
    positional: tuple[str, ...] = ()
    parameters: SurgeParameters = field(default_factory=SurgeParameters)

    def __post_init__(self) -> None:
        object.__setattr__(self, "positional", tuple(self.positional))
        if not isinstance(self.parameters, SurgeParameters):
            object.__setattr__(self, "parameters", SurgeParameters(self.parameters))


def _parse_kv_token(token: str) -> SurgeParameter | None:
    sep = token.find("=")
    if sep < 0 or '"' in token[:sep]:
        return None
    key = token[:sep].strip()
    if not key:
        raise ValueError("Surge parameter key is required")
    return SurgeParameter(key=key, value=_decode_atom(token[sep + 1:]))


def parse_proxy_line(line: str) -> SurgeProxyRecord:
    """Parse one Surge proxy line while retaining parameter order and duplicates."""
    if "=" not in line:
        raise ValueError("Surge proxy line must contain '='")
    raw_name, payload = line.split("=", 1)
    name = raw_name.strip()
    if not name:
        raise ValueError("Surge proxy name is required")
    tokens = _split_comma_separated(payload)
    proxy_type = _decode_atom(tokens[0]) if tokens[0].strip() else ""
    if not proxy_type:
        raise ValueError("Surge proxy type is required")

    positional: list[str] = []
    parameters: list[SurgeParameter] = []
    for token in tokens[1:]:
        if (param := _parse_kv_token(token)) is not None:
            parameters.append(param)
        else:
            positional.append(_decode_atom(token))
    return SurgeProxyRecord(name=name, type=proxy_type, positional=tuple(positional), parameters=SurgeParameters(parameters))


def serialize_proxy_line(record: SurgeProxyRecord) -> str:
    """Serialize a proxy record to stable, canonical Surge syntax."""
    _validate_identity(record.name, record.type)
    tokens = [record.type, *(_encode_atom(v, quote_equals=True, quote_empty=True) for v in record.positional)]
    for param in record.parameters:
        _validate_parameter(param)
        tokens.append(f"{param.key}={_encode_atom(param.value)}")
    return f"{record.name} = {', '.join(tokens)}"


def parse_parameter_list(payload: str) -> SurgeParameters:
    """Parse a comma-separated Surge key/value list without losing duplicates."""
    entries: list[SurgeParameter] = []
    for token in _split_comma_separated(payload):
        if (param := _parse_kv_token(token)) is None:
            raise ValueError("Surge parameter must contain '='")
        entries.append(param)
    return SurgeParameters(entries)


def split_comma_separated(payload: str) -> tuple[str, ...]:
    """Split a Surge list while respecting quotes and parenthesized records."""
    return tuple(_decode_atom(token) for token in _split_comma_separated(payload))


def serialize_comma_separated(values: Iterable[str]) -> str:
    """Serialize literal list elements without giving them structural meaning."""
    return ", ".join(_encode_atom(value, quote_empty=True) for value in values)


def serialize_parameter_list(parameters: Iterable[SurgeParameter], *, spaced_equals: bool = False) -> str:
    """Serialize an ordered Surge key/value list using canonical quoting."""
    sep = " = " if spaced_equals else "="
    parts = []
    for param in parameters:
        _validate_parameter(param)
        parts.append(f"{param.key}{sep}{_encode_atom(param.value)}")
    return ", ".join(parts)


def _split_comma_separated(payload: str) -> tuple[str, ...]:
    tokens: list[str] = []
    start = 0
    in_quotes = escaped = False
    parens = 0
    for idx, ch in enumerate(payload):
        if escaped:
            escaped = False
        elif in_quotes and ch == "\\":
            escaped = True
        elif ch == '"':
            in_quotes = not in_quotes
        elif not in_quotes:
            if ch == "(":
                parens += 1
            elif ch == ")":
                if parens == 0:
                    raise ValueError("Surge list has an unexpected closing parenthesis")
                parens -= 1
            elif ch == "," and parens == 0:
                tokens.append(payload[start:idx])
                start = idx + 1
    if in_quotes:
        raise ValueError("Surge proxy line has an unterminated double quote")
    if parens:
        raise ValueError("Surge list has an unterminated parenthesized value")
    tokens.append(payload[start:])
    return tuple(tokens)


def _decode_atom(raw_value: str) -> str:
    value = raw_value.strip()
    if not value.startswith('"'):
        return value
    match = _QUOTED_ATOM_RE.match(value)
    if match is None:
        raise ValueError("Surge value has an unterminated double quote")
    if value[match.end():].strip():
        raise ValueError("Unexpected content after quoted Surge value")
    return _UNESCAPE_RE.sub(r"\1", match.group(1))


def _encode_atom(value: str, *, quote_equals: bool = False, quote_empty: bool = False) -> str:
    if any(ch in _NEWLINES for ch in value):
        raise ValueError("Surge syntax values cannot contain newlines")
    needs_quotes = (
        (quote_empty and not value)
        or any(ch in value for ch in (',', '"', '(', ')'))
        or value.endswith("]")
        or value != value.strip()
        or (quote_equals and "=" in value)
    )
    if not needs_quotes:
        return value
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def validate_proxy_name(name: str) -> None:
    """Reject names that Surge would trim or read as a comment."""
    if not name:
        raise ValueError("Surge proxy name is required")
    if "=" in name or any(ch in _NEWLINES for ch in name):
        raise ValueError("Surge proxy name cannot contain '=' or newlines")
    if name != name.strip() or name.startswith(("#", "//")):
        raise ValueError("Surge proxy name cannot have surrounding whitespace or start a comment")


def _validate_identity(name: str, proxy_type: str) -> None:
    validate_proxy_name(name)
    if not proxy_type:
        raise ValueError("Surge proxy type is required")
    if any(ch in proxy_type for ch in ',="') or any(ch in _NEWLINES for ch in proxy_type) or proxy_type != proxy_type.strip():
        raise ValueError("Surge proxy type contains invalid syntax characters")


def _validate_parameter(parameter: SurgeParameter) -> None:
    if not parameter.key:
        raise ValueError("Surge parameter key is required")
    if parameter.key != parameter.key.strip() or any(ch in ',="\n\r' or ch.isspace() for ch in parameter.key):
        raise ValueError(f"Invalid Surge parameter key: {parameter.key!r}")
