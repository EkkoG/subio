"""Validate the supported Go/RE2 syntax without compiling user patterns."""

from __future__ import annotations

import re
import string

MAX_REGEX_LENGTH = 4096
_REPEAT = re.compile(r"\{(0|[1-9][0-9]*)(?:,(0|[1-9][0-9]*|))?\}")
_GROUP = re.compile(r"\(\?(?:P?<[A-Za-z0-9_]+>|[imsU]*(?:-[imsU]+)?([:)]))")
_PROPERTY = re.compile(r"[pP](?:\{\^?[A-Za-z][A-Za-z0-9_]*\}|[A-Za-z])")
_HEX = re.compile(r"x(?:([0-9A-Fa-f]{2})|\{([0-9A-Fa-f]+)\})")
_POSIX = re.compile(
    r"\[:\^?(?:alnum|alpha|ascii|blank|cntrl|digit|graph|lower|print|punct|space|upper|word|xdigit):\]"
)
_LITERAL_ESCAPES = dict(zip("afnrtv", "\a\f\n\r\t\v", strict=True))


class UnsupportedRegexError(ValueError):
    def __init__(self, field: str, message: str):
        super().__init__(message)
        self.field = field
        self.message = message


def _escape(pattern: str, index: int, in_class: bool) -> tuple[int, str | None]:
    escaped = pattern[index : index + 1]
    if escaped and escaped in string.punctuation + " ":
        return index + 1, escaped
    if escaped in _LITERAL_ESCAPES:
        return index + 1, _LITERAL_ESCAPES[escaped]
    if escaped and escaped in ("dDsSwW" if in_class else "dDsSwWAbBz"):
        return index + 1, None
    if match := _PROPERTY.match(pattern, index):
        return match.end(), None
    if match := _HEX.match(pattern, index):
        return match.end(), chr(int(match[1] or match[2], 16))
    raise ValueError


def _class_end(pattern: str, index: int) -> int:
    index += pattern[index : index + 1] == "^"
    first = True
    while index < len(pattern):
        if not first and pattern[index] == "]":
            return index + 1
        first = False
        if match := _POSIX.match(pattern, index):
            index = match.end()
            continue
        if pattern.startswith("[:", index) and ":]" in pattern[index + 2 :]:
            raise ValueError
        index, start = _class_atom(pattern, index)
        if (
            start is not None
            and pattern[index : index + 1] == "-"
            and pattern[index + 1 : index + 2] not in {"", "]"}
        ):
            index, end = _class_atom(pattern, index + 1)
            if end is None or end < start:
                raise ValueError
    raise ValueError


def _class_atom(pattern: str, index: int) -> tuple[int, str | None]:
    if pattern[index] == "\\":
        return _escape(pattern, index + 1, in_class=True)
    return index + 1, pattern[index]


def validate_re2_subset(pattern: str, path: str) -> None:
    try:
        if len(pattern) > MAX_REGEX_LENGTH:
            raise ValueError
        groups = [1]
        atom = 0
        index = 0
        while index < len(pattern):
            character = pattern[index]
            index += 1
            repeat = _REPEAT.match(pattern, index - 1) if character == "{" else None
            if repeat or character in "*+?":
                if not atom:
                    raise ValueError
                if repeat:
                    minimum = int(repeat[1])
                    maximum = int(repeat[2] or repeat[1])
                    if minimum > maximum or atom * maximum > 1000:
                        raise ValueError
                    index = repeat.end()
                    groups[-1] = max(groups[-1], atom * maximum)
                index += pattern[index : index + 1] == "?"
                atom = 0
                continue
            if character == "(":
                if pattern[index : index + 1] == "?":
                    match = _GROUP.match(pattern, index - 1)
                    if not match:
                        raise ValueError
                    index = match.end()
                    if match[1] == ")":
                        continue
                groups.append(1)
                atom = 0
            elif character == ")":
                if len(groups) == 1:
                    raise ValueError
                atom = groups.pop()
                groups[-1] = max(groups[-1], atom)
            elif character == "|":
                atom = 0
            else:
                if character == "[":
                    index = _class_end(pattern, index)
                elif character == "\\":
                    index, _ = _escape(pattern, index, in_class=False)
                atom = 1
        if len(groups) != 1:
            raise ValueError
    except (ValueError, OverflowError):
        raise UnsupportedRegexError(
            path,
            f"Sing-box Source {path} uses regular-expression syntax outside the "
            "supported Go RE2-compatible subset",
        ) from None
