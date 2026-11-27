"""Conservative Go/RE2 regex subset validation for sing-box rule expressions."""

from __future__ import annotations

import re

MAX_REGEX_LENGTH = 4096

_RE2_ALPHA_ESCAPES = frozenset("AdDsSwWafnrtvx")
_RE2_ESCAPED_PUNCTUATION = frozenset(r"\\.*+?()[]{}|^$-")
_COUNTED_REPETITION_RE = re.compile(r"\{([0-9]+)(?:,([0-9]*))?\}")


class UnsupportedRegexError(ValueError):
    def __init__(self, field: str, message: str):
        super().__init__(message)
        self.field = field
        self.message = message


def _raise_unsupported_regex(path: str) -> None:
    raise UnsupportedRegexError(
        path,
        f"Sing-box Source {path} uses regular-expression syntax outside the "
        "supported Go RE2-compatible subset",
    )


def validate_re2_subset(pattern: str, path: str) -> None:
    if len(pattern) > MAX_REGEX_LENGTH:
        _raise_unsupported_regex(path)
    # Keep only syntax with the same structural meaning in Python and Go RE2.
    _reject_ambiguous_re2_syntax(pattern, path)
    try:
        re.compile(pattern)
    except (re.error, RecursionError, MemoryError, OverflowError) as exc:
        raise UnsupportedRegexError(
            path,
            f"Sing-box Source {path} contains an invalid regular expression",
        ) from exc

    class_end = 0
    index = 0
    while index < len(pattern):
        character = pattern[index]
        if character == "\\":
            if index + 1 >= len(pattern):
                raise UnsupportedRegexError(
                    path,
                    f"Sing-box Source {path} contains an invalid regular expression",
                )
            escaped = pattern[index + 1]
            if escaped.isdigit() or escaped == "Z":
                _raise_unsupported_regex(path)
            if escaped.isalpha() and escaped not in _RE2_ALPHA_ESCAPES:
                _raise_unsupported_regex(path)
            if not escaped.isalnum() and escaped not in _RE2_ESCAPED_PUNCTUATION:
                _raise_unsupported_regex(path)
            index += 2
            continue
        if index < class_end:
            index += 1
            continue
        if character == "[":
            class_end = _character_class_end(pattern, index)
            index += 1
            continue
        if pattern.startswith("(?", index):
            _raise_unsupported_regex(path)
        if character in "*+?" and pattern[index + 1 : index + 2] == "+":
            _raise_unsupported_regex(path)
        if character == "{":
            repetition = _COUNTED_REPETITION_RE.match(pattern, index)
            if repetition is None:
                _raise_unsupported_regex(path)
            bounds = [
                int(bound) for bound in repetition.groups() if bound not in {None, ""}
            ]
            if any(bound > 1000 for bound in bounds):
                _raise_unsupported_regex(path)
            if pattern[repetition.end() : repetition.end() + 1] == "+":
                _raise_unsupported_regex(path)
            index = repetition.end()
            continue
        if character == "}":
            _raise_unsupported_regex(path)
        index += 1

    _validate_repeat_expansion(pattern, path)


def _reject_ambiguous_re2_syntax(pattern: str, path: str) -> None:
    index = 0
    while index < len(pattern):
        character = pattern[index]
        if character == "\\":
            index += 2
            continue
        if character == "[":
            class_end = _character_class_end(pattern, index)
            if "[:" in pattern[index + 1 : class_end]:
                _raise_unsupported_regex(path)
            index = class_end
            continue
        if character == "{":
            closing = pattern.find("}", index + 1)
            if closing != -1 and any(
                digit.isdecimal() and not digit.isascii()
                for digit in pattern[index + 1 : closing]
            ):
                _raise_unsupported_regex(path)
            repetition = _COUNTED_REPETITION_RE.match(pattern, index)
            if repetition is not None and any(
                _has_leading_zero(bound)
                for bound in repetition.groups()
                if bound not in {None, ""}
            ):
                _raise_unsupported_regex(path)
            if repetition is not None:
                index = repetition.end()
                continue
        index += 1


def _has_leading_zero(value: str) -> bool:
    return len(value) > 1 and value.startswith("0")


def _validate_repeat_expansion(pattern: str, path: str) -> None:
    group_repeated = [0]
    pending_cost: int | None = None
    pending_repeated = False
    can_repeat = False
    index = 0

    def flush_pending() -> None:
        nonlocal pending_cost, pending_repeated
        if pending_cost is not None and pending_repeated:
            group_repeated[-1] += pending_cost
        pending_cost = None
        pending_repeated = False

    while index < len(pattern):
        character = pattern[index]
        if character == "\\":
            flush_pending()
            pending_cost = 1
            can_repeat = True
            index += 2
            continue
        if character == "[":
            flush_pending()
            pending_cost = 1
            can_repeat = True
            index = _character_class_end(pattern, index)
            continue
        if character == "(":
            flush_pending()
            can_repeat = False
            group_repeated.append(0)
            index += 1
            continue
        if character == ")":
            flush_pending()
            repeated = group_repeated.pop()
            pending_cost = repeated if repeated > 0 else 1
            pending_repeated = repeated > 0
            can_repeat = True
            index += 1
            continue
        if character == "|":
            flush_pending()
            can_repeat = False
            index += 1
            continue
        if character in "*+?":
            if pending_cost is None or not can_repeat:
                _raise_unsupported_regex(path)
            can_repeat = False
            index += 1
            if pattern[index : index + 1] == "?":
                index += 1
            continue
        if character == "{":
            repetition = _COUNTED_REPETITION_RE.match(pattern, index)
            if repetition is None or pending_cost is None or not can_repeat:
                _raise_unsupported_regex(path)
            minimum_text, maximum_text = repetition.groups()
            multiplier = (
                int(minimum_text) if maximum_text in {None, ""} else int(maximum_text)
            )
            if pending_cost * multiplier > 1000:
                _raise_unsupported_regex(path)
            pending_cost *= multiplier
            pending_repeated = True
            can_repeat = False
            index = repetition.end()
            if pattern[index : index + 1] == "?":
                index += 1
            continue

        flush_pending()
        pending_cost = 1
        can_repeat = True
        index += 1


def _character_class_end(pattern: str, start: int) -> int:
    index = start + 1
    if pattern[index : index + 1] == "^":
        index += 1
    if pattern[index : index + 1] == "]":
        index += 1
    while index < len(pattern):
        character = pattern[index]
        if character == "\\":
            index += 2
            continue
        if character == "]":
            return index + 1
        index += 1
    return len(pattern)
