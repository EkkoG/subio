from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

ParameterValue = str | int | bool
PARAMETER_NAME_RE_STR = r"[A-Za-z_][A-Za-z0-9_]{0,63}"
PARAMETER_NAME_PATTERN = re.compile(rf"{PARAMETER_NAME_RE_STR}\Z", re.ASCII)
_TOKEN = re.compile(rf"{{\{{\s*params\.({PARAMETER_NAME_RE_STR})\s*\}}}}")
_PARAMS_START = re.compile(r"{{\s*params\b")


class MissingParameterError(ValueError):
    """A referenced rendering parameter has neither a request value nor a default."""


def bind_document_parameters(
    data: Any, node_key: str, parameters: Mapping[str, ParameterValue]
) -> Any:
    """Copy a decoded document and bind original scalar occurrences once."""

    def bind_scalar(value: str, allowed: bool) -> ParameterValue:
        if "{{" not in value:
            return value
        matches = list(_TOKEN.finditer(value))
        if _PARAMS_START.search(_TOKEN.sub("", value)):
            raise ValueError("Malformed provider parameter placeholder")
        if not matches:
            return value
        if not allowed:
            raise ValueError("Provider parameters are only allowed in node scalar values")
        for match in matches:
            if match[1] not in parameters:
                raise MissingParameterError("Missing rendering parameter")
        if len(matches) == 1 and matches[0].span() == (0, len(value)):
            replacement = parameters[matches[0][1]]
            if type(replacement) not in (str, int, bool):
                raise ValueError("Provider parameters must be scalar values")
            return replacement
        if any(type(parameters[match[1]]) is not str for match in matches):
            raise ValueError("Embedded provider parameters must be strings")
        return _TOKEN.sub(lambda match: parameters[match[1]], value)

    def visit(value: Any, allowed: bool, ancestors: frozenset[int], *, root: bool = False) -> Any:
        if isinstance(value, tuple):
            raise ValueError("Unsupported tuple in parameterized provider document")
        if isinstance(value, (dict, list, set)):
            identity = id(value)
            if identity in ancestors:
                raise ValueError("Cyclic parameterized provider document")
            ancestors = ancestors | {identity}
            if isinstance(value, list):
                return [visit(item, allowed, ancestors) for item in value]
            if isinstance(value, set):
                return {visit(item, False, ancestors) for item in value}
            copied = {}
            for key, item in value.items():
                visit(key, False, ancestors)
                item_allowed = key == node_key and isinstance(item, list) if root else allowed
                copied[key] = visit(item, item_allowed, ancestors)
            return copied
        return bind_scalar(value, allowed) if isinstance(value, str) else value

    return visit(data, False, frozenset(), root=isinstance(data, dict))
