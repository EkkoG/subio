from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterable, Mapping
from types import MappingProxyType
from typing import Annotated, Any, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictInt,
    StrictStr,
    ValidationError,
    model_validator,
)

from subio_v2.core.errors import ConfigError
from subio_v2.core.parameters import ParameterValue

_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}\Z", re.ASCII)
RENDER_TOKEN_PATTERN = re.compile(r"[A-Za-z0-9_-]{32,128}\Z", re.ASCII)
_INTEGER = re.compile(r"[+-]?[0-9]+\Z", re.ASCII)
_TYPES = {"string": str, "integer": int, "boolean": bool}
_StrictParamValue = StrictBool | StrictInt | StrictStr


class ParameterError(ValueError):
    """Invalid rendering input; messages never include parameter values."""


class ParameterLimitError(ParameterError):
    pass


def _validate_text(value: str) -> None:
    try:
        size = len(value.encode("utf-8"))
    except UnicodeEncodeError:
        raise ParameterError("Rendering parameter is not valid UTF-8") from None
    if size > 1024:
        raise ParameterLimitError("Rendering parameter exceeds the size limit")
    if any(unicodedata.category(char) in {"Cc", "Zl", "Zp"} for char in value):
        raise ParameterError("Rendering parameter contains a forbidden character")


class ParameterSpec(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    type: Literal["string", "integer", "boolean"] = "string"
    default: _StrictParamValue | None = Field(default=None, repr=False)
    choices: tuple[_StrictParamValue, ...] | None = Field(default=None, repr=False)
    min: StrictInt | None = None
    max: StrictInt | None = None

    @model_validator(mode="before")
    @classmethod
    def _reject_null_choices_or_bounds(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            raise ValueError("Render parameter declaration must be an object")
        for key in ("choices", "min", "max"):
            if key in data and data[key] is None:
                raise ValueError(f"Render parameter {key} must not be null")
        if "default" in data and data["default"] is None:
            raise ValueError("Render parameter default must not be null")
        return data

    @model_validator(mode="after")
    def _check_declaration(self) -> ParameterSpec:
        if (self.min is not None or self.max is not None) and self.type != "integer":
            raise ValueError("Render parameter min/max require integer type")
        if self.min is not None and self.max is not None and self.min > self.max:
            raise ValueError("Render parameter min cannot exceed max")
        if self.choices is not None and not self.choices:
            raise ValueError("Render parameter choices must be a non-empty list")
        for choice in self.choices or ():
            self.validate_value(choice)
        if self.default is not None:
            self.validate_value(self.default)
        return self

    @classmethod
    def from_mapping(cls, value: Any) -> ParameterSpec:
        try:
            return cls.model_validate(value)
        except (ValidationError, ParameterError) as exc:
            raise ConfigError("Render parameter declaration is invalid") from exc

    def validate_value(self, value: Any) -> None:
        if type(value) is not _TYPES[self.type]:
            raise ParameterError("Rendering parameter has an invalid type")
        if isinstance(value, str):
            _validate_text(value)
        if self.min is not None and value < self.min:
            raise ParameterError("Rendering parameter is below its minimum")
        if self.max is not None and value > self.max:
            raise ParameterError("Rendering parameter exceeds its maximum")
        if self.choices is not None and value not in self.choices:
            raise ParameterError("Rendering parameter is not an allowed choice")


def parse_parameter_specs(value: Any) -> Mapping[str, ParameterSpec]:
    if not isinstance(value, dict) or len(value) > 32:
        raise ConfigError("Artifact params must be an object with at most 32 entries")
    if any(not isinstance(name, str) or not _NAME.fullmatch(name) or name == "token" for name in value):
        raise ConfigError("Render parameter names must be ASCII identifiers; token is reserved")
    return MappingProxyType({name: ParameterSpec.from_mapping(spec) for name, spec in value.items()})


def normalize_parameters(
    declarations: Mapping[str, ParameterSpec], pairs: Iterable[tuple[str, str]]
) -> Mapping[str, ParameterValue]:
    """Normalize decoded rendering pairs after the transport removes auth controls."""
    values: dict[str, ParameterValue] = {}
    for index, (name, raw) in enumerate(pairs):
        if index >= 32:
            raise ParameterLimitError("Too many rendering parameter fields")
        if not isinstance(name, str) or not _NAME.fullmatch(name) or name == "token":
            raise ParameterError("Invalid or reserved rendering parameter name")
        if name in values:
            raise ParameterError("Duplicate rendering parameter")
        if not isinstance(raw, str):
            raise ParameterError("Rendering parameters must be strings")
        _validate_text(raw)
        spec = declarations.get(name)
        if spec is None:
            values[name] = raw
            continue
        if spec.type == "integer":
            if not _INTEGER.fullmatch(raw):
                raise ParameterError("Rendering integer must use signed decimal syntax")
            value: ParameterValue = int(raw)
        elif spec.type == "boolean":
            if raw not in {"true", "false"}:
                raise ParameterError("Rendering boolean must be true or false")
            value = raw == "true"
        else:
            value = raw
        spec.validate_value(value)
        values[name] = value
    for name, spec in declarations.items():
        if name not in values and spec.default is not None:
            values[name] = spec.default
    return MappingProxyType(values)


StrictParamField = Annotated[Mapping[str, ParameterSpec], Field(default_factory=lambda: MappingProxyType({}), repr=False)]
