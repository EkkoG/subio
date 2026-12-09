from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from importlib import import_module
from typing import Any

from subio_v2.core.dialect import DialectContext
from subio_v2.core.parameters import ParameterValue


def _text(content: str | dict[str, Any], template: bool) -> str:
    return content


def _unavailable_fragment(rendered: str, key: str) -> str:
    raise ValueError(f"nodes.{key}() is only available for sing-box templates")


@dataclass(frozen=True)
class FormatRepresentation:
    """Format-owned presentation of successful node output to templates."""

    serialize: Callable[[str | dict[str, Any], bool], str] = _text
    legacy_names: Callable[[list[str]], list[str] | str] = lambda names: names
    fragment: Callable[[str, str], str] = _unavailable_fragment
    validate_template: Callable[[str, str], None] = lambda content, path: None


@dataclass(frozen=True)
class TargetCommonPolicy:
    tfo: bool
    mptcp: bool
    dialer_proxy: bool

    def as_feature_map(self) -> dict[str, bool]:
        return {
            "tfo": self.tfo,
            "mptcp": self.mptcp,
            "dialer_proxy": self.dialer_proxy,
        }


@dataclass(frozen=True)
class FormatSpec:
    name: str
    aliases: frozenset[str] = frozenset()
    deprecated: bool = False
    replacement: str | None = None
    parser_factory: Callable[..., Any] | None = None
    emitter_factory: Callable[[], Any] | None = None
    common_policy: TargetCommonPolicy | None = None
    parameterized_input: bool = False
    target_factory: Callable[[TargetCommonPolicy], Any] | None = None
    representation_factory: Callable[[], FormatRepresentation] = FormatRepresentation


@dataclass(frozen=True)
class FormatResolution:
    requested: str
    canonical: str
    alias: bool
    deprecated: bool
    replacement: str | None


def _attr(module_path: str, name: str) -> Any:
    return getattr(import_module(f"subio_v2.adapters.{module_path}"), name)


def _clash_parser(dialect: str) -> Callable[..., Any]:
    return lambda *, parameters=None, source_kind="unknown", **_: _attr(
        "clash_family.parser", "ClashParser"
    )(DialectContext(dialect, "yaml"), parameters=parameters, source_kind=source_kind)


def _simple_parser(module_path: str, cls_name: str, *, pass_params: bool = False) -> Callable[..., Any]:
    if pass_params:
        return lambda *, parameters=None, source_kind="unknown", **_: _attr(
            module_path, cls_name
        )(parameters=parameters, source_kind=source_kind)
    return lambda *, source_kind="unknown", **_: _attr(module_path, cls_name)(
        source_kind=source_kind
    )


def _emitter(module_path: str, cls_name: str, **kwargs: Any) -> Callable[[], Any]:
    return lambda: _attr(module_path, cls_name)(**kwargs)


def _target(module_path: str, *prefix_args: Any) -> Callable[[TargetCommonPolicy], Any]:
    return lambda policy: _attr(module_path, "make_target")(*prefix_args, policy)


def _yaml_representation() -> FormatRepresentation:
    return FormatRepresentation(serialize=_attr("clash_family.emitter", "serialize_nodes"))


def _legacy_names_representation(module_path: str) -> Callable[[], FormatRepresentation]:
    return lambda: FormatRepresentation(
        legacy_names=_attr(module_path, "legacy_policy_names")
    )


def _singbox_representation() -> FormatRepresentation:
    mod = import_module("subio_v2.adapters.singbox.emitter")
    return FormatRepresentation(
        serialize=mod.serialize_nodes,
        fragment=mod.template_fragment,
        validate_template=mod.validate_template,
    )


_FORMAT_SPECS = (
    FormatSpec(
        "mihomo",
        aliases=frozenset({"clash-meta"}),
        parser_factory=_clash_parser("mihomo"),
        emitter_factory=_emitter("clash_family.emitter", "ClashEmitter", platform="mihomo"),
        target_factory=_target("clash_family.target", "mihomo"),
        representation_factory=_yaml_representation,
        common_policy=TargetCommonPolicy(tfo=True, mptcp=True, dialer_proxy=True),
        parameterized_input=True,
    ),
    FormatSpec(
        "clash",
        deprecated=True,
        replacement="mihomo",
        parser_factory=_clash_parser("clash"),
        emitter_factory=_emitter("clash_family.emitter", "ClashEmitter", platform="clash"),
        target_factory=_target("clash_family.target", "clash"),
        representation_factory=_yaml_representation,
        common_policy=TargetCommonPolicy(tfo=False, mptcp=False, dialer_proxy=False),
        parameterized_input=True,
    ),
    FormatSpec(
        "stash",
        parser_factory=_simple_parser("clash_family.parser", "StashParser"),
        emitter_factory=_emitter("clash_family.emitter", "StashEmitter"),
        target_factory=_target("clash_family.target", "stash"),
        representation_factory=_yaml_representation,
        common_policy=TargetCommonPolicy(tfo=True, mptcp=False, dialer_proxy=True),
    ),
    FormatSpec(
        "surge",
        parser_factory=_simple_parser("surge.parser", "SurgeParser"),
        emitter_factory=_emitter("surge.emitter", "SurgeEmitter"),
        target_factory=_target("surge.target"),
        representation_factory=_legacy_names_representation("surge.emitter"),
        common_policy=TargetCommonPolicy(tfo=True, mptcp=False, dialer_proxy=True),
    ),
    FormatSpec(
        "dae",
        emitter_factory=_emitter("links.dae", "DaeEmitter"),
        target_factory=_target("links.target", "dae"),
        representation_factory=_legacy_names_representation("links.dae"),
        common_policy=TargetCommonPolicy(tfo=False, mptcp=True, dialer_proxy=True),
    ),
    FormatSpec(
        "v2rayn",
        parser_factory=lambda **_: _attr("links.parser", "V2RayNParser")(),
        emitter_factory=_emitter("links.v2rayn", "V2RayNEmitter"),
        target_factory=_target("links.target", "v2rayn"),
        common_policy=TargetCommonPolicy(tfo=False, mptcp=False, dialer_proxy=False),
    ),
    FormatSpec(
        "sing-box",
        parser_factory=_simple_parser("singbox.parser", "SingBoxParser"),
        emitter_factory=_emitter("singbox.emitter", "SingBoxEmitter"),
        target_factory=_target("singbox.target"),
        representation_factory=_singbox_representation,
        common_policy=TargetCommonPolicy(tfo=True, mptcp=True, dialer_proxy=True),
    ),
    FormatSpec(
        "subio",
        parser_factory=_simple_parser("subio.parser", "SubioParser", pass_params=True),
        parameterized_input=True,
    ),
)


_FORMAT_BY_NAME = {spec.name: spec for spec in _FORMAT_SPECS}
_FORMAT_BY_REQUESTED = {
    requested: spec
    for spec in _FORMAT_SPECS
    for requested in (spec.name, *spec.aliases)
}
if len(_FORMAT_BY_NAME) != len(_FORMAT_SPECS):
    raise RuntimeError("Duplicate format name")
if len(_FORMAT_BY_REQUESTED) != sum(1 + len(spec.aliases) for spec in _FORMAT_SPECS):
    raise RuntimeError("Duplicate format alias")


def all_formats() -> tuple[FormatSpec, ...]:
    return _FORMAT_SPECS


def resolve_format(format_name: str) -> FormatResolution | None:
    spec = _FORMAT_BY_REQUESTED.get(format_name)
    if spec is None:
        return None
    alias = format_name != spec.name
    return FormatResolution(
        requested=format_name,
        canonical=spec.name,
        alias=alias,
        deprecated=spec.deprecated,
        replacement=spec.name if alias else spec.replacement,
    )


def normalize_format(format_name: str) -> str:
    resolution = resolve_format(format_name)
    return resolution.canonical if resolution is not None else format_name


def get_format(format_name: str) -> FormatSpec | None:
    return _FORMAT_BY_REQUESTED.get(format_name)


def common_policy_for_format(format_name: str) -> TargetCommonPolicy | None:
    spec = get_format(format_name)
    return spec.common_policy if spec is not None else None


def get_parser(
    format_name: str,
    *,
    source_kind: str = "unknown",
    parameterized: bool = False,
    parameters: Mapping[str, ParameterValue] | None = None,
) -> Any | None:
    spec = get_format(format_name)
    if parameterized:
        if source_kind != "local" or spec is None or not spec.parameterized_input:
            raise ValueError(
                "Parameterized providers require a supported local file format"
            )
        if parameters is None:
            raise ValueError("Parameterized providers require runtime bindings")
    elif parameters is not None:
        raise ValueError("Provider parameter bindings require explicit opt-in")
    if spec is None or spec.parser_factory is None:
        return None
    return spec.parser_factory(
        source_kind=source_kind,
        parameters=parameters,
    )


def get_emitter(format_name: str) -> Any | None:
    spec = get_format(format_name)
    return spec.emitter_factory() if spec and spec.emitter_factory else None


def get_representation(format_name: str) -> FormatRepresentation:
    spec = get_format(format_name)
    return spec.representation_factory() if spec else FormatRepresentation()


def get_target(format_name: str) -> Any | None:
    spec = get_format(format_name)
    return (
        spec.target_factory(spec.common_policy)
        if spec and spec.target_factory
        else None
    )
