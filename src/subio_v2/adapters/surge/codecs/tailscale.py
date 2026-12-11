from __future__ import annotations

import copy
from typing import Any

from subio_v2.adapters.surge.codecs._base import SurgeUdpBehavior, _spec
from subio_v2.adapters.surge.codecs._fields import (
    EndpointMode,
    SurgeParamSpec,
    SurgeSectionCodec,
    append_unknown_section_lines,
    bool_param,
    csv_section_param,
    int_param,
    param_group,
    require_section,
    section_scalar,
    str_param,
)
from subio_v2.adapters.surge.resources import SurgeNamedSection, get_surge_node_attachments
from subio_v2.adapters.surge.syntax import SurgeParameter, SurgeParameters, SurgeProxyRecord
from subio_v2.adapters.surge.validation import (
    SURGE_TS_SECTION_KEYS,
    _strict_bool,
    _strict_int,
    validate_advertise_routes,
    validate_passthrough_ports,
)
from subio_v2.core.nodes import Node, Protocol, TailscaleNode
from subio_v2.core.results import IssueDraft, IssueSeverity


def _parse_ts_auth(_record: SurgeProxyRecord, values: dict[str, str]) -> dict[str, Any]:
    auth_key = values.get("auth-key") or None
    interactive = _strict_bool(values["interactive-login"], "interactive-login") if "interactive-login" in values else False
    if bool(auth_key) == interactive:
        raise ValueError("exactly one of auth-key and interactive-login=true is required")
    return {"auth_key": auth_key, "interactive_login": interactive}


def _emit_ts_auth(node: Node, _k: dict[int, str]) -> list[SurgeParameter]:
    assert isinstance(node, TailscaleNode)
    if node.auth_key:
        return [SurgeParameter("auth-key", section_scalar(node.auth_key, "auth_key"))]
    return [SurgeParameter("interactive-login", "true")] if node.interactive_login else []


def _scalar_str_param(key: str, attr: str | None = None) -> SurgeParamSpec:
    target = attr or key.replace("-", "_")
    base = str_param(key, target)
    return SurgeParamSpec(
        base.consumed_keys,
        parse_kwargs=base.parse_kwargs,
        emit_params=lambda node, _k: (
            [SurgeParameter(key, section_scalar(val, target))] if (val := getattr(node, target)) else []
        ),
    )


_TS_FIELDS: tuple[SurgeParamSpec, ...] = (
    param_group(
        consumed_keys=("auth-key", "interactive-login"),
        parse_kwargs=_parse_ts_auth,
        emit_params=_emit_ts_auth,
    ),
    _scalar_str_param("control-url"),
    _scalar_str_param("hostname"),
    _scalar_str_param("exit-node"),
    bool_param("derp-only", field_on_error="section"),
    bool_param("auto-add-magic-dns-rule", default=None, emit_mode="not_none", field_on_error="section"),
    int_param("idle-keepalive", strict_parse_error=False),
    bool_param("prefer-ipv6", field_on_error="section"),
    csv_section_param("dns-server", "dns_servers"),
    int_param("mtu", minimum=576, maximum=1420, strict_parse_error=False),
)


def parse_tailscale_section(
    record: SurgeProxyRecord,
    named_sections: dict[tuple[str, str], SurgeNamedSection],
) -> TailscaleNode:
    section_name, section_key, section, values = require_section(record, named_sections, "tailscale", "Tailscale")
    sec_record = SurgeProxyRecord(
        name=record.name,
        type="tailscale",
        parameters=SurgeParameters(SurgeParameter(k, v) for k, vals in values.items() for v in vals),
    )
    last = {k: v[-1] for k, v in values.items() if v[-1] != "" or k in {"auth-key", "control-url", "hostname", "exit-node"}}
    kwargs: dict[str, Any] = {}
    for spec in _TS_FIELDS:
        try:
            kwargs.update(spec.parse_kwargs(sec_record, last))
        except ValueError as exc:
            raise ValueError(str(exc)) from exc

    ts_extra: dict[str, Any] = {}
    semantic = sorted(set(values) - SURGE_TS_SECTION_KEYS)
    if "magic-dns-short-name" in values:
        ts_extra["magic-dns-short-name"] = _strict_bool(values["magic-dns-short-name"][-1], "magic-dns-short-name")
        semantic.append("magic-dns-short-name")
    if "listen-port" in values:
        ts_extra["listen-port"] = _strict_int(values["listen-port"][-1], "listen-port", minimum=1, maximum=65535)
        semantic.append("listen-port")
    for alias in ("accept-incoming", "allow-peer-access"):
        if alias in values:
            ts_extra[alias] = _strict_bool(values[alias][-1], alias)
            semantic.append(alias)
    if "peer-passthrough-ports" in values:
        ts_extra["peer-passthrough-ports"] = validate_passthrough_ports(values["peer-passthrough-ports"][-1])
        semantic.append("peer-passthrough-ports")
    if "advertise-exit-node" in values:
        ts_extra["advertise-exit-node"] = _strict_bool(values["advertise-exit-node"][-1], "advertise-exit-node")
        semantic.append("advertise-exit-node")
    if "advertise-routes" in values:
        ts_extra["advertise-routes"] = validate_advertise_routes(values["advertise-routes"][-1])
        semantic.append("advertise-routes")

    node = TailscaleNode(name=record.name, type=Protocol.TAILSCALE, server=None, port=None, udp=True, **kwargs)
    ext = node.source_extensions.setdefault("surge", {})
    ext.update({"section_name": section_name, "interactive_state_reference": node.interactive_login})
    if ts_extra:
        ext["tailscale"] = ts_extra
    if semantic:
        ext["semantic_fields"] = sorted(set(semantic))
    get_surge_node_attachments(node).named_sections[section_key] = copy.deepcopy(section)
    return node


def emit_tailscale_section(node: Node, existing: SurgeNamedSection | None) -> tuple[str, ...]:
    lines = [f"{p.key} = {p.value}" for spec in _TS_FIELDS for p in spec.emit_params(node, {})]
    ts_extra = node.source_extensions.get("surge", {}).get("tailscale", {})
    for key in (
        "magic-dns-short-name", "listen-port", "accept-incoming", "allow-peer-access",
        "peer-passthrough-ports", "advertise-exit-node", "advertise-routes",
    ):
        if key in ts_extra:
            val = ts_extra[key]
            formatted = str(val).lower() if isinstance(val, bool) else section_scalar(str(val), f"source_extensions.surge.tailscale.{key}")
            lines.append(f"{key} = {formatted}")
    return append_unknown_section_lines(lines, existing, SURGE_TS_SECTION_KEYS)


def check_tailscale(node: Node, _proto_caps: dict) -> list[IssueDraft]:
    assert isinstance(node, TailscaleNode)
    warnings: list[IssueDraft] = []
    if node.mtu is not None and not 576 <= node.mtu <= 1420:
        warnings.append(IssueDraft(
            IssueSeverity.ERROR, "Tailscale mtu must be an integer from 576 to 1420",
            "mtu", code="conversion.invalid-value",
        ))
    interactive_ref = bool(node.source_extensions.get("surge", {}).get("interactive_state_reference"))
    if not node.auth_key and not (node.interactive_login and interactive_ref):
        warnings.append(IssueDraft(
            IssueSeverity.ERROR,
            "Surge Tailscale output requires an auth-key or an existing Surge interactive-login state reference",
            "auth_key",
        ))
    if node.exit_node == "auto:any":
        warnings.append(IssueDraft(
            IssueSeverity.ERROR,
            "Mihomo exit-node 'auto:any' has no equivalent Surge selection semantics",
            "exit_node", code="conversion.unsupported-protocol-variant",
        ))
    return warnings


CODECS = (
    _spec(
        "tailscale",
        protocol=Protocol.TAILSCALE,
        check=check_tailscale,
        udp=SurgeUdpBehavior.AUTOMATIC,
        endpoint=EndpointMode.SECTION,
        section_codec=SurgeSectionCodec("tailscale", "Tailscale", parse_tailscale_section, emit_tailscale_section),
        supported_fields=(
            "hostname", "auth_key", "interactive_login", "control_url", "exit_node",
            "derp_only", "auto_add_magic_dns_rule", "idle_keepalive", "prefer_ipv6", "dns_servers", "mtu",
        ),
        dropped_warning_fields=("state_dir", "ephemeral", "accept_routes", "exit_node_allow_lan_access"),
        error_codes={"exit_node_auto_fallback": "conversion.unsupported-protocol-variant"},
    ),
)
