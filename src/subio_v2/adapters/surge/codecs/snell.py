from __future__ import annotations

from subio_v2.adapters.checks import check_snell_options
from subio_v2.adapters.surge.codecs._base import SurgeUdpBehavior, _spec
from subio_v2.adapters.surge.codecs._fields import bool_param, int_param, str_param
from subio_v2.adapters.surge.validation import (
    SURGE_SNELL_MODES,
    _error,
    _validate_node_obfs_uri,
)
from subio_v2.core.nodes import Node, Protocol, SnellNode
from subio_v2.core.results import IssueDraft
from subio_v2.core.validation import is_valid_port


def check_snell(node: Node, proto_caps: dict) -> list[IssueDraft]:
    return check_snell_options(node, proto_caps, "surge", check_default_version=False) if isinstance(node, SnellNode) else []


def validate_snell_fields(node: Node) -> list[IssueDraft]:
    assert isinstance(node, SnellNode)
    errors: list[IssueDraft] = []
    if node.udp_port is not None and not is_valid_port(node.udp_port):
        errors.append(_error("udp_port must be between 1 and 65535", "udp_port"))
    if node.mode is not None and node.version == 6 and node.mode not in SURGE_SNELL_MODES:
        errors.append(_error("Snell mode must be one of " + ", ".join(sorted(SURGE_SNELL_MODES)), "mode"))
    _validate_node_obfs_uri(node.obfs_uri, node.obfs, errors)
    return errors


CODECS = (
    _spec(
        "snell",
        protocol=Protocol.SNELL,
        precheck=validate_snell_fields,
        check=check_snell,
        udp=SurgeUdpBehavior.VERSIONED,
        run_target_check_on_parse=True,
        resolve_udp=lambda _kw, _v, kw: bool((ver := kw.get("version")) and ver >= 3),
        params=(
            str_param("psk", default="", emit_policy="always"),
            int_param("version", emit_policy="truthy"),
            bool_param("reuse", default=None, emit_mode="not_none"),
            int_param("udp-port", minimum=1, maximum=65535),
            str_param("mode"),
            str_param("obfs"),
            str_param("obfs-host"),
            str_param("obfs-uri"),
        ),
        constraints={
            "obfs_modes": {"http", "tls"},
            "obfs_modes_by_version": {
                1: {"http", "tls"}, 2: {"http", "tls"}, 3: {"http", "tls"},
                4: {"http"}, 5: {"http"}, 6: set(),
            },
            "reuse_versions": {4, 5, 6},
            "versions": {1, 2, 3, 4, 5, 6},
        },
        supported_fields=("psk", "version", "reuse", "udp_port", "mode", "obfs", "obfs_host", "obfs_uri", "obfs_opts"),
    ),
)
