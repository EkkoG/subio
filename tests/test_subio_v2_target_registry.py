import subio_v2.adapters.clash_family.codecs as clash_registry
from subio_v2.adapters.catalog import common_policy_for_format
from subio_v2.adapters.links import codecs as links
from subio_v2.adapters.singbox.codecs import (
    SINGBOX_ENDPOINT_CODECS,
    SINGBOX_OUTBOUND_CODECS,
)
from tests.support_target_views import protocols_for_target


def test_target_registry_owns_platform_common_policy():
    assert common_policy_for_format("clash-meta") == common_policy_for_format("mihomo")
    assert common_policy_for_format("unknown") is None


def test_clash_codecs_do_not_declare_surge_or_link_target_constraints():
    for codec in clash_registry.all():
        assert {"surge", "dae", "v2rayn"}.isdisjoint(codec.target_constraints)


def test_singbox_target_matches_actual_codec_registries():
    assert SINGBOX_OUTBOUND_CODECS.keys().isdisjoint(SINGBOX_ENDPOINT_CODECS)
    assert protocols_for_target("sing-box") == frozenset(
        protocol.value
        for protocol in {*SINGBOX_OUTBOUND_CODECS, *SINGBOX_ENDPOINT_CODECS}
    )


def test_link_input_schemes_are_owned_by_bidirectional_codecs():
    assert links.input_schemes() == {"ss", "vmess", "vless", "trojan"}
    assert all(codec.parse is not None for codec in links.all_codecs() if codec.schemes)
