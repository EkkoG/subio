import pytest

from subio_v2.adapters.surge.codecs import DEFAULT_SURGE_TARGET
from subio_v2.adapters.surge.emitter import SurgeEmitter
from subio_v2.adapters.surge.parser import SurgeParser


@pytest.mark.parametrize(
    "line",
    [
        "http = http, example.com, 80, udp-relay=true",
        "vmess = vmess, example.com, 443, username=u, udp-relay=false",
        "snell = snell, example.com, 443, psk=p, version=5, udp-relay=true",
        "masque = masque, example.com, 443, udp-relay=true",
        "trust = trust-tunnel, example.com, 443, username=u, password=p, udp-relay=false",
    ],
)
def test_non_explicit_udp_codecs_reject_udp_relay_parameter(line):
    result = SurgeParser().parse_result(line)

    assert result.nodes == []
    assert result.issues[0].code == "parse.protocol-parameter"


@pytest.mark.parametrize("keyword", ["direct", "reject", "reject-drop"])
def test_builtin_aliases_reject_positional_arguments(keyword):
    result = SurgeParser().parse_result(f"Alias = {keyword}, unexpected")

    assert result.nodes == []
    assert result.issues[0].code == "parse.line"


def test_latest_is_the_only_current_surge_target():
    assert DEFAULT_SURGE_TARGET == "latest"
    assert SurgeParser(target_version="latest").target_version == "latest"
    assert SurgeEmitter(target_version="latest").target_version == "latest"
    with pytest.raises(ValueError, match="latest Surge target"):
        SurgeParser(target_version="6.8")
    with pytest.raises(ValueError, match="latest Surge target"):
        SurgeEmitter(target_version="6.8")
