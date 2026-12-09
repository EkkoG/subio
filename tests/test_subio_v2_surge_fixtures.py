from pathlib import Path

from subio_v2.adapters.surge.emitter import SurgeEmitter
from subio_v2.adapters.surge.parser import SurgeParser

FIXTURE_DIR = Path(__file__).parent / "fixtures" / "surge" / "official"


def test_official_basic_proxy_fixture_is_parseable():
    content = (FIXTURE_DIR / "basic.conf").read_text()

    result = SurgeParser().parse_result(content)

    assert result.issues == []
    assert [node.name for node in result.nodes] == [
        "http",
        "https",
        "socks",
        "ss",
        "vmess",
        "trojan",
        "snell",
        "tuic",
        "hysteria2",
        "ssh",
    ]
    output = SurgeEmitter().emit_result(result.nodes).content
    assert "test-udp=probe.example@198.51.100.1" in output
    assert len(SurgeParser().parse_result(output).nodes) == 10


def test_surge_proxy_groups_remain_outside_node_ir():
    result = SurgeParser().parse_result(
        """
[Proxy]
On = direct

[Proxy Group]
Auto = url-test, On, url=https://example.com/ping
"""
    )

    assert result.issues == []
    assert [node.name for node in result.nodes] == ["On"]


def test_official_quoted_alpn_regression_baseline():
    node = SurgeParser().parse_result(
        '[Proxy]\ntuic = tuic-v5, example.com, 443, uuid=u, password=p, alpn="h3,h2"'
    ).nodes[0]

    assert node.tls.alpn == ["h3", "h2"]


def test_official_udp_and_hysteria2_regression_baseline():
    content = """
[Proxy]
http = http, example.com, 80
hysteria2 = hysteria2, example.com, 443, password=p, gecko-password=secret
"""
    nodes = SurgeParser().parse_result(content).nodes
    output = SurgeEmitter().emit_result(nodes).content

    http_line = next(line for line in output.splitlines() if line.startswith("http ="))
    assert "udp-relay" not in http_line
    assert "gecko-password=secret" in output


def test_official_node_attachment_fixture_is_parseable():
    content = (FIXTURE_DIR / "document-resources.conf").read_text()

    result = SurgeParser().parse_result(content)

    assert result.issues == []
    assert [node.name for node in result.nodes] == [
        "Office WG",
        "My Tailnet",
        "On",
        "Off",
    ]


def test_official_opaque_and_external_fixtures_follow_security_boundary():
    opaque = SurgeParser(source_kind="remote").parse_result(
        (FIXTURE_DIR / "opaque.conf").read_text()
    )
    remote_external = SurgeParser(source_kind="remote").parse_result(
        (FIXTURE_DIR / "external.conf").read_text()
    )
    local_external = SurgeParser(source_kind="local").parse_result(
        (FIXTURE_DIR / "external.conf").read_text()
    )

    assert opaque.issues == []
    assert [node.type.value for node in opaque.nodes] == ["masque", "trusttunnel"]
    assert remote_external.nodes == []
    assert remote_external.issues[0].code == "parse.unsupported-protocol"
    assert local_external.nodes == []
    assert local_external.issues[0].code == "parse.unsupported-protocol"
