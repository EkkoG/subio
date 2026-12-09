import json
from pathlib import Path

import pytest

from subio_v2.adapters.catalog import get_parser
from subio_v2.adapters.singbox.emitter import SingBoxEmitter
from subio_v2.core.errors import (
    ArtifactGenerationError,
    ConfigError,
    TemplateRenderError,
)
from subio_v2.core.nodes import (
    MieruNode,
    MieruTransport,
    OpenVPNNode,
    ShadowsocksNode,
)
from subio_v2.workflow.engine import WorkflowEngine


def _write(path: Path, content: str) -> Path:
    path.write_text(content.strip() + "\n")
    return path


def _mixed_nodes(*, detour: str = "edge") -> str:
    return f"""
proxies:
  - name: edge
    type: ss
    server: edge.example.com
    port: 8388
    cipher: aes-256-gcm
    password: outbound-secret
  - name: vpn
    type: openvpn
    server: vpn.example.com
    port: 1194
    ca: ca-secret
    username: alice
    password: endpoint-secret
    dialer-proxy: {detour}
"""


def _workflow_config(*, provider_options: str = "", artifact_options: str = "") -> str:
    return f"""
[[provider]]
name = "source"
type = "mihomo"
file = "nodes.yaml"
{provider_options}

[[artifact]]
name = "client.json"
type = "sing-box"
providers = ["source"]
{artifact_options}
"""


def test_singbox_artifact_emits_mixed_outbounds_and_endpoints_json(
    tmp_path, monkeypatch
):
    _write(tmp_path / "nodes.yaml", _mixed_nodes())
    _write(
        tmp_path / "client.json.j2",
        '{"outbounds": {{ nodes.outbounds() }}, "endpoints": {{ nodes.endpoints() }}}',
    )
    config_path = _write(
        tmp_path / "config.toml",
        _workflow_config(artifact_options='template = "client.json.j2"'),
    )
    monkeypatch.chdir(tmp_path)

    result = WorkflowEngine(str(config_path), dry_run=True).run()

    assert result.errors == []
    assert result.generated == ["client.json"]
    raw_content = (tmp_path / "dist/client.json").read_text()
    content = json.loads(raw_content)
    assert [item["tag"] for item in content["outbounds"]] == ["edge"]
    assert [item["tag"] for item in content["endpoints"]] == ["vpn"]
    assert content["endpoints"][0]["detour"] == "edge"
    assert content["outbounds"][0]["type"] == "shadowsocks"
    assert content["endpoints"][0]["type"] == "openvpn-client"

    parser = get_parser("sing-box", source_kind="local")
    assert parser is not None
    parsed = parser.parse_result(raw_content)
    assert parsed.issues == []
    assert [node.name for node in parsed.nodes] == ["edge", "vpn"]
    assert parsed.nodes[1].dialer_proxy == "edge"


@pytest.mark.parametrize("template", ['{"outbounds": ', '[1, 2]'])
def test_singbox_template_must_render_a_json_object_before_publish(
    tmp_path, monkeypatch, template
):
    _write(tmp_path / "nodes.yaml", _mixed_nodes())
    _write(tmp_path / "client.json.j2", template)
    config_path = _write(
        tmp_path / "config.toml",
        _workflow_config(artifact_options='template = "client.json.j2"'),
    )
    monkeypatch.chdir(tmp_path)

    with pytest.raises(TemplateRenderError, match="sing-box template"):
        WorkflowEngine(str(config_path), dry_run=True).run()

    assert not (tmp_path / "dist").exists()


def test_singbox_template_can_combine_nodes_and_converted_rules(
    tmp_path, monkeypatch
):
    _write(tmp_path / "nodes.yaml", _mixed_nodes())
    snippets = tmp_path / "snippet"
    snippets.mkdir()
    _write(
        snippets / "route_rules",
        """
edge, fallback
DOMAIN-SUFFIX,example.test,{{ edge }}
DST-PORT,443,{{ fallback }}
MATCH,{{ fallback }}
""",
    )
    _write(
        tmp_path / "client.json.j2",
        """
{
  "log": {"level": "info"},
  "outbounds": {{ nodes.outbounds() }},
  "endpoints": {{ nodes.endpoints() }},
  "route": {
    "rules": {{ route_rules("edge", "edge") }},
    "final": "edge"
  }
}
""",
    )
    config_path = _write(
        tmp_path / "config.toml",
        _workflow_config(artifact_options='template = "client.json.j2"'),
    )
    monkeypatch.chdir(tmp_path)

    result = WorkflowEngine(str(config_path), dry_run=True).run()

    assert result.errors == []
    content = json.loads((tmp_path / "dist/client.json").read_text())
    assert [item["tag"] for item in content["outbounds"]] == ["edge"]
    assert [item["tag"] for item in content["endpoints"]] == ["vpn"]
    assert content["route"]["rules"] == [
        {
            "domain_suffix": "example.test",
            "action": "route",
            "outbound": "edge",
        },
        {"port": 443, "action": "route", "outbound": "edge"},
        {"action": "route", "outbound": "edge"},
    ]


def test_singbox_template_blocks_publish_for_unsupported_converted_rule(
    tmp_path, monkeypatch
):
    _write(tmp_path / "nodes.yaml", _mixed_nodes())
    snippets = tmp_path / "snippet"
    snippets.mkdir()
    _write(
        snippets / "route_rules",
        """
proxy
IP-CIDR,192.0.2.0/24,{{ proxy }},no-resolve
""",
    )
    _write(
        tmp_path / "client.json.j2",
        '{"outbounds": {{ nodes.outbounds() }}, '
        '"route": {"rules": {{ route_rules("edge") }}}}',
    )
    config_path = _write(
        tmp_path / "config.toml",
        _workflow_config(artifact_options='template = "client.json.j2"'),
    )
    monkeypatch.chdir(tmp_path)

    with pytest.raises(ArtifactGenerationError) as exc_info:
        WorkflowEngine(str(config_path), dry_run=True).run()

    assert [issue.code for issue in exc_info.value.issues] == [
        "ruleset.unsupported-target-option"
    ]
    assert not (tmp_path / "dist").exists()


def test_singbox_emitter_rejects_duplicate_and_empty_tags_without_secret_leaks():
    duplicate_outbound = ShadowsocksNode(
        name="shared",
        server="edge.example.com",
        port=8388,
        cipher="aes-256-gcm",
        password="outbound-secret",
    )
    duplicate_endpoint = OpenVPNNode(
        name="shared",
        server="vpn.example.com",
        port=1194,
        ca="ca-secret",
        username="alice",
        password="endpoint-secret",
    )
    empty_tag = ShadowsocksNode(
        name="",
        server="empty.example.com",
        port=8388,
        cipher="aes-256-gcm",
        password="empty-secret",
    )

    emission = SingBoxEmitter().emit_result(
        [duplicate_outbound, duplicate_endpoint, empty_tag]
    )

    assert [item["tag"] for item in emission.content["outbounds"]] == ["shared"]
    assert emission.content["endpoints"] == []
    assert {issue.code for issue in emission.errors} >= {
        "conversion.duplicate-node-name"
    }
    assert any(issue.field == "name" for issue in emission.errors)
    assert "outbound-secret" not in repr(emission.issues)
    assert "endpoint-secret" not in repr(emission.issues)
    assert "empty-secret" not in repr(emission.issues)
    assert "ca-secret" not in repr(emission.issues)

    same_obj = SingBoxEmitter().emit_result([duplicate_outbound, duplicate_outbound])
    assert [item["tag"] for item in same_obj.content["outbounds"]] == ["shared"]
    assert same_obj.supported_nodes == [duplicate_outbound]
    assert [issue.code for issue in same_obj.errors] == [
        "conversion.duplicate-node-name"
    ]


def test_singbox_artifact_duplicate_tags_abort_before_publication(
    tmp_path, monkeypatch
):
    _write(
        tmp_path / "nodes.yaml",
        _mixed_nodes().replace("name: vpn", "name: edge"),
    )
    _write(tmp_path / "client.json.j2", '{"outbounds": {{ nodes.outbounds() }}}')
    config_path = _write(
        tmp_path / "config.toml",
        _workflow_config(artifact_options='template = "client.json.j2"'),
    )
    monkeypatch.chdir(tmp_path)

    with pytest.raises(ArtifactGenerationError) as exc_info:
        WorkflowEngine(str(config_path), dry_run=True).run()

    assert [issue.code for issue in exc_info.value.issues] == [
        "conversion.duplicate-node-name"
    ]
    assert not (tmp_path / "dist").exists()
    assert "outbound-secret" not in repr(exc_info.value.issues)
    assert "endpoint-secret" not in repr(exc_info.value.issues)


@pytest.mark.parametrize("detour", ["vpn", "missing"])
def test_singbox_artifact_endpoint_detour_must_reference_emitted_outbound(
    tmp_path, monkeypatch, detour
):
    _write(tmp_path / "nodes.yaml", _mixed_nodes(detour=detour))
    _write(
        tmp_path / "client.json.j2",
        '{"outbounds": {{ nodes.outbounds() }}, "endpoints": {{ nodes.endpoints() }}}',
    )
    config_path = _write(
        tmp_path / "config.toml",
        _workflow_config(artifact_options='template = "client.json.j2"'),
    )
    monkeypatch.chdir(tmp_path)

    with pytest.raises(ArtifactGenerationError) as exc_info:
        WorkflowEngine(str(config_path), dry_run=True).run()

    issue = next(
        issue
        for issue in exc_info.value.issues
        if issue.code == "conversion.invalid-endpoint-detour"
    )
    assert issue.node == "vpn"
    assert issue.field == "dialer_proxy"
    assert issue.artifact == "client.json"
    assert not (tmp_path / "dist").exists()
    assert "endpoint-secret" not in repr(exc_info.value.issues)
    assert "ca-secret" not in repr(exc_info.value.issues)


def test_singbox_artifact_allow_empty_emits_empty_json(tmp_path, monkeypatch):
    _write(
        tmp_path / "nodes.yaml",
        """
proxies:
  - name: unsupported
    type: mieru
    server: mieru.example.com
    port: 443
    transport: TCP
    username: alice
    password: unsupported-secret
""",
    )
    config_path = _write(
        tmp_path / "config.toml",
        _workflow_config(
            artifact_options=(
                'template = "client.json.j2"\n'
                "allow_conversion_errors = true\nallow_empty = true"
            )
        ),
    )
    _write(
        tmp_path / "client.json.j2",
        '{"outbounds": {{ nodes.outbounds() }}, "endpoints": {{ nodes.endpoints() }}}',
    )
    monkeypatch.chdir(tmp_path)

    result = WorkflowEngine(str(config_path), dry_run=True).run()

    assert result.generated == ["client.json"]
    assert json.loads((tmp_path / "dist/client.json").read_text()) == {
        "outbounds": [],
        "endpoints": [],
    }
    assert any(issue.field == "type" for issue in result.errors)
    assert "unsupported-secret" not in repr(result.issues)


@pytest.mark.parametrize(
    ("config_text", "match"),
    [
        (
            """
[[artifact]]
name = "nodes.json"
type = "sing-box"
""",
            "requires a JSON template",
        ),
        (
            """
[[artifact]]
name = "rules.json"
type = "sing-box-ruleset"
ruleset = "local_rules"
""",
            "was removed",
        ),
        (
            """
[[artifact]]
name = "client.json"
type = "sing-box"
template = "client.json"
ruleset = "local_rules"
""",
            "template ruleset callable",
        ),
    ],
    ids=["missing-template", "removed-ruleset-type", "legacy-ruleset-field"],
)
def test_singbox_artifact_config_rejects_invalid_template_or_ruleset_forms(
    tmp_path, config_text, match
):
    config = _write(tmp_path / "config.toml", config_text)

    with pytest.raises(ConfigError, match=match):
        WorkflowEngine(str(config), dry_run=True)


@pytest.mark.parametrize(
    ("outbound", "outbound_field", "secret"),
    [
        (
            ShadowsocksNode(
                name="edge",
                server="edge.example.com",
                port=8388,
                cipher="unsupported-cipher",
                password="failed-secret",
            ),
            "cipher",
            "failed-secret",
        ),
        (
            MieruNode(
                name="edge",
                server="edge.example.com",
                port=443,
                transport=MieruTransport.TCP,
                username="alice",
                password="unsupported-secret",
            ),
            "type",
            "unsupported-secret",
        ),
    ],
    ids=["failed", "unsupported"],
)
def test_singbox_emitter_reports_detour_to_unemitted_outbound(
    outbound, outbound_field, secret
):
    endpoint = OpenVPNNode(
        name="vpn",
        server="vpn.example.com",
        port=1194,
        ca="ca-secret",
        username="alice",
        password="endpoint-secret",
        dialer_proxy="edge",
    )

    emission = SingBoxEmitter().emit_result([outbound, endpoint])

    assert emission.content == {"outbounds": [], "endpoints": []}
    assert any(
        issue.node == "edge" and issue.field == outbound_field
        for issue in emission.errors
    )
    assert any(
        issue.node == "vpn"
        and issue.field == "dialer_proxy"
        and issue.code == "conversion.invalid-endpoint-detour"
        for issue in emission.errors
    )
    assert secret not in repr(emission.issues)
    assert "endpoint-secret" not in repr(emission.issues)
    assert "ca-secret" not in repr(emission.issues)
