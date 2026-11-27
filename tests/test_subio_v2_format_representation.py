from pathlib import Path

import pytest

from subio_v2.adapters.base import BaseEmitter
from subio_v2.adapters.clash_family.emitter import ClashEmitter
from subio_v2.core.nodes import DirectNode, Node, Protocol, ShadowsocksNode
from subio_v2.core.results import EmissionFragments, EmissionResult
from subio_v2.workflow.artifacts import ArtifactGenerationService
from subio_v2.workflow.engine import WorkflowEngine
from subio_v2.workflow.selectors import SelectorEngine
from subio_v2.workflow.template import TemplateRenderer
from subio_v2.workflow.template_context import build_template_context


def context(platform, rendered="rendered"):
    return build_template_context(
        platform=platform,
        rendered=rendered,
        nodes=[ShadowsocksNode(name="node")],
        fragments=EmissionFragments(),
        selector_engine=SelectorEngine({}),
    )


def test_template_alias_uses_canonical_representation():
    assert context("clash-meta")["proxies_names"] == ["node"]
    with pytest.raises(ValueError, match="nodes.endpoints"):
        context("clash-meta")["nodes"].endpoints()


def _ss() -> ShadowsocksNode:
    return ShadowsocksNode(
        name="proxy",
        type=Protocol.SHADOWSOCKS,
        server="example.com",
        port=8388,
        cipher="aes-256-gcm",
        password="secret",
    )


def test_template_node_api_is_consistent_and_secret_safe(tmp_path):
    (tmp_path / "nodes.j2").write_text(
        "{{ nodes.names() | join(',') }}|{{ nodes.count() }}|"
        "{{ nodes.exists() }}|{{ nodes.summaries is undefined }}"
    )
    node = _ss()
    fragments = ClashEmitter().emit_result([node]).fragments
    values = build_template_context(
        platform="mihomo",
        rendered="- name: proxy",
        nodes=[node],
        fragments=fragments,
        selector_engine=SelectorEngine(),
    )
    output = TemplateRenderer(str(tmp_path)).render("nodes.j2", values)
    assert output == "proxy|1|True|True"
    assert "secret" not in output


def test_workflow_uses_bounded_template_context_without_platform_branch(
    tmp_path: Path, monkeypatch
):
    (tmp_path / "custom.j2").write_text(
        "{{ nodes.names() | join(',') }}|{{ custom_value is undefined }}|"
        "{{ private is undefined }}"
    )
    (tmp_path / "source.txt").write_text("unused")
    config = tmp_path / "config.toml"
    config.write_text(
        """
[[provider]]
name = "source"
type = "custom"
file = "source.txt"

[[artifact]]
name = "out.txt"
type = "custom"
providers = ["source"]
template = "custom.j2"
""".strip()
    )

    class CustomEmitter(BaseEmitter):
        platform = "clash-meta"

        def emit_result(self, nodes: list[Node]) -> EmissionResult[str]:
            return EmissionResult(content="payload", supported_nodes=nodes)

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        "subio_v2.workflow.artifacts.get_emitter",
        lambda _emitter_type: CustomEmitter(),
    )
    engine = WorkflowEngine(str(config), dry_run=True)
    providers = {
        "source": [DirectNode(name="direct", type=Protocol.DIRECT, udp=False)]
    }

    result = ArtifactGenerationService(
        engine.config,
        providers,
        {},
        engine.renderer,
        engine._local_rulesets,
        engine.global_age_public_key,
    ).generate()
    engine.publisher.commit(result.drafts)

    assert (tmp_path / "dist/out.txt").read_text() == "direct|True|True"
