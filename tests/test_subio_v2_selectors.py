from pathlib import Path
from types import SimpleNamespace

import pytest

from subio_v2.adapters.base import BaseEmitter
from subio_v2.core.errors import ArtifactGenerationError
from subio_v2.core.errors import ConfigError
from subio_v2.core.nodes import DirectNode, Node, Protocol, ShadowsocksNode
from subio_v2.core.results import EmissionResult
from subio_v2.workflow.artifacts import ArtifactGenerationService
from subio_v2.workflow.config import RunConfig
from subio_v2.workflow.engine import WorkflowEngine
from subio_v2.workflow.selectors import (
    SelectorEngine,
    SelectorSpec,
    resolve_duplicate_names,
)


def node(name: str, protocol: Protocol, provider: str) -> ShadowsocksNode:
    result = ShadowsocksNode(
        name=name,
        type=protocol,
        server="example.com",
        port=8388,
        password="secret",
    )
    result.source_provider = provider
    return result


def _node(name: str, protocol: Protocol = Protocol.DIRECT) -> Node:
    if protocol == Protocol.DIRECT:
        return DirectNode(name=name, type=protocol, udp=False)
    return ShadowsocksNode(
        name=name,
        type=protocol,
        server="example.com",
        port=443,
        password="secret",
    )


def _service(tmp_path: Path, monkeypatch, artifact_type: str = "custom"):
    (tmp_path / "config.toml").write_text(
        f'''
[selectors.streaming]
name_regex = ["HK"]

[[provider]]
name = "source"
type = "custom"
file = "source.txt"

[[artifact]]
name = "out.txt"
type = "{artifact_type}"
providers = ["source"]
selector = "streaming"
template = "out.j2"
'''.strip()
    )
    (tmp_path / "source.txt").write_text("unused")
    (tmp_path / "out.j2").write_text(
        '{{ nodes.names("streaming") | join(",") }}|'
        '{{ nodes.names() | join(",") }}'
    )
    engine = WorkflowEngine(str(tmp_path / "config.toml"), dry_run=True)

    class Emitter(BaseEmitter):
        platform = "mihomo"

        def emit_result(self, nodes: list[Node]) -> EmissionResult[str]:
            return EmissionResult(content="payload", supported_nodes=nodes)

    monkeypatch.setattr(
        "subio_v2.workflow.artifacts.get_emitter", lambda _type: Emitter()
    )
    return engine, ArtifactGenerationService(
        engine.config,
        {},
        {},
        engine.renderer,
        engine._local_rulesets,
        engine.global_age_public_key,
    )


def test_artifact_selector_and_template_selector_share_one_result(tmp_path, monkeypatch):
    engine, service = _service(tmp_path, monkeypatch)
    monkeypatch.chdir(tmp_path)
    service.providers = {"source": [_node("HK-1"), _node("US-1")]}

    result = service.generate()
    engine.publisher.commit(result.drafts)

    assert (tmp_path / "dist/out.txt").read_text() == "HK-1|HK-1"


def test_artifact_selector_rejects_duplicate_names_by_default(tmp_path, monkeypatch):
    _engine, service = _service(tmp_path, monkeypatch)
    monkeypatch.chdir(tmp_path)
    service.providers = {
        "source": [_node("HK-1"), _node("HK-1", Protocol.TROJAN)],
    }

    with pytest.raises(ArtifactGenerationError) as exc_info:
        service.generate()

    assert [issue.code for issue in exc_info.value.issues] == [
        "conversion.duplicate-node-name"
    ]


def test_selector_composes_fields_and_preserves_source_order():
    nodes = [
        node("HK streaming", Protocol.SHADOWSOCKS, "backup"),
        node("US streaming", Protocol.TROJAN, "primary"),
        node("HK ordinary", Protocol.TROJAN, "primary"),
    ]
    engine = SelectorEngine(
        {
            "hk": SelectorSpec(name_regex=("HK",)),
            "streaming": SelectorSpec(name_regex=("streaming",)),
            "target": SelectorSpec(
                protocols=("trojan",),
                all_of=("streaming",),
                not_of=("hk",),
                sort_by=("name",),
                limit=1,
            ),
        }
    )

    selected = engine.select(nodes, "target")

    assert [item.name for item in selected] == ["US streaming"]


def test_selector_inline_query_and_template_safe_summary_fields():
    nodes = [
        node("HK-1", Protocol.SHADOWSOCKS, "primary"),
        node("JP-1", Protocol.TROJAN, "backup"),
    ]
    engine = SelectorEngine()

    selected = engine.select(
        nodes,
        include="HK|JP",
        protocols=["trojan"],
        providers=["backup"],
    )

    assert [item.name for item in selected] == ["JP-1"]


def test_original_name_selector_falls_back_only_when_original_name_is_missing():
    unchanged = node("HK-original", Protocol.SHADOWSOCKS, "source")
    renamed = node("prefix-HK-renamed", Protocol.SHADOWSOCKS, "source")
    renamed.original_name = "HK-renamed"
    engine = SelectorEngine({
        "original": SelectorSpec(name_regex=("^HK-",), match_original_name=True),
        "current": SelectorSpec(name_regex=("^HK-",)),
    })

    assert engine.select([unchanged, renamed], "original") == [unchanged, renamed]
    assert engine.select([unchanged, renamed], "current") == [unchanged]


def test_selector_rejects_unknown_and_cyclic_references():
    with pytest.raises(ConfigError, match="unknown selector"):
        SelectorEngine({"a": SelectorSpec(all_of=("missing",))})

    with pytest.raises(ConfigError, match="cycle"):
        SelectorEngine(
            {
                "a": SelectorSpec(all_of=("b",)),
                "b": SelectorSpec(not_of=("a",)),
            }
        )

    with pytest.raises(ConfigError, match="missing selector"):
        RunConfig.from_mapping(
            {
                "artifact": [
                    {
                        "name": "out",
                        "type": "mihomo",
                        "selector": "missing",
                    }
                ]
            }
        )


def test_duplicate_policy_keeps_first_or_reports_all_duplicate_names():
    nodes = [
        node("same", Protocol.SHADOWSOCKS, "one"),
        node("same", Protocol.TROJAN, "two"),
        node("other", Protocol.TROJAN, "three"),
    ]

    kept, duplicates = resolve_duplicate_names(nodes, "keep_first")

    assert [item.name for item in kept] == ["same", "other"]
    assert duplicates == ("same",)


def test_selector_reference_chain_does_not_use_the_python_call_stack():
    selectors = {f"s{i}": [f"s{i + 1}"] if i < 1099 else [] for i in range(1100)}
    RunConfig.from_mapping(
        {"selectors": {name: {"all_of": refs} for name, refs in selectors.items()}}
    )


@pytest.mark.parametrize("count", [12, 24, 48])
@pytest.mark.parametrize("owner", ["config", "engine"])
def test_shared_selector_dag_visits_a_bounded_number_of_edges(owner, count):
    visits = 0

    class References(list):
        def __iter__(self):
            nonlocal visits
            for value in super().__iter__():
                visits += 1
                assert visits <= count * 20
                yield value

    selectors = {
        f"s{i}": References(f"s{j}" for j in (i + 1, i + 2) if j < count)
        for i in range(count)
    }
    if owner == "config":
        RunConfig.from_mapping(
            {"selectors": {name: {"all_of": refs} for name, refs in selectors.items()}}
        )
    else:
        SelectorEngine(
            {name: SelectorSpec(all_of=refs) for name, refs in selectors.items()}
        )


@pytest.mark.parametrize("field", ["include", "exclude"])
@pytest.mark.parametrize("pattern", ["[", "a{999999999999999999999}"])
def test_empty_selection_validates_inline_regex(field, pattern):
    with pytest.raises(ConfigError, match="invalid regex"):
        SelectorEngine().select([], **{field: pattern})


@pytest.mark.parametrize(
    "keys,expected",
    [
        (("source_order", "name"), ["Z", "A"]),
        (("name", "source_order"), ["A", "Z"]),
        (("source_order",), ["Z", "A"]),
    ],
)
def test_source_order_is_a_real_sort_key(keys, expected):
    engine = SelectorEngine({"test": SelectorSpec(sort_by=keys)})
    selected = engine.select(
        [SimpleNamespace(name="Z"), SimpleNamespace(name="A")], "test"
    )
    assert [item.name for item in selected] == expected
