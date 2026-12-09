from dataclasses import dataclass

import pytest

from subio_v2.workflow.filters import (
    F,
    chain,
    combine,
    exclude,
    excluding,
    hk_filter,
    intersect,
    jp_filter,
    keyWord_filter,
    keyword,
    kr_filter,
    regex,
    regex_filter,
    sg_filter,
    tw_filter,
    union,
    us_filter,
)


@dataclass(frozen=True)
class MockNode:
    name: str


def test_regex_and_exclude_support_strings_and_node_objects():
    assert regex_filter(["香港-01", "日本-01", "香港-02"], "香港") == ["香港-01", "香港-02"]
    assert regex_filter(["HK-01", "hk-02", "JP-01"], "hk") == ["HK-01", "hk-02"]
    assert regex_filter(["node-1", "node-2", "server-1"], r"node-\d") == ["node-1", "node-2"]
    assert regex_filter([], "香港") == []

    nodes = [MockNode("香港节点"), MockNode("日本节点")]
    assert [n.name for n in regex_filter(nodes, "香港")] == ["香港节点"]

    assert exclude(["HK-01", "hk-02", "JP-01"], "hk") == ["JP-01"]
    assert exclude(["香港-01", "日本-01"], "美国") == ["香港-01", "日本-01"]


@pytest.mark.parametrize(
    ("fn", "items", "expected_count"),
    [
        (hk_filter, ["香港-01", "HK-02", "Hong Kong-03", "日本-01"], 3),
        (tw_filter, ["台湾-01", "TW-02", "Taiwan-03", "日本-01"], 3),
        (sg_filter, ["新加坡-01", "SG-02", "Singapore-03", "日本-01"], 3),
        (jp_filter, ["日本-01", "JP-02", "Japan-03", "香港-01"], 3),
        (kr_filter, ["韩国-01", "KR-02", "Korea-03", "日本-01"], 3),
        (us_filter, ["美国-01", "US-02", "United States-03", "USA-04", "日本-01"], 4),
    ],
)
def test_region_filters(fn, items, expected_count):
    result = fn(items)
    assert len(result) == expected_count
    assert items[-1] not in result


def test_combine_and_composable_filter_api():
    data = ["香港-IPLC-A", "香港-IPLC-B", "香港-普通", "日本-IPLC", "美国-01"]
    assert keyWord_filter(data, "IPLC") == ["香港-IPLC-A", "香港-IPLC-B", "日本-IPLC"]
    assert combine(["香港-01", "日本-01", "美国-01"], hk_filter, jp_filter) == ["香港-01", "日本-01"]
    assert combine(
        ["香港-premium", "香港-standard", "日本-premium"],
        hk_filter, keyWord_filter, left_args=None, right_args="premium", relation=True,
    ) == ["香港-premium"]
    assert combine(
        ["香港-01", "日本-01", "美国-01"],
        keyWord_filter, keyWord_filter, left_args="香港", right_args="美国", relation=False,
    ) == ["香港-01", "美国-01"]

    assert keyword("IPLC")(data) == ["香港-IPLC-A", "香港-IPLC-B", "日本-IPLC"]
    assert regex(r"IPLC-[AB]")(data) == ["香港-IPLC-A", "香港-IPLC-B"]
    assert excluding("普通")(data) == ["香港-IPLC-A", "香港-IPLC-B", "日本-IPLC", "美国-01"]

    assert union(F.hk, F.jp)([MockNode("香港-01"), MockNode("日本-01"), MockNode("美国-01")]) == [
        MockNode("香港-01"), MockNode("日本-01")
    ]
    assert union()(data) == data
    assert intersect(F.hk, keyword("IPLC"), keyword("A"))(data) == ["香港-IPLC-A"]
    assert intersect()(data) == data
    assert chain(F.hk, keyword("IPLC"), excluding("B"))(data) == ["香港-IPLC-A"]
