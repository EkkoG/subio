"""Node and name filters exposed to templates as `filter.*`."""

import re
from typing import Any, Callable, List

FilterFunc = Callable[[List[Any]], List[Any]]


def _item_key(item: Any) -> tuple[Any, ...]:
    if isinstance(item, (str, int, float, bool, bytes, type(None))):
        return ("value", type(item), item)
    return ("object", id(item))


def _get_name(item: Any) -> str:
    if isinstance(item, str):
        return item
    if hasattr(item, "name"):
        return item.name
    return str(item)


def _select_preserving_order(data: List[Any], selected: set[tuple[Any, ...]]) -> List[Any]:
    result = []
    emitted: set[tuple[Any, ...]] = set()
    for item in data:
        key = _item_key(item)
        if key in selected and key not in emitted:
            result.append(item)
            emitted.add(key)
    return result


def regex_filter(data: List[Any], regex: str) -> List[Any]:
    pattern = re.compile(regex, re.IGNORECASE)
    return [item for item in data if pattern.search(_get_name(item))]


def exclude(data: List[Any], regex: str) -> List[Any]:
    pattern = re.compile(regex, re.IGNORECASE)
    return [item for item in data if not pattern.search(_get_name(item))]


def _make_region_filter(pattern: str) -> FilterFunc:
    compiled = re.compile(pattern, re.IGNORECASE)
    return lambda data: [item for item in data if compiled.search(_get_name(item))]


hk_filter = _make_region_filter(r"香港|Hong\s*Kong|(?<![a-zA-Z])HK(?![a-zA-Z])")
tw_filter = _make_region_filter(r"台湾|Taiwan|(?<![a-zA-Z])TW(?![a-zA-Z])")
sg_filter = _make_region_filter(r"新加坡|Singapore|(?<![a-zA-Z])SG(?![a-zA-Z])")
jp_filter = _make_region_filter(r"日本|Japan|(?<![a-zA-Z])JP(?![a-zA-Z])")
kr_filter = _make_region_filter(r"韩国|Korea|(?<![a-zA-Z])KR(?![a-zA-Z])")
us_filter = _make_region_filter(r"美国|United\s*States|(?<![a-zA-Z])USA?(?![a-zA-Z])")


def keyword(kw: str) -> FilterFunc:
    return lambda data: regex_filter(data, kw)


def regex(pattern: str) -> FilterFunc:
    return lambda data: regex_filter(data, pattern)


def excluding(pattern: str) -> FilterFunc:
    return lambda data: exclude(data, pattern)


def union(*filters: FilterFunc) -> FilterFunc:
    def _filter(data: List[Any]) -> List[Any]:
        if not filters:
            return data
        selected = {_item_key(item) for f in filters for item in f(data)}
        return _select_preserving_order(data, selected)

    return _filter


def intersect(*filters: FilterFunc) -> FilterFunc:
    def _filter(data: List[Any]) -> List[Any]:
        if not filters:
            return data
        selected = {_item_key(item) for item in filters[0](data)}
        for f in filters[1:]:
            selected.intersection_update(_item_key(item) for item in f(data))
        return _select_preserving_order(data, selected)

    return _filter


def chain(*filters: FilterFunc) -> FilterFunc:
    def _filter(data: List[Any]) -> List[Any]:
        result = data
        for f in filters:
            result = f(result)
        return result

    return _filter


class F:
    hk = staticmethod(hk_filter)
    tw = staticmethod(tw_filter)
    sg = staticmethod(sg_filter)
    jp = staticmethod(jp_filter)
    kr = staticmethod(kr_filter)
    us = staticmethod(us_filter)


def keyWord_filter(data: List[Any], keyWord: str) -> List[Any]:
    return regex_filter(data, keyWord)


def combine(
    data: List[Any],
    left_func,
    right_func,
    left_args=None,
    right_args=None,
    relation=False,
) -> List[Any]:
    left = left_func(data, left_args) if left_args is not None else left_func(data)
    right = right_func(data, right_args) if right_args is not None else right_func(data)
    left_keys = {_item_key(item) for item in left}
    right_keys = {_item_key(item) for item in right}
    selected = (left_keys & right_keys) if relation else (left_keys | right_keys)
    return _select_preserving_order(data, selected)


class FilterCollection:
    hk_filter = staticmethod(hk_filter)
    tw_filter = staticmethod(tw_filter)
    sg_filter = staticmethod(sg_filter)
    jp_filter = staticmethod(jp_filter)
    kr_filter = staticmethod(kr_filter)
    us_filter = staticmethod(us_filter)
    keyWord_filter = staticmethod(keyWord_filter)
    regex_filter = staticmethod(regex_filter)
    exclude = staticmethod(exclude)
    combine = staticmethod(combine)
    keyword = staticmethod(keyword)
    regex = staticmethod(regex)
    excluding = staticmethod(excluding)
    union = staticmethod(union)
    intersect = staticmethod(intersect)
    chain = staticmethod(chain)


all_filters = FilterCollection()
