"""
节点过滤器

支持两种使用方式：
1. 直接调用: hk_filter(data)
2. 函数式组合: union(F.hk, F.jp)(data) 或 intersect(F.hk, keyword("IPLC"))(data)
"""

import re
from typing import Any, Callable, List

# 过滤器类型
FilterFunc = Callable[[List[Any]], List[Any]]


def _item_key(item: Any) -> tuple[Any, ...]:
    """Use value identity for scalar template data and object identity for nodes."""
    if isinstance(item, (str, int, float, bool, bytes, type(None))):
        return ("value", type(item), item)
    return ("object", id(item))


def _get_name(item: Any) -> str:
    """获取项目名称"""
    if isinstance(item, str):
        return item
    if hasattr(item, "name"):
        return item.name
    return str(item)


# ============== 基础过滤器 ==============


def regex_filter(data: List[Any], regex: str) -> List[Any]:
    """正则过滤"""
    pattern = re.compile(regex, re.IGNORECASE)
    return [item for item in data if pattern.search(_get_name(item))]


def exclude(data: List[Any], regex: str) -> List[Any]:
    """排除匹配项"""
    pattern = re.compile(regex, re.IGNORECASE)
    return [item for item in data if not pattern.search(_get_name(item))]


# ============== 地区过滤器 ==============

_HK_RE = re.compile(r"香港|Hong\s*Kong|(?<![a-zA-Z])HK(?![a-zA-Z])", re.IGNORECASE)
_TW_RE = re.compile(r"台湾|Taiwan|(?<![a-zA-Z])TW(?![a-zA-Z])", re.IGNORECASE)
_SG_RE = re.compile(r"新加坡|Singapore|(?<![a-zA-Z])SG(?![a-zA-Z])", re.IGNORECASE)
_JP_RE = re.compile(r"日本|Japan|(?<![a-zA-Z])JP(?![a-zA-Z])", re.IGNORECASE)
_KR_RE = re.compile(r"韩国|Korea|(?<![a-zA-Z])KR(?![a-zA-Z])", re.IGNORECASE)
_US_RE = re.compile(r"美国|United\s*States|(?<![a-zA-Z])USA?(?![a-zA-Z])", re.IGNORECASE)


def hk_filter(data: List[Any]) -> List[Any]:
    """香港"""
    return [item for item in data if _HK_RE.search(_get_name(item))]


def tw_filter(data: List[Any]) -> List[Any]:
    """台湾"""
    return [item for item in data if _TW_RE.search(_get_name(item))]


def sg_filter(data: List[Any]) -> List[Any]:
    """新加坡"""
    return [item for item in data if _SG_RE.search(_get_name(item))]


def jp_filter(data: List[Any]) -> List[Any]:
    """日本"""
    return [item for item in data if _JP_RE.search(_get_name(item))]


def kr_filter(data: List[Any]) -> List[Any]:
    """韩国"""
    return [item for item in data if _KR_RE.search(_get_name(item))]


def us_filter(data: List[Any]) -> List[Any]:
    """美国"""
    return [item for item in data if _US_RE.search(_get_name(item))]


# ============== 工厂函数（返回过滤器）==============


def keyword(kw: str) -> FilterFunc:
    """
    创建关键词过滤器

    用法: keyword("IPLC")(data) 或 intersect(F.hk, keyword("IPLC"))(data)
    """

    def _filter(data: List[Any]) -> List[Any]:
        return regex_filter(data, kw)

    return _filter


def regex(pattern: str) -> FilterFunc:
    r"""
    创建正则过滤器

    用法: regex(r"node-\d+")(data)
    """

    def _filter(data: List[Any]) -> List[Any]:
        return regex_filter(data, pattern)

    return _filter


def excluding(pattern: str) -> FilterFunc:
    """
    创建排除过滤器

    用法: excluding("剩余流量")(data)
    """

    def _filter(data: List[Any]) -> List[Any]:
        return exclude(data, pattern)

    return _filter


# ============== 组合器 ==============


def union(*filters: FilterFunc) -> FilterFunc:
    """
    并集（OR）- 合并多个过滤器的结果

    用法: union(F.hk, F.jp, F.us)(data)
    """

    def _filter(data: List[Any]) -> List[Any]:
        if not filters:
            return data
        selected: set[tuple[Any, ...]] = set()
        for f in filters:
            selected.update(_item_key(item) for item in f(data))

        result = []
        emitted: set[tuple[Any, ...]] = set()
        for item in data:
            key = _item_key(item)
            if key in selected and key not in emitted:
                result.append(item)
                emitted.add(key)
        return result

    return _filter


def intersect(*filters: FilterFunc) -> FilterFunc:
    """
    交集（AND）- 取多个过滤器结果的交集

    用法: intersect(F.hk, keyword("IPLC"))(data)
    """

    def _filter(data: List[Any]) -> List[Any]:
        if not filters:
            return data
        selected = {_item_key(item) for item in filters[0](data)}
        for f in filters[1:]:
            selected.intersection_update(_item_key(item) for item in f(data))

        result = []
        emitted: set[tuple[Any, ...]] = set()
        for item in data:
            key = _item_key(item)
            if key in selected and key not in emitted:
                result.append(item)
                emitted.add(key)
        return result

    return _filter


def chain(*filters: FilterFunc) -> FilterFunc:
    """
    链式过滤 - 依次应用过滤器（前一个的输出是后一个的输入）

    用法: chain(F.hk, excluding("普通"))(data)
    等价于: excluding("普通")(hk_filter(data))
    """

    def _filter(data: List[Any]) -> List[Any]:
        result = data
        for f in filters:
            result = f(result)
        return result

    return _filter


# ============== 过滤器集合（用于模板）==============


class F:
    """
    过滤器快捷访问

    用法:
        F.hk(data)                           # 直接过滤
        union(F.hk, F.jp)(data)              # 香港 OR 日本
        intersect(F.hk, keyword("IPLC"))(data)  # 香港 AND IPLC
        chain(F.hk, excluding("普通"))(data)    # 香港节点中排除"普通"
    """

    hk = staticmethod(hk_filter)
    tw = staticmethod(tw_filter)
    sg = staticmethod(sg_filter)
    jp = staticmethod(jp_filter)
    kr = staticmethod(kr_filter)
    us = staticmethod(us_filter)


# ============== 兼容旧 API ==============


def keyWord_filter(data: List[Any], keyWord: str) -> List[Any]:
    """[兼容] 关键词过滤"""
    return regex_filter(data, keyWord)


def combine(
    data: List[Any],
    left_func,
    right_func,
    left_args=None,
    right_args=None,
    relation=False,
) -> List[Any]:
    """[兼容] 组合过滤器"""

    def call_func(func, args):
        if args is not None:
            return func(data, args)
        return func(data)

    left_result = call_func(left_func, left_args)
    right_result = call_func(right_func, right_args)

    left_keys = {_item_key(item) for item in left_result}
    right_keys = {_item_key(item) for item in right_result}

    if relation:
        selected = left_keys & right_keys
    else:
        selected = left_keys | right_keys

    result = []
    emitted: set[tuple[Any, ...]] = set()
    for item in data:
        key = _item_key(item)
        if key in selected and key not in emitted:
            result.append(item)
            emitted.add(key)
    return result


class FilterCollection:
    """[兼容] 过滤器集合"""

    def __init__(self):
        self.hk_filter = hk_filter
        self.tw_filter = tw_filter
        self.sg_filter = sg_filter
        self.jp_filter = jp_filter
        self.kr_filter = kr_filter
        self.us_filter = us_filter
        self.keyWord_filter = keyWord_filter
        self.regex_filter = regex_filter
        self.exclude = exclude
        self.combine = combine
        # 新 API
        self.keyword = keyword
        self.regex = regex
        self.excluding = excluding
        self.union = union
        self.intersect = intersect
        self.chain = chain


all_filters = FilterCollection()
